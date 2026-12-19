// SPDX-FileCopyrightText: 2021 Open Networking Foundation <info@opennetworking.org>
//
// SPDX-License-Identifier: Apache-2.0

package qos

import (
	"fmt"
	"maps"
	"strconv"
	"strings"

	"github.com/omec-project/nas/v2/nasMessage"
	"github.com/omec-project/openapi/v2"
	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/smf/logger"
	"github.com/omec-project/smf/util"
)

// TS 24.501 Table 9.11.4.12
/*
-	01H (5QI);
-	02H (GFBR uplink);
-	03H (GFBR downlink);
-	04H (MFBR uplink);
-	05H (MFBR downlink);
-	06H (Averaging window); and
-	07H (EPS bearer identity).
*/
const (
	QFDParameterId5Qi     uint8 = 0x01
	QFDParameterIdGfbrUl  uint8 = 0x02
	QFDParameterIdGfbrDl  uint8 = 0x03
	QFDParameterIdMfbrUl  uint8 = 0x04
	QFDParameterIdMfbrDl  uint8 = 0x05
	QFDParameterIdAvgWind uint8 = 0x06
	QFDParameterIdEpsBId  uint8 = 0x07
)

const (
	QFBitRate1Kbps uint8 = 0x01
	QFBitRate1Mbps uint8 = 0x06
	QFBitRate1Gbps uint8 = 0x0B
)

// Operation codes of a QoS flow description, in bits 8 to 6 of the octet (TS 24.501 table
// 9.11.4.12.1). Delete comes before modify, unlike the order the operations are usually listed in.
const (
	QFDOpCreate uint8 = 0x20
	QFDOpDelete uint8 = 0x40
	QFDOpModify uint8 = 0x60
)

const (
	QFDQfiBitmask    uint8 = 0x3f // bits 6 to 1 of octet
	QFDOpCodeBitmask uint8 = 0xe0 // bits 8 to 6 of octet
	QFDEbit          uint8 = 0x40 // 7th bit of param length octet
)

const (
	QFDFixLen uint8 = 0x03
)

type QosFlowDescriptionsAuthorized struct {
	Content []byte
	IeType  uint8
	IeLen   uint16
}

type QoSFlowDescription struct {
	ParamList  []QosFlowParameter
	Qfi        uint8
	OpCode     uint8
	NumOfParam uint8
	QFDLen     uint8
}

// Qos Flow Description Parameter
type QosFlowParameter struct {
	ParamContent []byte
	ParamId      uint8
	ParamLen     uint8
}

type QosFlowsUpdate struct {
	add, mod, del map[string]*models.QosData
}

// ParseQosFlowId reads an assignable QoS flow identifier, refusing what cannot be one.
//
// GetQosFlowIdFromQosId below narrows to uint8 before anyone can check the value, so a policy
// identifier of 257 arrives as 1 -- a valid identifier belonging to a different flow. Callers
// that put the result on the wire have to know the difference between "flow 1" and "not a flow
// identifier at all", so the parse and the range check happen together, at full width.
func ParseQosFlowId(qosId string) (uint8, error) {
	id, err := strconv.Atoi(qosId)
	if err != nil {
		return 0, fmt.Errorf("QoS id %q is not a number: %w", qosId, err)
	}

	// TS 23.501 subclause 5.7.1.1: the identifier is six bits and zero is not assigned.
	if id < 1 || id > 63 {
		return 0, fmt.Errorf("%d is not an assignable QoS flow identifier", id)
	}

	return uint8(id), nil
}

func GetQosFlowIdFromQosId(qosId string) uint8 {
	id, err := strconv.Atoi(qosId)
	if err != nil {
		logger.CtxLog.Errorf("string can not be converted to integer: %+v", err)
		return 0
	} else {
		return uint8(id)
	}
}

// Build Qos Flow Description to be sent to UE
func BuildAuthorizedQosFlowDescriptions(smPolicyUpdates *PolicyUpdate) *QosFlowDescriptionsAuthorized {
	// Initialize QoS Flow Descriptions structure
	QFDescriptions := QosFlowDescriptionsAuthorized{
		IeType:  nasMessage.PDUSessionEstablishmentAcceptAuthorizedQosFlowDescriptionsType,
		Content: make([]byte, 0),
	}

	hasUpdates := false // Track if any QoS flows were processed

	// ===============================
	// Handle the flows left without a PCC rule. The update can add, modify and delete other flows as
	// well, which is below
	// ===============================
	if smPolicyUpdates == nil || smPolicyUpdates.QosFlowUpdate == nil || len(smPolicyUpdates.OrphanedFlows) > 0 {
		if smPolicyUpdates != nil && smPolicyUpdates.PccRuleUpdate != nil {
			// The flows the deleted and moved rules leave unused, and not the rule identifiers read as flow
			// identifiers: a rule can be on a flow of another number, or on one other rules still use.
			for name, flow := range smPolicyUpdates.OrphanedFlows {
				// Range-checked before narrowing, like every other identifier here. The check
				// for zero came after the conversion, so 256 was caught and 257 was not: it
				// arrived as 1 and told the UE to drop whatever flow 1 is on this session.
				qfi, err := ParseQosFlowId(flow.GetQosId())
				if err != nil {
					logger.QosLog.Errorf("QoS data %q carries no usable flow identifier (%v); the UE is not told to drop it", name, err)
					continue
				}

				logger.QosLog.Infof("Deleting QoS Flow Description for QFI=%d, which no PCC rule uses any more", qfi)

				// Build delete QoS Flow Description
				QFDescriptions.BuildDelQosFlowDescFromQoSDesc(qfi)
				hasUpdates = true
			}

			if hasUpdates {
				logger.QosLog.Infof("Completed building delete QoS flow descriptions for %d flows without a PCC rule", len(smPolicyUpdates.OrphanedFlows))
			} else {
				logger.QosLog.Warn("No QoS flow deletions were processed")
			}
		}
	}

	// ===============================
	// Handle Add/Modify/Delete QoS Flow updates
	// ===============================
	if smPolicyUpdates != nil && smPolicyUpdates.QosFlowUpdate != nil {
		qosFlowUpdate := smPolicyUpdates.QosFlowUpdate
		// Add QoS flows
		if len(qosFlowUpdate.add) > 0 {
			logger.QosLog.Infof("Processing %d QoS flows to add", len(qosFlowUpdate.add))
			for name, qosFlow := range qosFlowUpdate.add {
				logger.QosLog.Infof("Adding QoS Flow Description [%v]", name)

				if QFDescriptions.BuildAddQosFlowDescFromQoSDesc(qosFlow) {
					hasUpdates = true
				}
			}
		}

		// Modify QoS flows
		if len(qosFlowUpdate.mod) > 0 {
			logger.QosLog.Infof("Processing %d QoS flows to modify", len(qosFlowUpdate.mod))
			for name, qosFlow := range qosFlowUpdate.mod {
				logger.QosLog.Infof("Modifying QoS Flow Description [%v]", name)

				if QFDescriptions.BuildModQosFlowDescFromQoSDesc(qosFlow) {
					hasUpdates = true
				}
			}
		}

		// Delete QoS flows
		if len(qosFlowUpdate.del) > 0 {
			logger.QosLog.Infof("Processing %d QoS flows to delete", len(qosFlowUpdate.del))
			for key, deleted := range qosFlowUpdate.del {
				// The entry carries the flow's own identifier, resolved from committed data when
				// the update was built. The key is the fallback, and it is only an identifier for
				// a decision that keys qosDecs by the QoS data id -- names of this core's shape
				// ("QosData7" for the flow whose id is 7) do not parse, which is how every
				// ordinary deletion used to be skipped here while the radio was asked to release
				// the bearer.
				identifier := key
				if deleted != nil && deleted.GetQosId() != "" {
					identifier = deleted.GetQosId()
				}

				qfi, err := ParseQosFlowId(identifier)
				if err != nil {
					logger.QosLog.Errorf("deleted QoS data %q carries no usable flow identifier (%v); the UE is not told to drop it", key, err)
					continue
				}

				logger.QosLog.Infof("Deleting QoS Flow Description [QFI=%v]", qfi)
				QFDescriptions.BuildDelQosFlowDescFromQoSDesc(qfi)
				hasUpdates = true
			}
		}
	}

	// ===============================
	// Set IE length based on content
	// ===============================
	QFDescriptions.IeLen = uint16(len(QFDescriptions.Content))

	// Logging summary
	if !hasUpdates {
		logger.QosLog.Warn("No valid QoS flow updates processed, returning empty QoS flow descriptions")
	} else {
		logger.QosLog.Infof("Built QoS flow descriptions with %d bytes of content", QFDescriptions.IeLen)
	}

	return &QFDescriptions
}

// Helper function to validate QoS flow descriptions before sending
func (qfd *QosFlowDescriptionsAuthorized) IsEmpty() bool {
	return qfd.IeLen == 0 || len(qfd.Content) == 0
}

// Helper function to validate QoS flow descriptions
func (qfd *QosFlowDescriptionsAuthorized) Validate() error {
	if qfd.IeLen != uint16(len(qfd.Content)) {
		return fmt.Errorf("length mismatch: IeLen=%d, Content length=%d", qfd.IeLen, len(qfd.Content))
	}

	if qfd.IeLen == 0 {
		return fmt.Errorf("empty QoS flow descriptions")
	}

	return nil
}

func (q *QosFlowsUpdate) GetModified() map[string]*models.QosData {
	if q == nil {
		return nil
	}
	return q.mod
}

func (q *QosFlowsUpdate) GetAdded() map[string]*models.QosData {
	if q == nil {
		return nil
	}
	return q.add
}

func (q *QosFlowsUpdate) GetDeleted() map[string]*models.QosData {
	if q == nil {
		return nil
	}
	return q.del
}

// BuildAddQosFlowDescFromQoSDesc builds a new QoS Flow Description (QFD)
// for the "create new QoS flow" operation, based on QoS data from PCF.
// This is used when a new QoS flow is authorized by policy control.

func (d *QosFlowDescriptionsAuthorized) BuildAddQosFlowDescFromQoSDesc(qosData *models.QosData) bool {
	if qosData == nil {
		logger.QosLog.Warn("skipping nil QoS flow description")
		return false
	}

	// Parsed at full width, as the NGAP half of the same modification does. GetQosFlowIdFromQosId
	// narrows to uint8 before anything can range-check it, so an identifier of 257 reached the UE
	// as flow 1 while the radio was told about neither -- the two ends given different
	// modifications by construction.
	qfi, err := ParseQosFlowId(qosData.GetQosId())
	if err != nil {
		logger.QosLog.Errorf("not telling the UE to create QoS flow %q: %v", qosData.GetQosId(), err)

		return false
	}

	qfd := QoSFlowDescription{QFDLen: QFDFixLen}

	// Set QFI
	qfd.SetQoSFlowDescQfi(qfi)

	// Operation Code
	qfd.SetQoSFlowDescOpCode(QFDOpCreate)

	// Create Params
	// 5QI
	qfd.AddQosFlowParam5Qi(uint8(qosData.GetVar5qi()))

	// MFBR uplink (omitted for unset, empty or zero rates; see isZeroBitRate)
	if rate, ok := getNullableString(qosData.MaxbrUl); ok && !isZeroBitRate(rate) {
		qfd.addQosFlowRateParam(rate, QFDParameterIdMfbrUl)
	}

	// MFBR downlink (omitted for unset, empty or zero rates; see isZeroBitRate)
	if rate, ok := getNullableString(qosData.MaxbrDl); ok && !isZeroBitRate(rate) {
		qfd.addQosFlowRateParam(rate, QFDParameterIdMfbrDl)
	}

	// GFBR uplink (omitted for unset, empty or zero rates; see isZeroBitRate)
	if rate, ok := getNullableString(qosData.GbrUl); ok && !isZeroBitRate(rate) {
		qfd.addQosFlowRateParam(rate, QFDParameterIdGfbrUl)
	}

	// GFBR downlink (omitted for unset, empty or zero rates; see isZeroBitRate)
	if rate, ok := getNullableString(qosData.GbrDl); ok && !isZeroBitRate(rate) {
		qfd.addQosFlowRateParam(rate, QFDParameterIdGfbrDl)
	}

	// Set E-Bit of QFD for the "create new QoS flow description" operation
	qfd.SetQFDEBitCreateNewQFD()

	// Add QFD to Authorised QFD IE
	d.AddQFD(&qfd)

	return true
}

// BuildModQosFlowDescFromQoSDesc builds a QoS Flow Description (QFD)
// for the "modify existing QoS flow" operation, based on updated QoS data.
// Only parameters that are present and need to be modified are added.
func (d *QosFlowDescriptionsAuthorized) BuildModQosFlowDescFromQoSDesc(qosData *models.QosData) bool {
	if qosData == nil {
		logger.QosLog.Warn("skipping nil QoS flow description")
		return false
	}

	// Parsed at full width, as the NGAP half of the same modification does. GetQosFlowIdFromQosId
	// narrows to uint8 before anything can range-check it, so an identifier of 257 reached the UE
	// as flow 1 while the radio was told about neither -- the two ends given different
	// modifications by construction.
	qfi, err := ParseQosFlowId(qosData.GetQosId())
	if err != nil {
		logger.QosLog.Errorf("not telling the UE to modify QoS flow %q: %v", qosData.GetQosId(), err)

		return false
	}

	qfd := QoSFlowDescription{QFDLen: QFDFixLen}

	// Set QFI
	qfd.SetQoSFlowDescQfi(qfi)

	// Operation Code
	qfd.SetQoSFlowDescOpCode(QFDOpModify)
	logger.QosLog.Infof("OpCode after setting: 0x%02x", qfd.OpCode)

	// Modify Params - only add parameters that need to be modified
	// 5QI (if changed)
	if qosData.GetVar5qi() != 0 {
		qfd.AddQosFlowParam5Qi(uint8(qosData.GetVar5qi()))
	}

	// MFBR uplink (omitted for unset, empty or zero rates; see isZeroBitRate)
	if rate, ok := getNullableString(qosData.MaxbrUl); ok && !isZeroBitRate(rate) {
		qfd.addQosFlowRateParam(rate, QFDParameterIdMfbrUl)
	}

	// MFBR downlink (omitted for unset, empty or zero rates; see isZeroBitRate)
	if rate, ok := getNullableString(qosData.MaxbrDl); ok && !isZeroBitRate(rate) {
		qfd.addQosFlowRateParam(rate, QFDParameterIdMfbrDl)
	}

	// GFBR uplink (omitted for unset, empty or zero rates; see isZeroBitRate)
	if rate, ok := getNullableString(qosData.GbrUl); ok && !isZeroBitRate(rate) {
		qfd.addQosFlowRateParam(rate, QFDParameterIdGfbrUl)
	}

	// GFBR downlink (omitted for unset, empty or zero rates; see isZeroBitRate)
	if rate, ok := getNullableString(qosData.GbrDl); ok && !isZeroBitRate(rate) {
		qfd.addQosFlowRateParam(rate, QFDParameterIdGfbrDl)
	}

	// Set E-Bit of QFD for the "modify existing QoS flow description" operation
	qfd.SetQFDEBitModExtendParamQFD()

	// Add QFD to Authorised QFD IE
	d.AddQFD(&qfd)

	return true
}

// BuildDelQosFlowDescFromQoSDesc builds a QoS Flow Description (QFD)
// for the "delete existing QoS flow" operation, for a given QFI.
// Unlike Add/Modify, no parameters are included in the delete operation.
func (d *QosFlowDescriptionsAuthorized) BuildDelQosFlowDescFromQoSDesc(qfi uint8) {
	logger.QosLog.Infof("Building Delete QoS Flow Description for QFI=%d", qfi)

	qfd := QoSFlowDescription{QFDLen: QFDFixLen}

	// Set QFI
	qfd.SetQoSFlowDescQfi(qfi)
	logger.QosLog.Infof("Set QFI=%d in QoSFlowDescription", qfi)

	// Operation Code = Delete existing QoS flow description
	qfd.SetQoSFlowDescOpCode(QFDOpDelete)
	logger.QosLog.Infof("Set Operation Code = Delete (%d)", QFDOpDelete)

	// No parameters, E-bit must be 0
	qfd.SetQFDEBitDeleteExistingQFD()
	logger.QosLog.Infof("Set E-bit for delete existing QoS Flow Description")

	// Append to list
	d.AddQFD(&qfd)
	logger.QosLog.Infof("Appended Delete QoS Flow Description for QFI=%d to QFDescriptions list; current total=%d", qfi, len(d.Content))
}

func getNullableString(value openapi.NullableString) (string, bool) {
	if !value.IsSet() {
		return "", false
	}

	resolved := value.Get()
	if resolved == nil || strings.TrimSpace(*resolved) == "" {
		return "", false
	}

	return *resolved, true
}

// isZeroBitRate reports whether a bit rate string (e.g. "0 Mbps") must not be
// encoded as a QoS flow description rate parameter. It returns true for an
// explicit zero rate as well as for any value GetBitRate would otherwise turn
// into a zero or nonsensical rate: one util.ParseBitRate cannot read (a missing
// unit, e.g. "10", a negative value or an unknown unit) and one below the
// protocol's 1 Kbps granularity (e.g. "500 bps"). It reads the rate as
// GetBitRate does, so the two cannot disagree about what is encodable.
//
// A zero rate is not a valid GFBR/MFBR parameter per 3GPP TS 24.501: these are
// meaningful only for GBR flows, so a non-GBR flow (such as the default 5QI 9
// flow) may carry an explicit zero MFBR in the policy decision. Encoding it has
// been observed to make UEs (e.g. Qualcomm modems) reject the PDU Session
// Establishment Accept with 5GSM cause 0x22 (Service option temporarily out of
// order), so such parameters are omitted.
func isZeroBitRate(sBitRate string) bool {
	bps, err := util.ParseBitRate(util.NormalizeBitRate(sBitRate))
	if err != nil {
		logger.QosLog.Errorf("bitrate is unusable [%v]: %v", sBitRate, err)
		return true
	}
	return bps < 1000
}

// GetBitRate encodes a GFBR/MFBR for a QoS flow description: a unit from TS 24.501 Table
// 9.11.4.13.1 and a 16-bit value in that unit, by util.EncodeNasBitRate -- the encoder the
// Session-AMBR shares -- so the UE is told the rate the gNB and the user plane are. Reading it
// here with its own float truncation and unit switch told the UE 1 Mbps for "1.5 Mbps", Mbps for
// "500 bps" or "128 kbps", and wrapped values above 65535.
//
// A rate that cannot be carried exactly is rounded down, or up when roundUp is set. Callers round
// a GFBR down and an MFBR up, so whichever units the two end up in, the encoded GFBR is at most the
// configured GFBR, which is at most the configured MFBR, which is at most the encoded MFBR: the UE
// is never told a guarantee above the maximum. Rounding both down did that for MFBR "263.001 Mbps"
// and GFBR "263 Mbps", the first landing on 16437 x 16 Kbps = 262.992 Mbps.
func GetBitRate(sBitRate string, roundUp bool) (val uint16, unit uint8) {
	val, unit, err := util.EncodeNasBitRate(sBitRate, roundUp)
	if err != nil {
		logger.QosLog.Errorf("invalid bit rate [%v]: %v", sBitRate, err)
		return 0, QFBitRate1Mbps
	}
	return val, unit
}

// bits 6 to 1 of octet(00xxxxxx)
func (f *QoSFlowDescription) SetQoSFlowDescQfi(val uint8) {
	f.Qfi = QFDQfiBitmask & val
}

// Operation code -bits 8 to 6 of octet(xxx00000)
func (f *QoSFlowDescription) SetQoSFlowDescOpCode(val uint8) {
	f.OpCode = QFDOpCodeBitmask & val
}

// E-Bit Encoding
// For the "create new QoS flow description" operation,
// 1:	parameters list is included
func (f *QoSFlowDescription) SetQFDEBitCreateNewQFD() {
	f.NumOfParam |= QFDEbit
}

// For the "Delete existing QoS flow description" operation
// 0:	parameters list is not included
func (f *QoSFlowDescription) SetQFDEBitDeleteExistingQFD() {
	f.NumOfParam &= ^QFDEbit
}

// For the "modify existing QoS flow description" operation
// 0:	extension of previously provided parameters
func (f *QoSFlowDescription) SetQFDEBitModExtendParamQFD() {
	f.NumOfParam &= ^QFDEbit
}

// For the "modify existing QoS flow description" operation
// 1:	replacement of all previously provided parameters
func (f *QoSFlowDescription) SetQFDEBitModReplaceAllParamQFD() {
	f.NumOfParam |= QFDEbit
}

func (p *QosFlowParameter) SetQosFlowParamBitRate(rateType, rateUnit uint8, rateVal uint16) {
	p.ParamId = rateType //(i.e. QosFlowDescriptionParameterIdGfbrUl)
	p.ParamLen = 0x03    //(Length is rate unit(1 byte) + rate value(2 bytes))
	p.ParamContent = []byte{rateUnit}
	p.ParamContent = append(p.ParamContent, byte(rateVal>>8), byte(rateVal&0xff))
}

// Encode QoSFlowDescriptions IE
func (d *QosFlowDescriptionsAuthorized) AddQFD(qfd *QoSFlowDescription) {
	// Add QFI byte
	d.Content = append(d.Content, qfd.Qfi)

	// Add Operation Code byte
	d.Content = append(d.Content, qfd.OpCode)

	// Add Num of Param byte
	d.Content = append(d.Content, qfd.NumOfParam)

	// Iterate through Qos Flow Description's parameters
	for _, param := range qfd.ParamList {
		// Add Param Id
		d.Content = append(d.Content, param.ParamId)

		// Add Param Length
		d.Content = append(d.Content, param.ParamLen)

		// Add Param Content
		d.Content = append(d.Content, param.ParamContent...)
	}

	// Add QFD Len
	d.IeLen += uint16(qfd.QFDLen)
}

func (q *QoSFlowDescription) AddQosFlowParam5Qi(val uint8) {
	qfp := QosFlowParameter{}
	qfp.ParamId = QFDParameterId5Qi
	qfp.ParamLen = 1 // 1 Octet
	qfp.ParamContent = []byte{val}

	// Add to QosFlowDescription
	q.NumOfParam += 1
	q.ParamList = append(q.ParamList, qfp)

	q.QFDLen += 3 //(Id + Len + content)
}

func (qfd *QoSFlowDescription) addQosFlowRateParam(rate string, rateType uint8) {
	flowParam := QosFlowParameter{}
	// An MFBR is rounded up and a GFBR down, so their encodings keep the order the rates have.
	roundUp := rateType == QFDParameterIdMfbrUl || rateType == QFDParameterIdMfbrDl
	bitRate, unit := GetBitRate(rate, roundUp)
	flowParam.SetQosFlowParamBitRate(rateType, unit, bitRate)
	// Add to QosFlowDescription
	qfd.NumOfParam += 1
	qfd.ParamList = append(qfd.ParamList, flowParam)

	qfd.QFDLen += 5 //(Id-1 + len-1 + Content-3)
}

func GetQosFlowDescUpdate(pcfQosData map[string]*models.QosData, ctxtQosData map[string]*models.QosData) *QosFlowsUpdate {
	if len(pcfQosData) == 0 {
		return nil
	}

	update := QosFlowsUpdate{
		add: make(map[string]*models.QosData),
		mod: make(map[string]*models.QosData),
		del: make(map[string]*models.QosData),
	}

	// Iterate through pcf qos data to identify find add/mod/del qos flows
	for name, pcfQF := range pcfQosData {
		// A copy, because a deletion's identifier is written into it below and the decision is the caller's.
		qosData := new(models.QosData)
		if pcfQF != nil {
			*qosData = *pcfQF
		}
		// if pcfQF is null then rule is deleted
		if qosData.GetQosId() == "" {
			// A decision expresses a deletion as an entry with nothing in it, so the flow's own
			// identifier is not in the entry -- it is in the committed data under the same key,
			// which is in hand here and nowhere else. Carrying it now is what keeps the two
			// halves of one modification naming the same flow: the NAS descriptions and the NGAP
			// release list both read this entry, and each was left to guess from the key.
			if committed := ctxtQosData[name]; committed != nil {
				qosData.QosId = committed.GetQosId()
			}

			update.del[name] = qosData
			continue
		}

		// Flows to add
		if ctxtQF := ctxtQosData[name]; ctxtQF == nil {
			update.add[name] = qosData
		} else if GetQosDataChanges(qosData, ctxtQF) {
			update.mod[name] = qosData
		}
	}

	return &update
}

// redriveUnconfirmed makes a change of the QoS data the decision repeats and the radio has not
// confirmed. Compared with the record alone it would come out as nothing to do.
func (q *QosFlowsUpdate) redriveUnconfirmed(decided map[string]*models.QosData, unconfirmed map[string]bool) {
	if q == nil {
		return
	}

	for name := range unconfirmed {
		flow := decided[name]
		if flow.GetQosId() == "" || q.add[name] != nil || q.mod[name] != nil {
			continue
		}
		repeated := *flow
		q.mod[name] = &repeated
	}
}

// orphanedFlows are the committed QoS flows whose every PCC rule the update deletes or moves
// elsewhere. The default flow is never one: it lasts as long as the session. Nor is a flow the decision
// deletes itself, which flows names, or one released already.
func orphanedFlows(committed *SmCtxtPolicyData, rules *PccRulesUpdate, flows *QosFlowsUpdate) map[string]*models.QosData {
	deleted, modified := rules.GetDelPccRuleUpdate(), rules.GetModPccRuleUpdate()
	if len(deleted)+len(modified) == 0 {
		return nil
	}

	remaining := maps.Clone(committed.SmCtxtPccRules.PccRules)
	if remaining == nil {
		return nil
	}
	maps.Copy(remaining, modified)
	maps.Copy(remaining, rules.GetAddPccRuleUpdate())
	for name := range deleted {
		delete(remaining, name)
	}

	used := make(map[string]bool)
	for _, rule := range remaining {
		for _, name := range rule.GetRefQosData() {
			used[name] = true
		}
	}

	orphaned := make(map[string]*models.QosData)
	for _, left := range []map[string]*models.PccRule{deleted, modified} {
		for ruleName := range left {
			for _, name := range committed.SmCtxtPccRules.PccRules[ruleName].GetRefQosData() {
				flow := committed.SmCtxtQosData.QosData[name]
				if flow == nil || used[name] || flow.GetDefQosFlowIndication() ||
					flows.GetDeleted()[name] != nil || committed.SmCtxtQosData.Released[name] {
					continue
				}
				orphaned[name] = flow
			}
		}
	}

	return orphaned
}

// resolveRuleQosData records the QoS data the added and changed rules refer to.
func (u *PolicyUpdate) resolveRuleQosData(committed *SmCtxtPolicyData) {
	u.ruleQosData = make(map[string]*models.QosData)
	for _, rules := range []map[string]*models.PccRule{
		u.PccRuleUpdate.GetAddPccRuleUpdate(), u.PccRuleUpdate.GetModPccRuleUpdate(),
	} {
		for _, rule := range rules {
			for _, name := range rule.GetRefQosData() {
				if flow := DecidedQosData(u.SmPolicyDecision, committed, name); flow != nil {
					u.ruleQosData[name] = flow
				}
			}
		}
	}
}

// qosDataOf is the QoS data called name that a rule of the update refers to, or nil.
func (u *PolicyUpdate) qosDataOf(name string) *models.QosData {
	if flow := u.ruleQosData[name]; flow != nil {
		return flow
	}

	return GetQoSDataFromPolicyDecision(u.SmPolicyDecision, name)
}

// recordQosData makes data what the record has under name once the update is committed, with no flow for
// it, or nothing when data is nil.
func (u *PolicyUpdate) recordQosData(name string, data *models.QosData) {
	if u.recordedQosData == nil {
		u.recordedQosData = make(map[string]*models.QosData)
	}
	u.recordedQosData[name] = data
}

// settleReleasedFlows makes the update say of the flows released before, and of the ones it releases
// itself, what the UE and the radio have to be told. Compared with the record, which keeps their QoS
// data, a released flow a rule uses again comes out as unchanged or as one to modify. It is one to
// create, as a UE rejects a Command that modifies a flow description it does not have (TS 24.501 clause
// 6.3.2.4, item a) 13)). Data that changes or is deleted with no rule using it has no flow to signal,
// and only the record follows.
func (u *PolicyUpdate) settleReleasedFlows(released map[string]bool) {
	if len(released)+len(u.OrphanedFlows) == 0 {
		return
	}

	for name, flow := range u.ruleQosData {
		if !released[name] || u.QosFlowUpdate.GetAdded()[name] != nil {
			continue
		}
		if u.QosFlowUpdate == nil {
			u.QosFlowUpdate = &QosFlowsUpdate{
				add: make(map[string]*models.QosData),
				mod: make(map[string]*models.QosData),
				del: make(map[string]*models.QosData),
			}
		}
		created := *flow
		u.QosFlowUpdate.add[name] = &created
		delete(u.QosFlowUpdate.mod, name)
		if u.recreatedFlows == nil {
			u.recreatedFlows = make(map[string]bool)
		}
		u.recreatedFlows[name] = true
	}

	for name, flow := range u.QosFlowUpdate.GetModified() {
		if released[name] || u.OrphanedFlows[name] != nil {
			u.recordQosData(name, flow)
			delete(u.QosFlowUpdate.mod, name)
		}
	}

	for name := range u.QosFlowUpdate.GetDeleted() {
		if released[name] {
			u.recordQosData(name, nil)
			delete(u.QosFlowUpdate.del, name)
		}
	}
}

func CommitQosFlowDescUpdate(smCtxtPolData *SmCtxtPolicyData, update *QosFlowsUpdate) {
	// Iterate through Add/Mod/Del Qos Flows

	// What is committed here is what was just asked for. A change the radio refuses is marked again by
	// the handling of its answer, or was taken out of the update before this.
	for _, flows := range []map[string]*models.QosData{update.add, update.mod, update.del} {
		for name := range flows {
			delete(smCtxtPolData.SmCtxtQosData.Unconfirmed, name)
			delete(smCtxtPolData.SmCtxtQosData.Released, name)
		}
	}

	// Add new Flows
	if len(update.add) > 0 {
		maps.Copy(smCtxtPolData.SmCtxtQosData.QosData, update.add)
	}

	// Modified flows replace what was committed. Left out, the record kept the rates the session
	// was established with after the UE had accepted new ones, so every later decision read the
	// flow as modified again, and anything restoring "the parameters in force" from the record
	// restored the old ones.
	maps.Copy(smCtxtPolData.SmCtxtQosData.QosData, update.mod)

	// Del flows
	if len(update.del) > 0 {
		for name := range update.del {
			delete(smCtxtPolData.SmCtxtQosData.QosData, name)
		}
	}
}

// Compare if any change in QoS Data
//
// By value. The optional fields are pointers, and a decision arrives decoded from JSON, so nothing
// in it shares a pointer with what the session committed: compared with != every entry read as
// modified on every notification, the unchanged ones included. The user plane then reprogrammed
// every dedicated flow, and the radio was told each of them had changed, whenever any one did.
func GetQosDataChanges(qf1, qf2 *models.QosData) bool {
	if qf1 == nil || qf2 == nil {
		return true
	}

	// Both are whole entries (completeDecision), so an attribute absent from one was never supplied.
	// Where the spec gives it a default, that is its value; the rest are compared with their
	// absence: the PCF can supply a zero maxPacketLossRate (TS 29.571 clause 5.5.2).
	if qf1.GetQosId() != qf2.GetQosId() ||
		!sameValue(qf1.Var5qi, qf2.Var5qi) ||
		!sameNullable(qf1.MaxbrUl, qf2.MaxbrUl) ||
		!sameNullable(qf1.MaxbrDl, qf2.MaxbrDl) ||
		!sameNullable(qf1.GbrUl, qf2.GbrUl) ||
		!sameNullable(qf1.GbrDl, qf2.GbrDl) ||
		// qnc, reflectiveQos and defQosFlowIndication default to false (TS 29.512 clause 5.6.2.8).
		qf1.GetQnc() != qf2.GetQnc() ||
		!sameNullable(qf1.PriorityLevel, qf2.PriorityLevel) ||
		!sameNullable(qf1.AverWindow, qf2.AverWindow) ||
		!sameNullable(qf1.MaxDataBurstVol, qf2.MaxDataBurstVol) ||
		qf1.GetReflectiveQos() != qf2.GetReflectiveQos() ||
		!sameValue(qf1.SharingKeyDl, qf2.SharingKeyDl) ||
		!sameValue(qf1.SharingKeyUl, qf2.SharingKeyUl) ||
		!sameNullable(qf1.MaxPacketLossRateDl, qf2.MaxPacketLossRateDl) ||
		!sameNullable(qf1.MaxPacketLossRateUl, qf2.MaxPacketLossRateUl) ||
		qf1.GetDefQosFlowIndication() != qf2.GetDefQosFlowIndication() {
		return true
	}

	// Compare ARP separately
	if qf1.HasArp() != qf2.HasArp() {
		return true
	}
	if qf1.HasArp() && qf2.HasArp() {
		if !sameNullable(qf1.Arp.PriorityLevel, qf2.Arp.PriorityLevel) ||
			qf1.Arp.GetPreemptCap() != qf2.Arp.GetPreemptCap() ||
			qf1.Arp.GetPreemptVuln() != qf2.Arp.GetPreemptVuln() {
			return true
		}
	}

	return false
}

// sameValue reports whether two optional fields hold the same value, or are both absent.
func sameValue[T comparable](a, b *T) bool {
	if a == nil || b == nil {
		return a == b
	}

	return *a == *b
}

// sameNullable is sameValue for the generated nullable wrappers. Unset and set-to-null are the
// same here: both mean no value, and a field left unset marshals as null, so one written by this
// process and read back from the wire would otherwise differ from itself.
func sameNullable[T comparable, N interface{ Get() *T }](a, b N) bool {
	return sameValue(a.Get(), b.Get())
}

func GetQoSDataFromPolicyDecision(smPolicyDecision *models.SmPolicyDecision, refQosData string) *models.QosData {
	if smPolicyDecision == nil {
		logger.PduSessLog.Errorln("smPolicyDecision is nil")
		return nil
	}
	if !smPolicyDecision.HasQosDecs() {
		logger.PduSessLog.Errorln("QosDecs map is nil")
		return nil
	}
	qosDecMap := smPolicyDecision.GetQosDecs()
	qosData, exists := qosDecMap[refQosData]
	if !exists {
		logger.PduSessLog.Errorf("QoS Data [%s] not found in QosDecs", refQosData)
		return nil
	}
	return qosData
}

func (upd *QosFlowsUpdate) GetAddQosFlowUpdate() map[string]*models.QosData {
	return upd.add
}

func GetDefaultQoSDataFromPolicyDecision(smPolicyDecision *models.SmPolicyDecision) *models.QosData {
	for id, qosData := range smPolicyDecision.GetQosDecs() {
		logger.QosLog.Infof("QoSData ID=%s, DefQosFlowIndication=%v, 5QI=%d", id, qosData.GetDefQosFlowIndication(), qosData.GetVar5qi())
		if qosData.GetDefQosFlowIndication() {
			return qosData
		}
	}

	// Reported, not fatal. A decision with no default flow is a decision this SMF cannot build a
	// session from, and the caller says so for that session -- ending the process takes down every
	// other session with it.
	logger.QosLog.Errorln("default Qos Data not received from PCF")

	return nil
}

// GetCommittedDefaultQosData returns the default QoS flow from what the session has committed,
// for the paths that rebuild the user plane with no policy update in hand: reverting an
// undelivered modification discards the update first, and the committed state is then the only
// description of the session there is.
func GetCommittedDefaultQosData(smCtxtPolData *SmCtxtPolicyData) *models.QosData {
	for _, qosData := range smCtxtPolData.SmCtxtQosData.QosData {
		if qosData.GetDefQosFlowIndication() {
			return qosData
		}
	}

	return nil
}

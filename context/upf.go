// SPDX-FileCopyrightText: 2022-present Intel Corporation
// SPDX-FileCopyrightText: 2021 Open Networking Foundation <info@opennetworking.org>
// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"errors"
	"fmt"
	"math"
	"net"
	"reflect"
	"strconv"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/omec-project/nas/v2/nasMessage"
	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/smf/factory"
	"github.com/omec-project/smf/logger"
	"github.com/omec-project/util/idgenerator"
)

var upfPool sync.Map

type UPTunnel struct {
	PathIDGenerator *idgenerator.IDGenerator
	DataPathPool    DataPathPool
	ANInformation   struct {
		IPAddress net.IP
		TEID      uint32
	}
}

type UPFStatus int

const (
	NotAssociated          UPFStatus = 0
	AssociatedSettingUp    UPFStatus = 1
	AssociatedSetUpSuccess UPFStatus = 2
)

func (s UPFStatus) String() string {
	switch s {
	case NotAssociated:
		return "NotAssociated"
	case AssociatedSettingUp:
		return "AssociatedSettingUp"
	case AssociatedSetUpSuccess:
		return "AssociatedSetUpSuccess"
	default:
		return "invalid"
	}
}

type RecoveryTimeStamp struct {
	RecoveryTimeStamp time.Time
}

type UPF struct {
	SNssaiInfos        []SnssaiUPFInfo
	N3Interfaces       []UPFInterfaceInfo
	N9Interfaces       []UPFInterfaceInfo
	UPFunctionFeatures *UPFunctionFeatures

	pdrPool        sync.Map
	farPool        sync.Map
	barPool        sync.Map
	qerPool        sync.Map
	urrPool        sync.Map
	pdrIDGenerator *idgenerator.IDGenerator
	farIDGenerator *idgenerator.IDGenerator
	barIDGenerator *idgenerator.IDGenerator
	urrIDGenerator *idgenerator.IDGenerator
	qerIDGenerator *idgenerator.IDGenerator

	RecoveryTimeStamp RecoveryTimeStamp
	NodeID            NodeID
	UPFStatus         UPFStatus
	// SessionsRetained records whether the node set PSREI in its answer to the association this
	// element holds: that it kept the PFCP sessions of the association before it (TS 29.244 clause
	// 6.2.6.2.2). Without it the node deleted them, whatever its recovery timestamp says. Set with
	// UPFStatus and RecoveryTimeStamp, under UpfLock.
	SessionsRetained bool
	// AssociationSetupSentAt records when UPFStatus last became AssociatedSettingUp, so a
	// lost or delayed response can be detected and the association retried instead of the
	// UPF being stuck in that state forever.
	AssociationSetupSentAt time.Time
	uuid                   uuid.UUID
	Port                   uint16
	NHeartBeat             uint8

	// lock
	UpfLock sync.RWMutex
}

// UPFSelectionParams ... parameters for upf selection
type UPFSelectionParams struct {
	Dnn    string
	SNssai *SNssai
	Dnai   string
}

// UPFInterfaceInfo store the UPF interface information
type UPFInterfaceInfo struct {
	NetworkInstance       string
	EndpointFQDN          string
	IPv4EndPointAddresses []net.IP
	IPv6EndPointAddresses []net.IP
}

// NewUPFInterfaceInfo parse the InterfaceUpfInfoItem to generate UPFInterfaceInfo
func NewUPFInterfaceInfo(i *factory.InterfaceUpfInfoItem) *UPFInterfaceInfo {
	interfaceInfo := new(UPFInterfaceInfo)

	interfaceInfo.IPv4EndPointAddresses = make([]net.IP, 0)
	interfaceInfo.IPv6EndPointAddresses = make([]net.IP, 0)

	logger.CtxLog.Infoln("endpoints:", i.Endpoints)

	for _, endpoint := range i.Endpoints {
		eIP := net.ParseIP(endpoint)
		if eIP == nil {
			interfaceInfo.EndpointFQDN = endpoint
		} else if eIPv4 := eIP.To4(); eIPv4 == nil {
			interfaceInfo.IPv6EndPointAddresses = append(interfaceInfo.IPv6EndPointAddresses, eIP)
		} else {
			interfaceInfo.IPv4EndPointAddresses = append(interfaceInfo.IPv4EndPointAddresses, eIPv4)
		}
	}

	interfaceInfo.NetworkInstance = i.NetworkInstance

	return interfaceInfo
}

// *** add unit test ***//
// IP returns the IP of the user plane IP information of the pduSessType
func (i *UPFInterfaceInfo) IP(pduSessType uint8) (net.IP, error) {
	if (pduSessType == nasMessage.PDUSessionTypeIPv4 || pduSessType == nasMessage.PDUSessionTypeIPv4IPv6) && len(i.IPv4EndPointAddresses) != 0 {
		return i.IPv4EndPointAddresses[0].To4(), nil
	}

	if (pduSessType == nasMessage.PDUSessionTypeIPv6 || pduSessType == nasMessage.PDUSessionTypeIPv4IPv6) && len(i.IPv6EndPointAddresses) != 0 {
		return i.IPv6EndPointAddresses[0], nil
	}

	if i.EndpointFQDN != "" {
		if resolvedAddr, err := net.ResolveIPAddr("ip", i.EndpointFQDN); err != nil {
			logger.CtxLog.Errorf("resolve addr [%s] failed", i.EndpointFQDN)
		} else {
			switch pduSessType {
			case nasMessage.PDUSessionTypeIPv4:
				return resolvedAddr.IP.To4(), nil
			case nasMessage.PDUSessionTypeIPv6:
				return resolvedAddr.IP.To16(), nil
			default:
				v4addr := resolvedAddr.IP.To4()
				if v4addr != nil {
					return v4addr, nil
				} else {
					return resolvedAddr.IP.To16(), nil
				}
			}
		}
	}

	return nil, errors.New("not matched ip address")
}

func (upfSelectionParams *UPFSelectionParams) String() string {
	str := ""
	Dnn := upfSelectionParams.Dnn
	if Dnn != "" {
		str += fmt.Sprintf("Dnn: %s\n", Dnn)
	}

	SNssai := upfSelectionParams.SNssai
	if SNssai != nil {
		str += fmt.Sprintf("Sst: %d, Sd: %s\n", int(SNssai.Sst), SNssai.Sd)
	}

	Dnai := upfSelectionParams.Dnai
	if Dnai != "" {
		str += fmt.Sprintf("DNAI: %s\n", Dnai)
	}

	return str
}

// UUID return this UPF UUID (allocate by SMF in this time)
// Maybe allocate by UPF in future
func (upf *UPF) UUID() string {
	uuid := upf.uuid.String()
	return uuid
}

func NewUPTunnel() (tunnel *UPTunnel) {
	tunnel = &UPTunnel{
		DataPathPool:    make(DataPathPool),
		PathIDGenerator: idgenerator.NewGenerator(1, 2147483647),
	}

	return
}

// *** add unit test ***//
func (upTunnel *UPTunnel) AddDataPath(dataPath *DataPath) {
	pathID, err := upTunnel.PathIDGenerator.Allocate()
	if err != nil {
		logger.CtxLog.Warnf("allocate pathID error: %+v", err)
		return
	}

	upTunnel.DataPathPool[pathID] = dataPath
}

// *** add unit test ***//
// NewUPF returns a new UPF context in SMF
func NewUPF(nodeID *NodeID, ifaces []factory.InterfaceUpfInfoItem) (upf *UPF) {
	upf = new(UPF)
	upf.uuid = uuid.New()

	// Initialize context
	upf.UPFStatus = NotAssociated
	upf.NodeID = *nodeID
	upf.pdrIDGenerator = idgenerator.NewGenerator(1, math.MaxUint16)
	upf.farIDGenerator = idgenerator.NewGenerator(1, math.MaxUint32)
	upf.barIDGenerator = idgenerator.NewGenerator(1, math.MaxUint8)
	upf.qerIDGenerator = idgenerator.NewGenerator(1, math.MaxUint32)
	upf.urrIDGenerator = idgenerator.NewGenerator(1, math.MaxUint32)

	upf.N3Interfaces = make([]UPFInterfaceInfo, 0)
	upf.N9Interfaces = make([]UPFInterfaceInfo, 0)

	for _, iface := range ifaces {
		upIface := NewUPFInterfaceInfo(&iface)

		switch iface.InterfaceType {
		case models.UPINTERFACETYPE_N3:
			upf.N3Interfaces = append(upf.N3Interfaces, *upIface)
		case models.UPINTERFACETYPE_N9:
			upf.N9Interfaces = append(upf.N9Interfaces, *upIface)
		}
	}

	// Published last: the heartbeat loop ranges the pool, and a record stored before it was
	// initialised could be read half-made. The store is what orders these writes before any
	// reader's load.
	upfPool.Store(upf.UUID(), upf)
	return upf
}

// OnRestart is called when a UPF is observed to have restarted, with the node identity and the
// recovery state that was observed.
//
// It is a hook rather than a direct call because the restoration lives in the producer package,
// which reaches the PFCP adapter through pfcp/message; the adapter calling producer directly would
// close that cycle. Both the native and the adapter datapath set it through this one variable so
// that a restart is acted on the same way whichever of the two is in use.
//
// The recovery state is passed because several exchanges can carry the same restart -- a liveness
// response and the re-association that follows it, seconds apart. It is what tells one restart from
// the next; without it, a second observation cannot be distinguished from a node that has restarted
// twice, and the two restorations displace each other.
var OnRestart func(nodeID NodeID, recovery time.Time)

// HasRestarted reports whether a recovery timestamp just received differs from the one already held
// for this UPF, which is the only evidence that the UPF lost its state.
//
// A UPF that has merely stopped answering — a liveness timeout, an exhausted retry count, a
// transition to NotAssociated — still holds every rule installed on it. Treating that as a restart
// would re-install sessions over forwarding state that is working. A zero held value means this SMF
// has not seen the UPF before, which is a first association rather than a restart.
//
// Compared at second granularity, and with Unix rather than !=. A PFCP recovery timestamp carries
// whole seconds since the epoch and nothing finer, so anything below a second is not information
// the peer sent. Comparing time.Time values with != also compares their monotonic reading and
// location, which makes two timestamps describing the same second differ for reasons that have
// nothing to do with the UPF.
//
// Which sites are restart evidence, and which are not, as of this change:
//
//	restart evidence -- a received recovery timestamp, compared before the held value is replaced
//	  pfcp/handler/handler.go   heartbeat response, association setup request, association setup response
//	  pfcp/adapter/adapter.go   heartbeat response, association setup response
//
//	NOT restart evidence -- the peer stopped answering, or this is a first association
//	  pfcp/handler/handler.go   UPFStatus = NotAssociated on a heartbeat with no known UPF
//	  pfcp/adapter/adapter.go   UPFStatus = NotAssociated on heartbeat failure
//	  context/upf.go            UPFStatus = NotAssociated at construction
//
// Wiring restoration to the second group would re-install sessions on a node that never lost them.
// HeldRecovery returns the recovery timestamp this element holds for the node: the one the
// association handlers last recorded, which identifies the incarnation it is associated with.
func (upf *UPF) HeldRecovery() time.Time {
	upf.UpfLock.RLock()
	defer upf.UpfLock.RUnlock()
	return upf.RecoveryTimeStamp.RecoveryTimeStamp
}

// AssociatedIncarnation returns the recovery timestamp of the incarnation of the node this element
// is associated with, whether it is associated at all, and whether that association retained the
// sessions of the one before it, read together under UpfLock.
//
// The held timestamp alone does not identify that incarnation. A heartbeat that reports a restart
// marks the node NotAssociated but leaves the previous incarnation's timestamp held until the
// re-association replaces it, so in between it names an incarnation that no longer exists.
func (upf *UPF) AssociatedIncarnation() (recovery time.Time, associated, retained bool) {
	upf.UpfLock.RLock()
	defer upf.UpfLock.RUnlock()
	return upf.RecoveryTimeStamp.RecoveryTimeStamp, upf.UPFStatus == AssociatedSetUpSuccess, upf.SessionsRetained
}

func (upf *UPF) HasRestarted(received time.Time) bool {
	held := upf.RecoveryTimeStamp.RecoveryTimeStamp
	if held.IsZero() {
		return false
	}
	return received.Unix() != held.Unix()
}

// *** add unit test ***//
// GetInterface return the UPFInterfaceInfo that match input cond
//
// It reads the interfaces under UpfLock, because a configuration update replaces them on a UPF
// that returns to the configuration while its sessions use it. The lists are only ever replaced,
// never changed in place, so the entry returned stays as it was read.
func (upf *UPF) GetInterface(interfaceType models.UPInterfaceType, dnn string) *UPFInterfaceInfo {
	upf.UpfLock.RLock()
	defer upf.UpfLock.RUnlock()
	switch interfaceType {
	case models.UPINTERFACETYPE_N3:
		n3Interfaces := upf.N3Interfaces
		for i, iface := range n3Interfaces {
			logger.CtxLog.Debugf("checking N3 interface %d: NetworkInstance: %s, Requested DNN: %s", i, iface.NetworkInstance, dnn)
			if iface.NetworkInstance == dnn {
				return &n3Interfaces[i]
			}
		}
	case models.UPINTERFACETYPE_N9:
		n9Interfaces := upf.N9Interfaces
		for i, iface := range n9Interfaces {
			logger.CtxLog.Debugf("checking N9 interface %d: NetworkInstance: %s, Requested DNN: %s", i, iface.NetworkInstance, dnn)
			if iface.NetworkInstance == dnn {
				return &n9Interfaces[i]
			}
		}
	}
	return nil
}

// PFCPPort is the port the UPF's PFCP messages are sent to, for a caller that does not hold
// UpfLock. A configuration update writes it under that lock when the UPF returns to the
// configuration while its sessions use it.
func (upf *UPF) PFCPPort() uint16 {
	upf.UpfLock.RLock()
	defer upf.UpfLock.RUnlock()
	return upf.Port
}

func (upf *UPF) PFCPAddr() *net.UDPAddr {
	return &net.UDPAddr{
		IP:   upf.NodeID.ResolveNodeIdToIp(),
		Port: int(DefaultPfcpPort),
	}
}

// *** add unit test ***//
func RetrieveUPFNodeByNodeID(nodeID NodeID) *UPF {
	var targetUPF *UPF = nil
	upfPool.Range(func(key, value any) bool {
		curUPF := value.(*UPF)
		if curUPF.NodeID.NodeIdType != nodeID.NodeIdType &&
			(curUPF.NodeID.NodeIdType == NodeIdTypeFqdn || nodeID.NodeIdType == NodeIdTypeFqdn) {
			curUPFNodeIdIP := curUPF.NodeID.ResolveNodeIdToIp().To4()
			nodeIdIP := nodeID.ResolveNodeIdToIp().To4()
			logger.CtxLog.Debugf("retrieveUPF - upfNodeIdIP:[%+v], nodeIdIP:[%+v]", curUPFNodeIdIP, nodeIdIP)
			if reflect.DeepEqual(curUPFNodeIdIP, nodeIdIP) {
				targetUPF = curUPF
				return false
			}
		} else if reflect.DeepEqual(curUPF.NodeID, nodeID) {
			targetUPF = curUPF
			return false
		}
		return true
	})
	logger.CtxLog.Debugf("retrieveUPF - targetUPF:[%+v]", targetUPF)
	return targetUPF
}

// RegisteredUPFs returns every UPF record the SMF holds, whether or not the current
// configuration uses it.
func RegisteredUPFs() []*UPF {
	var upfs []*UPF
	upfPool.Range(func(_, value any) bool {
		upfs = append(upfs, value.(*UPF))
		return true
	})
	return upfs
}

// findUPFByNodeID returns the UPF registered under exactly this NodeID, or nil.
// Unlike RetrieveUPFNodeByNodeID it never resolves names: it is called while the
// SMF context lock is held.
func findUPFByNodeID(nodeID NodeID) *UPF {
	var found *UPF
	upfPool.Range(func(_, value any) bool {
		if upf := value.(*UPF); upf.NodeID.Equal(nodeID) {
			found = upf
			return false
		}
		return true
	})
	return found
}

// *** add unit test ***//
func RemoveUPFNodeByNodeID(nodeID NodeID) bool {
	upfID := ""
	upfPool.Range(func(key, value any) bool {
		upfID = key.(string)
		upf := value.(*UPF)
		if upf.NodeID.NodeIdType != nodeID.NodeIdType &&
			(upf.NodeID.NodeIdType == NodeIdTypeFqdn || nodeID.NodeIdType == NodeIdTypeFqdn) {
			upfNodeIdIP := upf.NodeID.ResolveNodeIdToIp().To4()
			nodeIdIP := nodeID.ResolveNodeIdToIp().To4()
			logger.CtxLog.Debugf("removeUPF - upfNodeIdIP:[%+v], nodeIdIP:[%+v]", upfNodeIdIP, nodeIdIP)
			if reflect.DeepEqual(upfNodeIdIP, nodeIdIP) {
				return false
			}
		} else if reflect.DeepEqual(upf.NodeID, nodeID) {
			return false
		}
		upfID = ""
		return true
	})

	if upfID != "" {
		upfPool.Delete(upfID)
		return true
	}
	return false
}

func (upf *UPF) GetUPFIP() string {
	upfIP := upf.NodeID.ResolveNodeIdToIp().String()
	return upfIP
}

func (upf *UPF) GetUPFID() string {
	upInfo := GetUserPlaneInformation()
	upfIP := upf.NodeID.ResolveNodeIdToIp().String()
	return upInfo.GetUPFIDByIP(upfIP)
}

func (upf *UPF) pdrID() (uint16, error) {
	if upf.UPFStatus != AssociatedSetUpSuccess {
		err := fmt.Errorf("this upf not associate with smf")
		return 0, err
	}

	var pdrID uint16
	if tmpID, err := upf.pdrIDGenerator.Allocate(); err != nil {
		return 0, err
	} else {
		pdrID = uint16(tmpID)
	}

	return pdrID, nil
}

func (upf *UPF) farID() (uint32, error) {
	if upf.UPFStatus != AssociatedSetUpSuccess {
		err := fmt.Errorf("this upf not associate with smf")
		return 0, err
	}

	var farID uint32
	if tmpID, err := upf.farIDGenerator.Allocate(); err != nil {
		return 0, err
	} else {
		farID = uint32(tmpID)
	}

	return farID, nil
}

func (upf *UPF) barID() (uint8, error) {
	if upf.UPFStatus != AssociatedSetUpSuccess {
		err := fmt.Errorf("this upf not associate with smf")
		return 0, err
	}

	var barID uint8
	if tmpID, err := upf.barIDGenerator.Allocate(); err != nil {
		return 0, err
	} else {
		barID = uint8(tmpID)
	}

	return barID, nil
}

func (upf *UPF) qerID() (uint32, error) {
	if upf.UPFStatus != AssociatedSetUpSuccess {
		err := fmt.Errorf("this upf not associate with smf")
		return 0, err
	}

	var qerID uint32
	if tmpID, err := upf.qerIDGenerator.Allocate(); err != nil {
		return 0, err
	} else {
		qerID = uint32(tmpID)
	}

	return qerID, nil
}

func (upf *UPF) BuildCreatePdrFromPccRule(rule *models.PccRule) (*PDR, error) {
	var pdr *PDR
	var err error

	// Flow information is optional in TS 29.512 table 5.6.2.6-1: a PCC rule may identify an
	// application instead of a flow, and the PCF sends one with no flowInfos at all. Reading the
	// first entry regardless took the SMF down while the tunnel was being built for such a rule.
	// Refused before a PDR is allocated, so a rule this cannot describe costs no PDR ID and no
	// FAR from the pools.
	if len(rule.GetFlowInfos()) == 0 {
		return nil, fmt.Errorf("PCC rule %s carries no flow information", rule.GetPccRuleId())
	}

	// create empty PDR
	if pdr, err = upf.AddPDR(); err != nil {
		return nil, err
	}

	// SDF Filter
	sdfFilter := SDFFilter{}

	// First Flow
	flow := rule.GetFlowInfos()[0]

	// Flow Description
	if flow.GetFlowDescription() != "" {
		sdfFilter.Fd = true
		sdfFilter.FlowDescription = []byte(flow.GetFlowDescription())
		sdfFilter.LengthOfFlowDescription = uint16(len(sdfFilter.FlowDescription))
		if id, err := strconv.ParseUint(flow.GetPackFiltId(), 10, 32); err != nil {
			return nil, err
		} else {
			sdfFilter.SdfFilterId = uint32(id)
		}
	}

	// ToS Traffic Class
	if flow.HasTosTrafficClass() {
		sdfFilter.Ttc = true
		sdfFilter.TosTrafficClass = []byte(flow.GetTosTrafficClass())
	}

	// Flow Label
	if flow.HasFlowLabel() {
		sdfFilter.Fl = true
		sdfFilter.FlowLabel = []byte(flow.GetFlowLabel())
	}

	// Security Parameter Index
	if flow.HasSpi() {
		sdfFilter.Spi = true
		sdfFilter.SecurityParameterIndex = []byte(flow.GetSpi())
	}

	pdi := PDI{
		SDFFilter: &sdfFilter,
	}

	pdr.PDI = pdi
	// A negative precedence is out of a PDR's unsigned range, and converted it wrapped to about 4
	// billion and put the rule last. Left zero it reads as unset, and the tunnel build gives the PDR
	// its default.
	if precedence := rule.GetPrecedence(); precedence > 0 {
		pdr.Precedence = uint32(precedence)
	}

	return pdr, nil
}

func (upf *UPF) AddPDR() (*PDR, error) {
	if upf.UPFStatus != AssociatedSetUpSuccess {
		err := fmt.Errorf("this upf do not associate with smf")
		return nil, err
	}

	pdr := new(PDR)
	if PDRID, err := upf.pdrID(); err != nil {
		return nil, err
	} else {
		pdr.PDRID = PDRID
		upf.pdrPool.Store(pdr.PDRID, pdr)
	}

	if newFAR, err := upf.AddFAR(); err != nil {
		return nil, err
	} else {
		pdr.FAR = newFAR
	}

	return pdr, nil
}

func (upf *UPF) AddFAR() (*FAR, error) {
	if upf.UPFStatus != AssociatedSetUpSuccess {
		err := fmt.Errorf("this upf do not associate with smf")
		return nil, err
	}

	far := new(FAR)
	// set default FAR action to drop
	far.ApplyAction.Drop = true
	if FARID, err := upf.farID(); err != nil {
		return nil, err
	} else {
		far.FARID = FARID
		upf.farPool.Store(far.FARID, far)
	}

	return far, nil
}

func (upf *UPF) AddBAR() (*BAR, error) {
	if upf.UPFStatus != AssociatedSetUpSuccess {
		err := fmt.Errorf("this upf do not associate with smf")
		return nil, err
	}

	bar := new(BAR)
	if BARID, err := upf.barID(); err != nil {
	} else {
		bar.BARID = BARID
		upf.barPool.Store(bar.BARID, bar)
	}

	return bar, nil
}

func (upf *UPF) AddQER() (*QER, error) {
	if upf.UPFStatus != AssociatedSetUpSuccess {
		err := fmt.Errorf("this upf do not associate with smf")
		return nil, err
	}

	qer := new(QER)
	if QERID, err := upf.qerID(); err != nil {
	} else {
		qer.QERID = QERID
		upf.qerPool.Store(qer.QERID, qer)
	}

	return qer, nil
}

// AddURR allocates a URR from this UPF's pool for rating group ratingGroup.
func (upf *UPF) AddURR(ratingGroup uint32) (*URR, error) {
	if upf.UPFStatus != AssociatedSetUpSuccess {
		return nil, fmt.Errorf("this upf do not associate with smf")
	}

	id, err := upf.urrIDGenerator.Allocate()
	if err != nil {
		return nil, fmt.Errorf("allocate a URR ID: %w", err)
	}

	urr := &URR{URRID: uint32(id), RatingGroup: ratingGroup}
	upf.urrPool.Store(urr.URRID, urr)

	return urr, nil
}

// RemoveURR returns urr's ID to this UPF's pool. A URR is shared by the PDRs of its rating group,
// so each of them may hand it back: the ID is freed only while the pool holds this URR under it,
// once, and never once the ID has gone to another URR.
func (upf *UPF) RemoveURR(urr *URR) error {
	if upf.UPFStatus != AssociatedSetUpSuccess {
		return fmt.Errorf("this upf not associate with smf")
	}

	if upf.urrPool.CompareAndDelete(urr.URRID, urr) {
		upf.urrIDGenerator.FreeID(int64(urr.URRID))
	}
	return nil
}

// HoldsURR reports whether the URR with this identifier is still allocated from this UPF's pool.
func (upf *UPF) HoldsURR(urrID uint32) bool {
	_, ok := upf.urrPool.Load(urrID)
	return ok
}

// *** add unit test ***//
func (upf *UPF) RemovePDR(pdr *PDR) (err error) {
	if upf.UPFStatus != AssociatedSetUpSuccess {
		err = fmt.Errorf("this upf not associate with smf")
		return err
	}

	upf.pdrIDGenerator.FreeID(int64(pdr.PDRID))
	upf.pdrPool.Delete(pdr.PDRID)
	return nil
}

// HoldsPDR reports whether the PDR with this identifier is still allocated from this UPF's pool.
func (upf *UPF) HoldsPDR(pdrID uint16) bool {
	_, ok := upf.pdrPool.Load(pdrID)
	return ok
}

// HoldsFAR reports whether the FAR with this identifier is still allocated from this UPF's pool.
func (upf *UPF) HoldsFAR(farID uint32) bool {
	_, ok := upf.farPool.Load(farID)
	return ok
}

// *** add unit test ***//
func (upf *UPF) RemoveFAR(far *FAR) (err error) {
	if upf.UPFStatus != AssociatedSetUpSuccess {
		err = fmt.Errorf("this upf not associate with smf")
		return err
	}

	upf.farIDGenerator.FreeID(int64(far.FARID))
	upf.farPool.Delete(far.FARID)
	return nil
}

// *** add unit test ***//
func (upf *UPF) RemoveBAR(bar *BAR) (err error) {
	if upf.UPFStatus != AssociatedSetUpSuccess {
		err = fmt.Errorf("this upf not associate with smf")
		return err
	}

	upf.barIDGenerator.FreeID(int64(bar.BARID))
	upf.barPool.Delete(bar.BARID)
	return nil
}

// *** add unit test ***//
func (upf *UPF) RemoveQER(qer *QER) (err error) {
	if upf.UPFStatus != AssociatedSetUpSuccess {
		err = fmt.Errorf("this upf not associate with smf")
		return err
	}

	upf.qerIDGenerator.FreeID(int64(qer.QERID))
	upf.qerPool.Delete(qer.QERID)
	return nil
}

func (upf *UPF) isSupportSnssai(snssai *SNssai) bool {
	for _, snssaiInfo := range upf.SNssaiInfos {
		if snssaiInfo.SNssai.Equal(snssai) {
			return true
		}
	}
	return false
}

func (upf *UPF) IsDnnConfigured(sDnn string) bool {
	// iterate through slices and check if DNN is configured

	for _, slice := range upf.SNssaiInfos {
		for _, dnn := range slice.DnnList {
			if dnn.Dnn == sDnn {
				return true
			}
		}
	}
	return false
}

// IsUpfSupportUeIpAddrAlloc UE IP addr alloc by UPF supported
func (upf *UPF) IsUpfSupportUeIpAddrAlloc() bool {
	if upf.UPFunctionFeatures != nil &&
		(upf.UPFunctionFeatures.SupportedFeatures1&UpFunctionFeatures1Ueip) == UpFunctionFeatures1Ueip {
		return true
	}

	return false
}

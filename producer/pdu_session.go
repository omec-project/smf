// SPDX-FileCopyrightText: 2022-present Intel Corporation
// SPDX-FileCopyrightText: 2021 Open Networking Foundation <info@opennetworking.org>
// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/omec-project/nas/v2"
	"github.com/omec-project/nas/v2/nasMessage"
	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/smf/consumer"
	smf_context "github.com/omec-project/smf/context"
	"github.com/omec-project/smf/lawfulintercept"
	"github.com/omec-project/smf/logger"
	"github.com/omec-project/smf/metrics"
	"github.com/omec-project/smf/msgtypes/svcmsgtypes"
	pfcp_message "github.com/omec-project/smf/pfcp/message"
	"github.com/omec-project/smf/qos"
	"github.com/omec-project/smf/smferrors"
	"github.com/omec-project/smf/transaction"
	"github.com/omec-project/smf/util"
	"github.com/omec-project/util/httpwrapper"
)

const (
	upfAssociationRetryTimeout  = 2 * time.Second
	upfAssociationRetryInterval = 50 * time.Millisecond
)

// n2SmInformationContentID names the N2 SM information part of a multipart N1N2 transfer.
const n2SmInformationContentID = "N2SmInformation"

// sendEstablishmentTransfer is the N1N2 transfer SendPduSessN1N2Transfer makes, a variable so a
// test can observe what is sent without an AMF.
var sendEstablishmentTransfer = consumer.SendN1N2TransferWithRediscovery

// ErrEstablishmentNotBuilt reports that the Establishment Accept or its N2 setup transfer could
// not be built, so nothing was sent. An Accept the radio is not asked to set up, or a setup the UE
// is not told about, leaves the UE and the RAN disagreeing about the session; the caller rejects
// the establishment and rolls it back instead.
var ErrEstablishmentNotBuilt = errors.New("establishment accept not built")

// sendAssociationSetupRequest is the association send ensureDataPathUpfAssociated makes, a variable
// so a test can observe the lock it is made under.
var sendAssociationSetupRequest = pfcp_message.SendPfcpAssociationSetupRequest

func ensureDataPathUpfAssociated(dataPath *smf_context.DataPath) error {
	for node := dataPath.FirstDPNode; node != nil; node = node.Next() {
		if node.UPF == nil {
			continue
		}

		currentUPF := smf_context.RetrieveUPFNodeByNodeID(node.UPF.NodeID)
		if currentUPF == nil {
			currentUPF = smf_context.RetrieveUPFNodeByNodeID(*smf_context.NewNodeID(node.GetNodeIP()))
		}
		if currentUPF != nil {
			node.UPF = currentUPF
		}

		node.UPF.UpfLock.RLock()
		status := node.UPF.UPFStatus
		node.UPF.UpfLock.RUnlock()
		if status == smf_context.AssociatedSetUpSuccess {
			continue
		}

		// Sent under UpfLock, as probeUpf sends it. With the UPF adapter the response is handled
		// synchronously inside this call, and its handler relies on the caller's lock
		// (HandleAdapterPfcpRsp): without it, the UPF is marked associated before the new recovery
		// timestamp is held, and an establishment acknowledged in between records the previous
		// incarnation's -- so restoration re-establishes it over itself.
		node.UPF.UpfLock.Lock()
		err := sendAssociationSetupRequest(node.UPF.NodeID, node.UPF.Port)
		node.UPF.UpfLock.Unlock()
		if err != nil {
			return fmt.Errorf("send PFCP Association Setup Request to UPF %s failed: %w", node.GetNodeIP(), err)
		}

		deadline := time.Now().Add(upfAssociationRetryTimeout)
		for time.Now().Before(deadline) {
			currentUPF = smf_context.RetrieveUPFNodeByNodeID(node.UPF.NodeID)
			if currentUPF == nil {
				currentUPF = smf_context.RetrieveUPFNodeByNodeID(*smf_context.NewNodeID(node.GetNodeIP()))
			}
			if currentUPF != nil {
				node.UPF = currentUPF
			}

			node.UPF.UpfLock.RLock()
			status = node.UPF.UPFStatus
			node.UPF.UpfLock.RUnlock()
			if status == smf_context.AssociatedSetUpSuccess {
				break
			}
			time.Sleep(upfAssociationRetryInterval)
		}

		if status != smf_context.AssociatedSetUpSuccess {
			return fmt.Errorf("UPF %s not associated after PFCP association retry", node.GetNodeIP())
		}
	}

	return nil
}

func formContextCreateErrRsp(httpStatus int, problemBody models.ExtProblemDetails) *httpwrapper.Response {
	jsonData := models.NewSmContextCreateError(problemBody)
	responseBody := models.NewPostSmContexts400Response()
	responseBody.SetJsonData(*jsonData)
	return &httpwrapper.Response{
		Header: nil,
		Status: httpStatus,
		Body:   responseBody,
	}
}

// rejectEstablishment refuses a PDU session establishment and reports the refusal
// to the LI subsystem, which emits an SMFUnsuccessfulProcedure xIRI if the
// subscriber is under an active warrant.
//
// It exists so the two cannot come apart: every non-test GeneratePDUSessionEstablishmentReject
// call in this package goes through it, and TestEveryEstablishmentRejectIsReported fails on
// one inside a function body of a non-test file. The LI call is a no-op for an untasked subscriber and cannot fail
// the rejection — see lawfulintercept.reportUnsuccessful.
//
// The cause passed to LI is read from the same errors table the reject is built
// from, so the record and the wire cannot disagree about why the session failed.
func rejectEstablishment(smContext *smf_context.SMContext, cause string) *httpwrapper.Response {
	rsp := smContext.GeneratePDUSessionEstablishmentReject(cause)
	lawfulintercept.ReportEstablishmentReject(smContext, smferrors.ErrorCause[cause])
	return rsp
}

func HandlePduSessionContextReplacement(smCtxtRef string) error {
	smCtxt := smf_context.GetSMContext(smCtxtRef)

	if smCtxt != nil {
		smCtxt.SubPduSessLog.Warn("PDUSessionSMContextCreate, old context exist, purging")
		smCtxt.SMLock.Lock()

		smCtxt.LocalPurged.Store(true)

		// Lawful Interception IRI-POI: this ends the session as surely as a release
		// does, so it owes the same two things. The record, because an agency that
		// sees signalling stop cannot otherwise tell a session that ended from a
		// subject who went quiet. And the withdrawal, because a trigger left
		// installed keeps this CC-TF sending keepalives to that POI — which is
		// exactly what stops the POI's fail-safe from ever reclaiming it, so
		// interception would outlive the session with every party behaving as
		// designed and nothing reporting a fault. Before RemoveSMContext, while the
		// session can still be read. Silent no-op unless LI is configured.
		reportAndUntask(smCtxt)

		// Disassociate ctxt from any look-ups(Report-Req from UPF shouldn't get this context)
		// RemoveSMContextLocked already transitions to SmStateRelease, which publishes the Kafka
		// event; publishing again here would duplicate it. The Locked variant is used, not
		// RemoveSMContext, because SMLock is already held above and it is not reentrant.
		smf_context.RemoveSMContextLocked(smCtxt)

		// check if PCF session set, send release(Npcf_SMPolicyControl_Delete)
		// TODO: not done as part of ctxt release

		// Check if UPF session set, send release
		if smCtxt.Tunnel != nil {
			releaseTunnel(smCtxt)
		}

		smCtxt.SMLock.Unlock()
	}

	return nil
}

// ReleaseRestoredSession releases a session read back from the datastore that is not to be served:
// its subscriber is establishing its PDU session ID again, or a later session for that PDU session
// superseded it. As for an in-memory replacement, the context is removed and its PFCP sessions are
// deleted without waiting for the answers.
func ReleaseRestoredSession(smContext *smf_context.SMContext) {
	smContext.SMLock.Lock()
	defer smContext.SMLock.Unlock()

	smContext.LocalPurged.Store(true)

	// Lawful Interception IRI-POI: the session ends here as it does on an in-memory replacement,
	// and owes the same record and withdrawal. A stored session is reportable however its
	// establishment was reported: the flag that would say so is not stored. Before
	// RemoveSMContextLocked and releaseTunnel, while the session's tunnel and PFCP contexts can
	// still be read. Silent no-op unless LI is configured.
	reportAndUntask(smContext)

	smf_context.RemoveSMContextLocked(smContext)
	if smContext.Tunnel != nil {
		releaseTunnel(smContext)
	}
}

func HandlePDUSessionSMContextCreate(eventData any) error {
	txn := eventData.(*transaction.Transaction)
	request := txn.Req.(models.PostSmContextsRequest)
	smContext := txn.Ctxt.(*smf_context.SMContext)

	// GSM State
	// PDU Session Establishment Accept/Reject
	response := models.NewPostSmContexts201Response()
	response.SetJsonData(*models.NewSmContextCreatedData())

	// Check has PDU Session Establishment Request
	logger.PduSessLog.Debugf("PDUSessionSMContextCreate, request: %+v", request)
	if !request.HasBinaryDataN1SmMessage() {
		smContext.SubPduSessLog.Errorln("PDUSessionSMContextCreate, missing N1 SM message payload")
		txn.Rsp = formContextCreateErrRsp(http.StatusForbidden, smferrors.N1SmError)
		return fmt.Errorf("MissingN1SmMessage")
	}
	m := nas.NewMessage()
	fileBytes, err := io.ReadAll(request.GetBinaryDataN1SmMessage())
	if err != nil {
		smContext.SubPduSessLog.Errorf("failed to read file: %v", err)
	}
	if err := m.GsmMessageDecode(&fileBytes); err != nil ||
		m.GsmHeader.GetMessageType() != nas.MsgTypePDUSessionEstablishmentRequest {
		logger.PduSessLog.Errorln("PDUSessionSMContextCreate, GsmMessageDecode Error:", err)

		txn.Rsp = formContextCreateErrRsp(http.StatusForbidden, smferrors.N1SmError)
		return fmt.Errorf("GsmMsgDecodeError")
	}

	// Record the procedure transaction identity as soon as the request is decoded, because the
	// reject builders read it from the SM context and several refusals below are raised before
	// HandlePDUSessionEstablishmentRequest, which is otherwise the only place it is stored. A
	// rejection carrying an unassigned PTI is one the UE must ignore per TS 24.501 clause 7.3.1,
	// UE procedures item e), so those refusals would reach the UE and be discarded.
	smContext.Pti = m.PDUSessionEstablishmentRequest.GetPTI()

	createData, _ := request.GetJsonDataOk()

	// Create SM context
	// smContext := smf_context.NewSMContext(createData.Supi, createData.PduSessionId)
	smContext.SubPduSessLog.Debugln("PDUSessionSMContextCreate, SM context created")
	// smContext.ChangeState(smf_context.SmStateActivePending)
	smContext.SubCtxLog.Debugln("PDUSessionSMContextCreate, SMContextState change state:", smContext.SMContextState.String())
	// Under SMLock: the context is already in the pool, and a Lawful Interception scan of
	// established sessions reads the subscriber identities SetCreateData writes.
	smContext.SMLock.Lock()
	defer smContext.SMLock.Unlock()

	smContext.SetCreateData(createData)
	smContext.SmStatusNotifyUri = createData.GetSmContextStatusUri()

	// DNN Information from config
	smContext.DNNInfo = smf_context.RetrieveDnnInformation(createData.GetSNssai(), createData.GetDnn())
	if smContext.DNNInfo == nil {
		smContext.SubPduSessLog.Errorf("PDUSessionSMContextCreate, S-NSSAI[sst: %d, sd: %s] DNN[%s] not matched DNN Config",
			createData.SNssai.GetSst(), createData.SNssai.GetSd(), createData.GetDnn())
		txn.Rsp = rejectEstablishment(smContext, "DnnNotSupported")
		return fmt.Errorf("SnssaiError")
	}

	// Query UDM
	if problemDetails, err := consumer.SendNFDiscoveryUDM(); err != nil {
		smContext.SubPduSessLog.Errorf("PDUSessionSMContextCreate, send NF Discovery Serving UDM Error[%+v]", err)
		txn.Rsp = rejectEstablishment(smContext, "UDMDiscoveryFailure")
		return fmt.Errorf("UdmError")
	} else if problemDetails != nil {
		smContext.SubPduSessLog.Errorf("PDUSessionSMContextCreate, send NF Discovery Serving UDM Problem[%+v]", problemDetails)
		txn.Rsp = rejectEstablishment(smContext, "UDMDiscoveryFailure")
		return fmt.Errorf("UdmError")
	} else {
		smContext.SubPduSessLog.Debugf("PDUSessionSMContextCreate, send NF Discovery Serving UDM Successful")
	}

	// IP Allocation
	if ip, err := smContext.DNNInfo.UeIPAllocator.Allocate(smContext.Supi); err != nil {
		smContext.SubPduSessLog.Errorln("PDUSessionSMContextCreate, failed allocate IP address: ", err)
		txn.Rsp = rejectEstablishment(smContext, "IpAllocError")
		return fmt.Errorf("IpAllocError")
	} else {
		smContext.PDUAddress = &smf_context.UeIpAddr{
			Ip:          ip,
			UpfProvided: false,
			Static:      smContext.DNNInfo.UeIPAllocator.StaticIpForImsi(smContext.Supi) != nil,
		}
		smContext.SubPduSessLog.Debugf("PDUSessionSMContextCreate, IP alloc success IP[%s]",
			smContext.PDUAddress.Ip.String())
	}

	// UDM-Fetch Subscription Data based on servingnetwork.plmn and dnn, snssai
	smPlmnID := models.NewPlmnIdNidWithDefaults()
	if createData.ServingNetwork.HasNid() {
		*smPlmnID = createData.GetServingNetwork()
	} else {
		smContext.SubPduSessLog.Warnln("ServingNetwork not received from AMF, so taking from guami")
		*smPlmnID = createData.Guami.GetPlmnId()
	}
	smfSelf := smf_context.SMF_Self()
	SubscriberDataManagementClient := smfSelf.SubscriberDataManagementClient
	metrics.IncrementSvcUdmMsgStats(smf_context.SMF_Self().NfInstanceID, string(svcmsgtypes.SmSubscriptionDataRetrieval), "Out", "", "")

	apiGetSmDataRequest := SubscriberDataManagementClient.SessionManagementSubscriptionDataRetrievalAPI.
		GetSmData(context.Background(), smContext.Supi)
	apiGetSmDataRequest = apiGetSmDataRequest.Dnn(createData.GetDnn())
	apiGetSmDataRequest = apiGetSmDataRequest.PlmnId(models.PlmnId{Mcc: smPlmnID.GetMcc(), Mnc: smPlmnID.GetMnc()})
	apiGetSmDataRequest = apiGetSmDataRequest.SingleNssai(*smContext.Snssai)

	if sessSubData, rsp, err := SubscriberDataManagementClient.SessionManagementSubscriptionDataRetrievalAPI.
		GetSmDataExecute(apiGetSmDataRequest); err != nil {
		if rsp != nil && rsp.StatusCode == http.StatusOK {
			rawBody, bodyErr := io.ReadAll(rsp.Body)
			if bodyErr != nil {
				smContext.SubPduSessLog.Warnln(bodyErr)
			} else {
				rsp.Body = io.NopCloser(bytes.NewBuffer(rawBody))
				var individualSmSubsData []models.SessionManagementSubscriptionData
				if unmarshalErr := json.Unmarshal(rawBody, &individualSmSubsData); unmarshalErr == nil {
					fallbackResponse := models.ArrayOfSessionManagementSubscriptionDataAsSmSubsData(&individualSmSubsData)
					sessSubData = &fallbackResponse
					err = nil
				} else {
					smContext.SubPduSessLog.Warnln(unmarshalErr)
				}
			}
		}
		if err == nil {
			defer func() {
				if rspCloseErr := rsp.Body.Close(); rspCloseErr != nil {
					smContext.SubPduSessLog.Errorf("PDUSessionSMContextCreate, GetSmData response body cannot close: %+v", rspCloseErr)
				}
			}()
			metrics.IncrementSvcUdmMsgStats(smfSelf.NfInstanceID, string(svcmsgtypes.SmSubscriptionDataRetrieval), "In", http.StatusText(rsp.StatusCode), "")
			slice := *sessSubData.ArrayOfSessionManagementSubscriptionData
			dnnConf := slice[0].GetDnnConfigurations()
			smContext.DnnConfiguration = dnnConf[smContext.Dnn]
			smContext.SubPduSessLog.Debugf("PDUSessionSMContextCreate, subscription data retrieved from UDM")
		} else {
			metrics.IncrementSvcUdmMsgStats(smfSelf.NfInstanceID, string(svcmsgtypes.SmSubscriptionDataRetrieval), "In", http.StatusText(rsp.StatusCode), err.Error())
			smContext.SubPduSessLog.Errorln("PDUSessionSMContextCreate, get SessionManagementSubscriptionData error: ", err)
			txn.Rsp = rejectEstablishment(smContext, "SubscriptionDataFetchError")
			return fmt.Errorf("SubscriptionError")
		}
	} else {
		defer func() {
			if rspCloseErr := rsp.Body.Close(); rspCloseErr != nil {
				smContext.SubPduSessLog.Errorf("PDUSessionSMContextCreate, GetSmData response body cannot close: %+v", rspCloseErr)
			}
		}()
		if sessSubData != nil {
			metrics.IncrementSvcUdmMsgStats(smfSelf.NfInstanceID, string(svcmsgtypes.SmSubscriptionDataRetrieval), "In", http.StatusText(rsp.StatusCode), "")
			slice := *sessSubData.ArrayOfSessionManagementSubscriptionData
			dnnConf := slice[0].GetDnnConfigurations()
			smContext.DnnConfiguration = dnnConf[smContext.Dnn]
			smContext.SubPduSessLog.Debugf("PDUSessionSMContextCreate, subscription data retrieved from UDM")
		} else {
			metrics.IncrementSvcUdmMsgStats(smfSelf.NfInstanceID, string(svcmsgtypes.SmSubscriptionDataRetrieval), "In", http.StatusText(rsp.StatusCode), "NilSubscriptionData")
			smContext.SubPduSessLog.Errorln("PDUSessionSMContextCreate, SessionManagementSubscriptionData from UDM is nil")
			txn.Rsp = rejectEstablishment(smContext, "SubscriptionDataLenError")
			return fmt.Errorf("NoSubscriptionError")
		}
	}

	// Decode UE content(PCO)
	establishmentRequest := m.PDUSessionEstablishmentRequest
	if err := smContext.HandlePDUSessionEstablishmentRequest(establishmentRequest); err != nil {
		smContext.SubPduSessLog.Errorf("PDUSessionSMContextCreate, invalid PDU session establishment request: %v", err)
		if errors.Is(err, smf_context.ErrUnknownPDUSessionType) {
			txn.Rsp = rejectEstablishment(smContext, "UnknownPDUSessionType")
		} else {
			txn.Rsp = rejectEstablishment(smContext, "PDUSessionTypeIPv4OnlyAllowed")
		}
		return fmt.Errorf("invalid PDU session establishment request: %w", err)
	}

	if smContext.SelectedPDUSessionType == nasMessage.PDUSessionTypeUnstructured {
		smContext.SubPduSessLog.Errorf("Unstructured PDU Session Not Supported")
		txn.Rsp = rejectEstablishment(smContext, "UnknownPDUSessionType")
		return fmt.Errorf("unstructured PDU Session not supported")
	}

	if err := smContext.PCFSelection(); err != nil {
		smContext.SubPduSessLog.Errorf("PDUSessionSMContextCreate, send NF Discovery Serving PCF Error[%v]", err)
		txn.Rsp = rejectEstablishment(smContext, "PCFDiscoveryFailure")
		return fmt.Errorf("PcfError")
	}
	smContext.SubPduSessLog.Debugln("PDUSessionSMContextCreate, send NF Discovery Serving PCF success")

	// PCF Policy Association
	var smPolicyDecision *models.SmPolicyDecision
	metrics.IncrementSvcPcfMsgStats(smfSelf.NfInstanceID, string(svcmsgtypes.SmPolicyAssociationCreate), "Out", "", "")
	if smPolicyDecisionRsp, httpStatus, err := consumer.SendSMPolicyAssociationCreate(smContext); err != nil {
		metrics.IncrementSvcPcfMsgStats(smfSelf.NfInstanceID, string(svcmsgtypes.SmPolicyAssociationCreate), "In", http.StatusText(httpStatus), err.Error())
		smContext.SubPduSessLog.Errorln("PDUSessionSMContextCreate, SMPolicyAssociationCreate error: ", err)
		txn.Rsp = rejectEstablishment(smContext, "PCFPolicyCreateFailure")
		return fmt.Errorf("PcfAssoError")
	} else if httpStatus != http.StatusCreated {
		metrics.IncrementSvcPcfMsgStats(smfSelf.NfInstanceID, string(svcmsgtypes.SmPolicyAssociationCreate), "In", http.StatusText(httpStatus), "error")
		smContext.SubPduSessLog.Errorln("PDUSessionSMContextCreate, SMPolicyAssociationCreate http status: ", http.StatusText(httpStatus))
		txn.Rsp = rejectEstablishment(smContext, "PCFPolicyCreateFailure")
		return fmt.Errorf("PcfAssoError")
	} else {
		smContext.SubPduSessLog.Debugf("PDUSessionSMContextCreate, Policy association create success")
		smPolicyDecision = smPolicyDecisionRsp

		// smPolicyDecision = qos.TestMakeSamplePolicyDecision()
		// Derive QoS change(compare existing vs received Policy Decision)
		smContext.SubQosLog.Debugf("PDUSessionSMContextCreate, received SM policy data: %v",
			qos.SmPolicyDecisionString(smPolicyDecision))
		policyUpdates := qos.BuildSmPolicyUpdate(&smContext.SmPolicyData, smPolicyDecision)
		smContext.SubQosLog.Debugf("PDUSessionSMContextCreate, generated SM policy update: %v",
			policyUpdates)
		smContext.SmPolicyUpdates = append(smContext.SmPolicyUpdates, policyUpdates)
	}

	// dataPath selection
	smContext.Tunnel = smf_context.NewUPTunnel()
	var defaultPath *smf_context.DataPath
	upfSelectionParams := &smf_context.UPFSelectionParams{
		Dnn: createData.GetDnn(),
		SNssai: &smf_context.SNssai{
			Sst: createData.SNssai.GetSst(),
			Sd:  createData.SNssai.GetSd(),
		},
	}

	if smfSelf.ULCLSupport && smfSelf.UeRoutingManager != nil && smfSelf.UeRoutingManager.HasPath(createData.GetSupi()) {
		smContext.SubPduSessLog.Debugf("PDUSessionSMContextCreate: SUPI[%s] has pre-configured route", createData.GetSupi())
		uePreConfigPaths := smfSelf.UeRoutingManager.GetPath(createData.GetSupi())
		smContext.Tunnel.DataPathPool = uePreConfigPaths.DataPathPool
		smContext.Tunnel.PathIDGenerator = uePreConfigPaths.PathIDGenerator
		defaultPath = smContext.Tunnel.DataPathPool.GetDefaultPath()
		if defaultPath == nil {
			smContext.SubPduSessLog.Warnf("no default path found for SUPI[%s]", createData.GetSupi())
		} else if err := ensureDataPathUpfAssociated(defaultPath); err != nil {
			// Refused for the same reason as the activation below: a session whose user plane was
			// never associated has nothing to accept with, and carrying on builds an accept for a
			// path that does not exist. The branch beside this one has always refused here.
			smContext.SubPduSessLog.Errorf("ensureDataPathUpfAssociated error for SUPI[%s]: %v", createData.GetSupi(), err)
			txn.Rsp = rejectEstablishment(smContext, "UPFDataPathError")

			return fmt.Errorf("DataPathError")
		} else if err := defaultPath.ActivateTunnelAndPDR(smContext, 255); err != nil {
			// The failure is reported and the session refused, rather than reported and carried on
			// as it was before. A session whose user plane could not be built has
			// nothing to accept with: the establishment accept that follows reads the active
			// session rule for the Session-AMBR, and the same absence that stopped the build stops
			// that too -- one step later, as a panic, in a builder that cannot say what went wrong.
			smContext.SubPduSessLog.Errorf("ActivateTunnelAndPDR error for SUPI[%s]: %v", createData.GetSupi(), err)
			txn.Rsp = rejectEstablishment(smContext, "UPFDataPathError")

			return fmt.Errorf("DataPathError")
		}
		smContext.BPManager = smf_context.NewBPManager(createData.GetSupi())
	} else {
		// UE has no pre-config path.
		// Use default route
		smContext.SubPduSessLog.Debugf("PDUSessionSMContextCreate, no pre-config route")
		defaultUPPath := smf_context.GetUserPlaneInformation().GetDefaultUserPlanePathByDNN(upfSelectionParams)
		defaultPath = smf_context.GenerateDataPath(defaultUPPath)
		if defaultPath != nil {
			defaultPath.IsDefaultPath = true
			smContext.Tunnel.AddDataPath(defaultPath)
			if err := ensureDataPathUpfAssociated(defaultPath); err != nil {
				smContext.SubPduSessLog.Errorf("PDUSessionSMContextCreate, UPF association recovery failed: %v", err)
				txn.Rsp = rejectEstablishment(smContext, "UPFDataPathError")
				return fmt.Errorf("DataPathError")
			}
			if err := defaultPath.ActivateTunnelAndPDR(smContext, 255); err != nil {
				smContext.SubPduSessLog.Errorf("PDUSessionSMContextCreate, data path error: %v", err.Error())
				txn.Rsp = rejectEstablishment(smContext, "UPFDataPathError")
				return fmt.Errorf("DataPathError")
			}
		}
	}

	if defaultPath == nil {
		smContext.ChangeState(smf_context.SmStateInit)
		smContext.SubCtxLog.Debugln("PDUSessionSMContextCreate, SMContextState Change State:", smContext.SMContextState.String())
		smContext.SubPduSessLog.Errorf("PDUSessionSMContextCreate, data path not found for selection param %v", upfSelectionParams.String())

		txn.Rsp = rejectEstablishment(smContext, "InsufficientResourceSliceDnn")
		return fmt.Errorf("InsufficientResourceSliceDnn")
	}

	// AMF Selection for SMF -> AMF communication
	if problemDetails, err := consumer.SendNFDiscoveryServingAMF(smContext); err != nil {
		smContext.SubPduSessLog.Errorf("PDUSessionSMContextCreate, send NF Discovery Serving AMF Error[%v]", err)
		txn.Rsp = rejectEstablishment(smContext, "AMFDiscoveryFailure")
		return fmt.Errorf("AmfError")
	} else if problemDetails != nil {
		smContext.SubPduSessLog.Warnf("PDUSessionSMContextCreate, send NF Discovery Serving AMF Problem[%+v]", problemDetails)
		txn.Rsp = rejectEstablishment(smContext, "AMFDiscoveryFailure")
		return fmt.Errorf("AmfError")
	} else {
		smContext.SubPduSessLog.Debugln("PDUSessionSMContextCreate, Send NF Discovery Serving AMF success")
	}

	smContext.RebuildCommunicationClient()

	response.SetJsonData(*smContext.BuildCreatedData())
	txn.Rsp = &httpwrapper.Response{
		Header: http.Header{
			"Location": {smContext.Ref},
		},
		Status: http.StatusCreated,
		Body:   response,
	}

	smContext.SubPduSessLog.Infof("PDUSessionSMContextCreate, PDU session context create success ")

	// The Lawful Interception establishment xIRI is deliberately NOT emitted here.
	// This point does not wait for the UPF's PFCP Session Establishment Response,
	// so the session's F-SEID and F-TEID do not exist yet, and a record emitted
	// here would carry zeroes for both — leaving it unjoinable to the session's own
	// content. It is emitted from the response handler instead.

	return nil
	// TODO: UECM registration
}

func HandlePDUSessionSMContextUpdate(eventData any) error {
	txn := eventData.(*transaction.Transaction)
	smContext := txn.Ctxt.(*smf_context.SMContext)

	smContext.SubPduSessLog.Debugf("PDUSessionSMContextUpdate, update received")
	smContext.SMLock.Lock()
	defer smContext.SMLock.Unlock()

	pfcpAction := &pfcpAction{}
	var response models.UpdateSmContext200Response
	response.SetJsonData(*models.NewSmContextUpdatedData())

	// N1 Msg Handling
	if err := HandleUpdateN1Msg(txn, &response, pfcpAction); err != nil {
		return err
	}

	pfcpParam := &pfcpParam{
		pdrList: []*smf_context.PDR{},
		farList: []*smf_context.FAR{},
		barList: []*smf_context.BAR{},
		qerList: []*smf_context.QER{},
	}

	// UP Cnx State handling
	if err := HandleUpCnxState(txn, &response, pfcpAction, pfcpParam); err != nil {
		return err
	}

	// N2 Msg Handling
	if err := HandleUpdateN2Msg(txn, &response, pfcpAction, pfcpParam); err != nil {
		return err
	}

	// Ho state handling
	if err := HandleUpdateHoState(txn, &response, pfcpAction, pfcpParam); err != nil {
		return err
	}

	// Cause handling
	if err := HandleUpdateCause(txn, &response, pfcpAction); err != nil {
		return err
	}

	var httpResponse *httpwrapper.Response
	// Check FSM and take corresponding action
	switch smContext.SMContextState {
	case smf_context.SmStatePfcpModify:

		smContext.SubCtxLog.Debugln("PDUSessionSMContextUpdate, ctxt in PFCP Modification State")
		var err error

		// Initiate PFCP Delete
		if pfcpAction.sendPfcpDelete {
			smContext.SubPduSessLog.Infoln("PDUSessionSMContextUpdate, send PFCP Deletion")

			// Lawful Interception IRI-POI: an update-initiated release of the PDU
			// session — emit an SMFPDUSessionRelease xIRI for a tasked target, and
			// withdraw the CC-TF's triggers from the UPFs that served it.
			reportAndUntask(smContext)
			smContext.ChangeState(smf_context.SmStatePfcpRelease)
			smContext.SubCtxLog.Debugln("PDUSessionSMContextUpdate, SMContextState Change State:", smContext.SMContextState.String())

			// Initiate PFCP Release. Bounded, as the Command that answers the UE and T3592 wait on it:
			// a deletion whose verdict never comes must not hold them, and the session, for good.
			if err = releaseTunnelBounded(smContext); err != nil {
				smContext.SubCtxLog.Errorf("pfcp session release error: %v ", err.Error())
			}

			// Change state to InactivePending
			smContext.ChangeState(smf_context.SmStateInActivePending)
			smContext.SubCtxLog.Debugln("PDUSessionSMContextUpdate, SMContextState Change State:", smContext.SMContextState.String())

			// Update response to success
			httpResponse = &httpwrapper.Response{
				Status: http.StatusOK,
				Body:   response,
			}
		} else if pfcpAction.sendPfcpModify {
			smContext.ChangeState(smf_context.SmStatePfcpModify)
			smContext.SubCtxLog.Debugln("PDUSessionSMContextUpdate, SMContextState Change State:", smContext.SMContextState.String())
			smContext.SubPduSessLog.Infof("PDUSessionSMContextUpdate, send PFCP Modification")

			// Initiate PFCP Modify
			if err = SendPfcpSessionModifyReq(smContext, pfcpParam); err != nil {
				// Modify failure
				smContext.SubCtxLog.Errorf("pfcp session modify error: %v ", err.Error())

				// Lawful Interception IRI-POI: a handover's modification the user plane did not
				// carry out is a failed PDU session modification. The other modifications this
				// path sends are not modifications of the PDU session (see pfcpAction.handover).
				if pfcpAction.handover {
					liReportModificationReject(smContext, smContext.PDUSessionID,
						nasMessage.Cause5GSMRequestRejectedUnspecified)
				}

				// Back to active: the error answer below carries a PDU Session Release Command,
				// and the UE's Release Complete arrives as an update, which only SmStateActive
				// handles. Left in SmStatePfcpModify, the session could not complete the release
				// this asks for, nor anything else.
				abandonPendingModify(smContext, smf_context.SmStateActive)

				// Form Modify err rsp
				httpResponse = makePduCtxtModifyErrRsp(smContext, err.Error())
				// This answer goes to the AMF, and the PDU Session Release Command in it starts the
				// network-requested release procedure (TS 24.501 subclause 6.3.3.2). Started here
				// and not in makePduCtxtModifyErrRsp, which also answers the PCF's notification,
				// whose Command reaches no UE. The PFCP work is over, so T3592 starts now.
				if body, ok := httpResponse.Body.(*models.UpdateSmContext400Response); ok && body.HasBinaryDataN1SmMessage() &&
					beginReleaseLocked(smContext, smf_context.PTI) {
					startT3592Locked(smContext)
				}

				/*
					// TODO: Add Ctxt cleanup if PFCP response is context not found,
					// just initiating PFCP session release will not help
						//PFCP Modify Err, initiate release
						SendPfcpSessionReleaseReq(smContext)

						//Change state to InactivePending
						smContext.ChangeState(smf_context.SmStateInActivePending)
						smContext.SubCtxLog.Debugln("PDUSessionSMContextUpdate, SMContextState Change State:", smContext.SMContextState.String())
				*/
			} else {
				// Modify Success
				httpResponse = &httpwrapper.Response{
					Status: http.StatusOK,
					Body:   response,
				}

				smContext.ChangeState(smf_context.SmStateActive)
				smContext.SubCtxLog.Debugln("SMContextState Change State:", smContext.SMContextState.String())

				// Lawful Interception IRI-POI: a handover has modified the PDU session, and the
				// AMF is answered next (TS 33.128 clause 6.2.3.2.3).
				if pfcpAction.handover {
					liReportModification(smContext)
				}
			}
		}

		// Neither flag set means nothing on this path had PFCP work to do, and the message has
		// already been handled where it belongs -- the UE's acknowledgement of a network-requested
		// modification arriving while the transfer that carried it is still in flight is the case
		// that brought this here. Without an answer built for it the transaction ends with no
		// response at all, which the API layer turns into a 500: the SMF telling the AMF the
		// opposite of what it just did.
		if httpResponse == nil {
			smContext.SubPduSessLog.Infoln("no PFCP work for this update while a modification is in flight; answering the AMF that it was accepted")
			httpResponse = &httpwrapper.Response{
				Status: http.StatusOK,
				Body:   response,
			}
		}

	case smf_context.SmStateModify:
		smContext.SubCtxLog.Debugln("PDUSessionSMContextUpdate, ctxt in Modification Pending")
		smContext.ChangeState(smf_context.SmStateActive)
		smContext.SubCtxLog.Debugln("PDUSessionSMContextUpdate, SMContextState Change State:", smContext.SMContextState.String())
		httpResponse = &httpwrapper.Response{
			Status: http.StatusOK,
			Body:   response,
		}
	case smf_context.SmStateInit, smf_context.SmStateInActivePending, smf_context.SmStateRelease:
		// SmStateRelease here means the N1 PDUSessionReleaseComplete handler or the N2
		// duplicate-session-ID handler above already removed the context
		// (RemoveSMContextLocked); the AMF still gets its 200 OK for this request.
		smContext.SubCtxLog.Debugln("PDUSessionSMContextUpdate, ctxt in SmStateInit, SmStateInActivePending, SmStateRelease")
		httpResponse = &httpwrapper.Response{
			Status: http.StatusOK,
			Body:   response,
		}
	default:
		smContext.SubPduSessLog.Warnf("PDUSessionSMContextUpdate, SM Context State [%s] shouldn't be here\n", smContext.SMContextState)
		httpResponse = &httpwrapper.Response{
			Status: http.StatusOK,
			Body:   response,
		}
	}

	// The answer carrying the release's first Command is ready to go to the AMF, and no PFCP work
	// is left: T3592 starts now (see pfcpAction.armT3592). Not for a session removed meanwhile.
	if pfcpAction.armT3592 && smContext.NwReleasePending && smContext.SMContextState != smf_context.SmStateRelease {
		startT3592Locked(smContext)
	}

	txn.Rsp = httpResponse
	return nil
}

func makePduCtxtModifyErrRsp(smContext *smf_context.SMContext, errStr string) *httpwrapper.Response {
	problemDetail := smferrors.NewExtProblemDetailsWithCause(errStr, http.StatusServiceUnavailable, errStr, "UPF_NOT_RESPONDING")
	var n1buf, n2buf []byte
	var err error
	// The network starts this release, not the UE: TS 24.501 subclause 6.3.3.2 has its Command carry
	// "No procedure transaction identity assigned", not the PTI of whatever the UE last asked.
	if n1buf, err = smf_context.BuildGSMPDUSessionReleaseCommandWithPTI(smContext, smf_context.PTI); err != nil {
		smContext.SubPduSessLog.Errorf("PDUSessionSMContextUpdate, build GSM PDUSessionReleaseCommand failed: %+v", err)
	}

	if n2buf, err = smf_context.BuildPDUSessionResourceReleaseCommandTransfer(smContext); err != nil {
		smContext.SubPduSessLog.Errorf("PDUSessionSMContextUpdate, build PDUSessionResourceReleaseCommandTransfer failed: %+v", err)
	}

	tmpFile, err := util.CreatePayloadTempFile(n1buf)
	if err != nil {
		smContext.SubPduSessLog.Errorln(err)
	}
	tmpFile1, err1 := util.CreatePayloadTempFile(n2buf)
	if err1 != nil {
		smContext.SubPduSessLog.Errorln(err1)
	}
	jsonData := models.NewSmContextUpdateError(problemDetail)
	responseBody := models.NewUpdateSmContext400Response()
	if tmpFile != nil {
		jsonData.SetN1SmMsg(models.RefToBinaryData{ContentId: smf_context.PDU_SESS_REL_CMD})
		responseBody.SetBinaryDataN1SmMessage(tmpFile)
	}
	if tmpFile1 != nil {
		jsonData.SetN2SmInfo(models.RefToBinaryData{ContentId: smf_context.PDU_SESS_REL_CMD})
		jsonData.SetN2SmInfoType(models.N2SMINFOTYPE_PDU_RES_REL_CMD)
		responseBody.SetBinaryDataN2SmInformation(tmpFile1)
	}
	responseBody.SetJsonData(*jsonData)
	httpResponse := &httpwrapper.Response{
		Status: http.StatusServiceUnavailable,
		Body:   responseBody, // Depends on the reason why N4 fail
	}

	return httpResponse
}

/*
	func HandleNwInitiatedPduSessionRelease(smContextRef string) {
		smContext := smf_context.GetSMContext(smContextRef)
		PFCPResponseStatus := <-smContext.SBIPFCPCommunicationChan

		switch PFCPResponseStatus {
		case smf_context.SessionReleaseSuccess:
			smContext.SubCtxLog.Debugln("PDUSessionSMContextRelease, PFCP SessionReleaseSuccess")
			smContext.ChangeState(smf_context.SmStateInActivePending)
			smContext.SubCtxLog.Debugln("PDUSessionSMContextRelease, SMContextState Change State:", smContext.SMContextState.String())
		//TODO: i will uncomment this in next PR SDCORE-209
		//case smf_context.SessionReleaseTimeout:
		//	fallthrough
		case smf_context.SessionReleaseFailed:
			smContext.SubCtxLog.Debugln("PDUSessionSMContextRelease, PFCP SessionReleaseFailed")
			smContext.ChangeState(smf_context.SmStateInActivePending)
			smContext.SubCtxLog.Debugln("PDUSessionSMContextRelease,  SMContextState Change State:", smContext.SMContextState.String())
		}

		smf_context.RemoveSMContext(smContext.Ref)
	}
*/
func HandlePDUSessionSMContextRelease(eventData any) error {
	txn := eventData.(*transaction.Transaction)
	body := txn.Req.(models.ReleaseSmContextRequest)
	smContext := txn.Ctxt.(*smf_context.SMContext)

	smContext.SMLock.Lock()
	defer smContext.SMLock.Unlock()

	smContext.SubPduSessLog.Infof("PDUSessionSMContextRelease, PDU Session SMContext Release received")

	// Lawful Interception IRI-POI: emit an SMFPDUSessionRelease xIRI for a tasked
	// target before the session state is torn down, and withdraw the CC-TF's
	// triggers from the UPFs that served it (TS 33.128 clause 6.2.3.3.1). Silent
	// no-op unless LI is configured.
	reportAndUntask(smContext)

	// Send Policy delete
	deleteSmPolicyAssociationLocked(smContext, &body)

	// Release UE IP-Address
	err := smContext.ReleaseUeIpAddr()
	if err != nil {
		smContext.SubPduSessLog.Errorf("PDUSessionSMContextRelease, release UE IP address failed: %v", err)
	}

	// Initiate PFCP release
	smContext.ChangeState(smf_context.SmStatePfcpRelease)
	smContext.SubCtxLog.Debugln("PDUSessionSMContextRelease, SMContextState Change State:", smContext.SMContextState.String())

	var httpResponse *httpwrapper.Response

	// Release User-plane
	if ok := releaseTunnel(smContext); !ok {
		// already released
		httpResponse = &httpwrapper.Response{
			Status: http.StatusNoContent,
			Body:   nil,
		}

		txn.Rsp = httpResponse
		// RemoveSMContextLocked, not RemoveSMContext, since SMLock is already held by this
		// function's deferred unlock above and the lock is not reentrant.
		smf_context.RemoveSMContextLocked(smContext)
		return nil
	}

	PFCPResponseStatus := <-smContext.SBIPFCPCommunicationChan

	switch PFCPResponseStatus {
	case smf_context.SessionReleaseSuccess:
		smContext.SubCtxLog.Debugln("PDUSessionSMContextRelease, PFCP SessionReleaseSuccess")
		smContext.ChangeState(smf_context.SmStatePfcpRelease)
		smContext.SubCtxLog.Debugln("PDUSessionSMContextRelease, SMContextState Change State:", smContext.SMContextState.String())
		httpResponse = &httpwrapper.Response{
			Status: http.StatusNoContent,
			Body:   nil,
		}

	case smf_context.SessionReleaseTimeout:
		smContext.SubCtxLog.Debugln("PDUSessionSMContextRelease, PFCP SessionReleaseTimeout")
		smContext.ChangeState(smf_context.SmStateActive)
		// Lawful Interception: the release was reported and the session's triggers
		// withdrawn before the deletion was attempted, and the deletion did not happen.
		// What goes back is the *release report* state, so the release that eventually
		// occurs is reported rather than suppressed as a duplicate of the one reported
		// for this attempt — otherwise the agency's record of this session ends at a
		// failed attempt, permanently.
		//
		// The triggers do NOT go back, and cannot from here: releaseTunnel has already
		// nilled smContext.Tunnel, so this session has no serving UPFs to task, and a
		// trigger keyed to a PFCP session that has been deleted would match no packet
		// while this element believed interception was running. Restoring the session's
		// user-plane state is a larger problem than interception, and no path here does
		// it. See lawfulintercept.RestoreInterception — the absence is deliberate.
		restoreInterception(smContext)
		// And the unsuccessful-procedure record the other two failure branches already
		// emit. A timeout and a stated refusal are both the procedure not completing,
		// and which of them occurred is exactly the distinction a mediation function
		// cannot make: without this it sees a release record and then silence.
		liReportReleaseReject(smContext, smContext.PDUSessionID, nasMessage.Cause5GSMRequestRejectedUnspecified)
		httpResponse = &httpwrapper.Response{
			Status: int(http.StatusInternalServerError),
		}

	case smf_context.SessionReleaseFailed:
		// Update SmContext Request(N1 PDU Session Release Request)
		// Send PDU Session Release Reject
		smContext.SubCtxLog.Debugln("PDUSessionSMContextRelease, PFCP SessionReleaseFailed")
		problemDetail := smferrors.NewExtProblemDetailsSystemFailure()
		httpResponse = &httpwrapper.Response{
			Status: int(problemDetail.GetStatus()),
		}
		smContext.ChangeState(smf_context.SmStateActive)
		smContext.SubCtxLog.Debugln("PDUSessionSMContextRelease, SMContextState Change State:", smContext.SMContextState.String())
		// The session is back in service, so its release becomes reportable again —
		// see the timeout branch above, including why the triggers do not come back.
		restoreInterception(smContext)
		jsonData := models.NewSmContextUpdateError(problemDetail)
		errResponse := models.NewUpdateSmContext400Response()
		errResponse.SetJsonData(*jsonData)
		// The reject carries a hardcoded 5GSM cause; report the same value so the
		// record cannot disagree with the wire.
		liReportReleaseReject(smContext, smContext.PDUSessionID, nasMessage.Cause5GSMRequestRejectedUnspecified)
		if buf, err := smf_context.BuildGSMPDUSessionReleaseReject(smContext); err != nil {
			smContext.SubPduSessLog.Errorf("PDUSessionSMContextRelease, build GSM PDUSessionReleaseReject failed: %+v", err)
		} else {
			tmpFile, err := util.CreatePayloadTempFile(buf)
			if err != nil {
				smContext.SubPduSessLog.Errorln(err)
			} else {
				errResponse.SetBinaryDataN1SmMessage(tmpFile)
			}
		}

		if errResponse.HasBinaryDataN1SmMessage() {
			jd := errResponse.GetJsonData()
			jd.SetN1SmMsg(models.RefToBinaryData{ContentId: smf_context.PDU_SESS_REL_REJECT})
			errResponse.SetJsonData(jd)
		}
		httpResponse.Body = errResponse
	default:
		smContext.SubCtxLog.Warnf("PDUSessionSMContextRelease, The state shouldn't be [%s]", PFCPResponseStatus)

		smContext.SubCtxLog.Debugln("PDUSessionSMContextRelease, in case Unknown")
		problemDetail := smferrors.NewExtProblemDetailsSystemFailure()
		httpResponse = &httpwrapper.Response{
			Status: int(problemDetail.GetStatus()),
		}
		smContext.ChangeState(smf_context.SmStateActive)
		smContext.SubCtxLog.Debugln("PDUSessionSMContextRelease, SMContextState Change State:", smContext.SMContextState.String())
		// The session is back in service, so its release becomes reportable again —
		// see the timeout branch above, including why the triggers do not come back.
		restoreInterception(smContext)
		jsonData := models.NewSmContextUpdateError(problemDetail)
		errResponse := models.NewUpdateSmContext400Response()
		errResponse.SetJsonData(*jsonData)
		// The reject carries a hardcoded 5GSM cause; report the same value so the
		// record cannot disagree with the wire.
		liReportReleaseReject(smContext, smContext.PDUSessionID, nasMessage.Cause5GSMRequestRejectedUnspecified)
		if buf, err := smf_context.BuildGSMPDUSessionReleaseReject(smContext); err != nil {
			smContext.SubPduSessLog.Errorf("PDUSessionSMContextRelease, build GSM PDUSessionReleaseReject failed: %+v", err)
		} else {
			tmpFile, err := util.CreatePayloadTempFile(buf)
			if err != nil {
				smContext.SubPduSessLog.Errorln(err)
			} else {
				errResponse.SetBinaryDataN1SmMessage(tmpFile)
			}
		}

		if errResponse.HasBinaryDataN1SmMessage() {
			jd := errResponse.GetJsonData()
			jd.SetN1SmMsg(models.RefToBinaryData{ContentId: smf_context.PDU_SESS_REL_REJECT})
			errResponse.SetJsonData(jd)
		}
		httpResponse.Body = errResponse
	}

	txn.Rsp = httpResponse
	if PFCPResponseStatus == smf_context.SessionReleaseSuccess {
		// RemoveSMContextLocked, not RemoveSMContext, since SMLock is already held by this
		// function's deferred unlock above and the lock is not reentrant.
		smf_context.RemoveSMContextLocked(smContext)
	}

	return nil
}

// deletionTarget is a UPF releaseTunnel has decided to send a PFCP Session Deletion Request to,
// captured so the send can happen in a pass separate from deciding the full pending set.
type deletionTarget struct {
	nodeID smf_context.NodeID
	port   uint16
}

func releaseTunnel(smContext *smf_context.SMContext) bool {
	targets, released := takeDownTunnel(smContext, smContext.RestoredFromStore())
	if !released {
		return false
	}

	if len(targets) == 0 {
		// Nothing was sent, so no response will come to resume the release's waiter on the PFCP
		// channel: it is resumed here, as the success it is -- nothing is held on any node.
		smContext.QueuePFCPVerdict(smf_context.SessionReleaseSuccess)
	}
	sendDeletions(smContext, targets)

	return true
}

// takeDownTunnel returns the identifiers of the session's rules to their UPFs' pools and drops its tunnel.
// It returns the UPFs the session is to be deleted from, registered in PendingUPF, for sendDeletions, and
// whether there was a tunnel. With onlyHolders, those are only the UPFs known to hold the session yet: for a
// session read back from the datastore, or one that a restarted UPF would not take back. The caller holds
// SMLock.
func takeDownTunnel(smContext *smf_context.SMContext, onlyHolders bool) (targets []deletionTarget, released bool) {
	if smContext.Tunnel == nil {
		smContext.SubPduSessLog.Warnln("releaseTunnel, pfcp tunnel already released")
		return nil, false
	}

	// Decide the complete set of UPFs to delete, and register all of them in PendingUPF, before
	// sending any request. An immediate response (synchronous in adapter mode, or just a fast UDP
	// round trip) can be dispatched before this function would otherwise have reached a later
	// UPF's send; the response handler gates its verdict on PendingUPF.IsEmpty(), so registering
	// an entry only after its own send returns lets that race find the map still missing entries
	// this loop has not reached yet, signal success early, and leave the rest as stale,
	// never-cleaned residue.
	deletedPFCPNode := make(map[string]bool)
	pendingUPF := make(smf_context.PendingUPF)
	for _, dataPath := range smContext.Tunnel.DataPathPool {
		dataPath.DeactivateTunnelAndPDR(smContext)
		for curDataPathNode := dataPath.FirstDPNode; curDataPathNode != nil; curDataPathNode = curDataPathNode.Next() {
			if curDataPathNode.UPF == nil {
				// A data path read back from the datastore can name a UPF this process holds no
				// association with; there is nothing there to delete.
				smContext.SubPduSessLog.Warnln("releaseTunnel, data path names a UPF this SMF does not hold; nothing to delete")
				continue
			}
			pfcpKey := curDataPathNode.UPF.NodeID.Key()
			pfcpContext, held := smContext.PFCPSessionOn(curDataPathNode.UPF.NodeID)
			if !held {
				smContext.SubPduSessLog.Warnf("releaseTunnel, no PFCP session held on UPF[%s]; nothing to delete", pfcpKey)
				continue
			}
			if deletedPFCPNode[pfcpKey] {
				continue
			}
			deletedPFCPNode[pfcpKey] = true
			// A node that never acknowledged the session -- the one that rejected its leg, or one
			// still unanswered -- has no SEID of its own to address a deletion to: a session-related
			// message carries the receiver's SEID in its header (TS 29.244), and only an
			// establishment goes out without one. It would only refuse, so none is sent.
			if pfcpContext.RemoteSEID == 0 {
				smContext.SubPduSessLog.Infof("releaseTunnel, UPF[%s] never acknowledged the session; no deletion sent", pfcpKey)
				continue
			}
			// A session read back from the datastore was acknowledged under an earlier start of this
			// SMF. A node that has restarted since lost it, and may have given its SEID to another
			// session: a deletion addressed to that SEID would remove the other session. So the
			// deletion is sent only to the incarnation that acknowledged the session, and not at all
			// when the document does not record which one that was.
			// Restoration releases a live session on the same terms, one of its nodes having restarted.
			if onlyHolders && !acknowledgedByHeldIncarnation(smContext, pfcpContext, curDataPathNode.UPF) {
				smContext.SubPduSessLog.Warnf("releaseTunnel, UPF[%s] is not known to be the incarnation that acknowledged "+
					"the session; no deletion sent", pfcpKey)
				continue
			}
			pendingUPF[pfcpKey] = true
			targets = append(targets, deletionTarget{nodeID: curDataPathNode.UPF.NodeID, port: curDataPathNode.UPF.PFCPPort()})
		}
	}

	// PendingUPFLock, not SMLock: the PFCP deletion response handlers delete entries from this
	// same map without SMLock (see SMContext.PendingUPFLock's declaration), so this assignment
	// goes through the locked helper rather than the field directly.
	smContext.ResetPendingUPF(pendingUPF)
	smContext.Tunnel = nil
	// Deleting the session from a UPF removes these with it.
	forgetWithdrawalsLocked(smContext, func(*smf_context.PendingWithdrawal) bool { return true })

	return targets, true
}

// sendDeletions deletes the session from the UPFs takeDownTunnel returned. It does not need SMLock, and a
// caller that can release it first should: through the UPF adapter each request is an HTTP exchange, bounded
// only by its 30 s timeout.
//
// A deletion that fails is logged and not returned, as it is no failure of the release: the session has ended
// here, and what it leaves is stale rules on a UPF still running, not a session to release again. The send
// counts it in the N4 message statistics. Over UDP the failure is not known here at all: the request is
// retransmitted, and given up on, after the send has returned (TS 29.244 clause 6.4).
func sendDeletions(smContext *smf_context.SMContext, targets []deletionTarget) {
	for _, target := range targets {
		if err := pfcp_message.SendPfcpSessionDeletionRequest(target.nodeID, smContext, target.port); err != nil {
			smContext.SubPduSessLog.Errorf("PFCP session deletion request to UPF[%s] failed; the UPF may still hold the session's rules: %v",
				target.nodeID.Key(), err)
		}
	}
}

// acknowledgedByHeldIncarnation reports whether the node's session was acknowledged by the
// incarnation of the node this SMF is associated with now, and whether the node still holds it.
// Compared in whole seconds, as restoration compares them. A node that is not associated is never
// that incarnation: after a heartbeat reports a restart, the timestamp held for it is the previous
// incarnation's until it re-associates. Nor does an unchanged timestamp mean the node kept a session
// read back from the datastore: the association this start of the SMF set up replaced the one it was
// established under, and the node deleted that one's sessions unless it says it retained them
// (TS 29.244 clause 6.2.6.2.2).
func acknowledgedByHeldIncarnation(smContext *smf_context.SMContext, pfcpContext *smf_context.PFCPSessionContext, upf *smf_context.UPF) bool {
	acknowledgedAt := pfcpContext.AcknowledgedAtRecovery
	held, associated, retained := upf.AssociatedIncarnation()
	return associated && (retained || !smContext.RestoredFromStore()) &&
		!acknowledgedAt.IsZero() && acknowledgedAt.Unix() == held.Unix()
}

func SendPduSessN1N2Transfer(smContext *smf_context.SMContext, success bool) error {
	// N1N2 Request towards AMF
	n1n2Request := models.NewN1N2MessageTransferRequest()
	defer util.CleanupMultipartTempFiles(n1n2Request)

	// N2 Container Info
	n2InfoContent := models.NewN2InfoContent(models.RefToBinaryData{ContentId: n2SmInformationContentID})
	n2InfoContent.SetNgapIeType(models.NGAPIETYPE_PDU_RES_SETUP_REQ)
	smInfo := models.NewN2SmInformation(smContext.PDUSessionID)
	smInfo.SetN2InfoContent(*n2InfoContent)
	if smContext.Snssai != nil {
		smInfo.SetSNssai(*smContext.Snssai)
	}
	n2InfoContainer := models.NewN2InfoContainer(models.N2INFORMATIONCLASS_SM)
	n2InfoContainer.SetSmInfo(*smInfo)

	// N1 Container Info
	n1MsgContainer := models.NewN1MessageContainer("SM", models.RefToBinaryData{ContentId: "GSM_NAS"})

	// N1N2 Json Data
	jsonData := models.NewN1N2MessageTransferReqData()
	jsonData.SetPduSessionId(smContext.PDUSessionID)
	n1n2Request.SetJsonData(*jsonData)

	if success {
		// Both halves or neither: an Accept is sent only with the setup that tells the radio about
		// the session. A setup that failed to build -- a GBR flow with invalid rates, a session with
		// no N3 interface -- used to be logged while the Accept went alone, and the policy was then
		// committed as though the session had been established.
		smNasBuf, err := smf_context.BuildGSMPDUSessionEstablishmentAccept(smContext)
		if err != nil {
			return fmt.Errorf("%w: PDU Session Establishment Accept: %v", ErrEstablishmentNotBuilt, err)
		}
		n2Pdu, err := smf_context.BuildPDUSessionResourceSetupRequestTransfer(smContext)
		if err != nil {
			return fmt.Errorf("%w: PDU Session Resource Setup Request Transfer: %v", ErrEstablishmentNotBuilt, err)
		}

		n1File, err := util.CreatePayloadTempFile(smNasBuf)
		if err != nil {
			return fmt.Errorf("%w: N1 payload: %v", ErrEstablishmentNotBuilt, err)
		}
		n1n2Request.SetBinaryDataN1Message(n1File)
		n2File, err := util.CreatePayloadTempFile(n2Pdu)
		if err != nil {
			return fmt.Errorf("%w: N2 payload: %v", ErrEstablishmentNotBuilt, err)
		}
		n1n2Request.SetBinaryDataN2Information(n2File)

		jsonData := n1n2Request.GetJsonData()
		jsonData.SetN1MessageContainer(*n1MsgContainer)
		jsonData.SetN2InfoContainer(*n2InfoContainer)
		n1n2Request.SetJsonData(jsonData)
	} else {
		if smNasBuf, err := smf_context.BuildGSMPDUSessionEstablishmentReject(smContext,
			nasMessage.Cause5GSMRequestRejectedUnspecified); err != nil {
			logger.PduSessLog.Errorf("build GSM PDUSessionEstablishmentReject failed: %s", err)
		} else {
			tmpFile, err := util.CreatePayloadTempFile(smNasBuf)
			if err != nil {
				smContext.SubPduSessLog.Errorln(err)
			} else {
				n1n2Request.SetBinaryDataN1Message(tmpFile)
				jsonData := n1n2Request.GetJsonData()
				jsonData.SetN1MessageContainer(*n1MsgContainer)
				n1n2Request.SetJsonData(jsonData)
			}
		}
	}

	smContext.SubPduSessLog.Infof("N1N2 transfer initiated")
	// Hold SMLock across the transfer: AMF re-discovery may mutate
	// AMFProfile/ServingNfId/CommunicationClient, which must not race with other
	// SMContext users. Released before CommitSmPolicyDecision, which locks itself.
	smContext.SMLock.Lock()
	rspData, err := sendEstablishmentTransfer(context.Background(), smContext, n1n2Request)
	smContext.SMLock.Unlock()
	if err != nil {
		smContext.SubPfcpLog.Warnf("send N1N2Transfer failed, %v ", err.Error())
		err = smContext.CommitSmPolicyDecision(false)
		if err != nil {
			smContext.SubPfcpLog.Errorf("CommitSmPolicyDecision failed, %v", err)
		}
		return err
	}
	if rspData.GetCause() == models.N1N2MESSAGETRANSFERCAUSE_N1_MSG_NOT_TRANSFERRED {
		smContext.SubPfcpLog.Errorf("N1N2MessageTransfer failure, %v", rspData.GetCause())
		err = smContext.CommitSmPolicyDecision(false)
		if err != nil {
			smContext.SubPfcpLog.Errorf("CommitSmPolicyDecision failed, %v", err)
		}
		return fmt.Errorf("N1N2MessageTransfer failure, %v", rspData.GetCause())
	}

	// Committed as what was sent: a delivered Reject does not establish the session, so its
	// decision is not committed as though it had.
	err = smContext.CommitSmPolicyDecision(success)
	if err != nil {
		smContext.SubPfcpLog.Errorf("CommitSmPolicyDecision failed, %v", err)
	}
	smContext.SubPduSessLog.Infof("N1N2 Transfer completed")
	return nil
}

// HandlePduSessN1N2TransFailInd answers the AMF's report that a transfer could not reach the UE.
//
// The AMF reports only a transfer that asked for it, and the only one that does is the downlink data
// paging transfer. A modification's Command does not, so this is never its delivery failure, even
// when a modification is pending. A Command that never reaches the UE is left to T3591.
func HandlePduSessN1N2TransFailInd(eventData any) error {
	txn := eventData.(*transaction.Transaction)
	smContext := txn.Ctxt.(*smf_context.SMContext)

	smContext.SubPduSessLog.Infoln("in HandlePduSessN1N2TransFailInd, N1N2 Transfer Failure Notification received")

	// A session whose release is pending is not reprogrammed for a paging failure: the release goes
	// on (TS 24.501 subclause 6.3.3.5), and T3592 repeats its Command or ends it locally.
	smContext.SMLock.Lock()
	releasing := smContext.NwReleasePending
	smContext.SMLock.Unlock()
	if releasing {
		smContext.SubPduSessLog.Infoln("the session's release is pending; answering the notification without a PFCP modification")
		txn.Rsp = &httpwrapper.Response{Status: http.StatusNoContent}
		return nil
	}

	var httpResponse *httpwrapper.Response

	// Set only once a modification is actually on its way to the UPF: every path that
	// does not send one must answer the notification instead of waiting for a response
	// that cannot come.
	awaitingModification := false

	pdrList := []*smf_context.PDR{}
	farList := []*smf_context.FAR{}
	qerList := []*smf_context.QER{}
	barList := []*smf_context.BAR{}

	if smContext.Tunnel != nil {
		for _, dataPath := range smContext.Tunnel.DataPathPool {
			// A path that is not activated has no rules on the user plane -- one whose activation
			// failed keeps its downlink PDRs here, but they were never sent -- so an Update FAR for
			// them names rules the UPF does not hold, and TS 29.244 clause 6.3.3.3 has it reject the
			// whole modification, the drop of the paths that are activated with it.
			if !dataPath.Activated {
				continue
			}
			ANUPF := dataPath.FirstDPNode
			for _, DLPDR := range ANUPF.DownLinkTunnel.PDR {
				if DLPDR == nil {
					smContext.SubPduSessLog.Errorln("AN Release Error")
					return fmt.Errorf("AN Release Error")
				} else {
					DLPDR.FAR.ApplyAction = smf_context.ApplyAction{Buff: false, Drop: true, Dupl: false, Forw: false, Nocp: false}
					DLPDR.FAR.State = smf_context.RULE_UPDATE
					farList = append(farList, DLPDR.FAR)
				}
			}
		}

		if len(farList) == 0 {
			// No activated path holds a downlink rule, so there is nothing on the user plane to
			// drop. A modification carrying no rule changes nothing, and when the default path
			// never activated the UPF may hold no session for it at all and answer "Session
			// context not found" (TS 29.244 clause 6.3.3.3).
			smContext.SubPduSessLog.Infoln("no activated data path holds a downlink rule; no PFCP modification to send")
		} else {
			defaultPath := smContext.Tunnel.DataPathPool.GetDefaultPath()
			ANUPF := defaultPath.FirstDPNode

			// Await only the UPF this actually sends to. Marking one entry per data path
			// while sending a single modification means the response handlers -- which
			// signal only once PendingUPF is empty -- never signal for a session with more
			// than one path, and the wait below does not end. The rules of the other paths
			// are still in farList, as they were before: that they go to one UPF is a
			// separate defect, and pretending to await answers that were never asked for
			// does not fix it.
			smContext.ResetPendingUPF(nil)
			smContext.AddPendingUPF(ANUPF.UPF.NodeID.Key())

			// The response handler only signals SBIPFCPCommunicationChan while the context
			// is in this state. Without the transition the modification was answered, the
			// signal was never sent, and the wait below never ended.
			stateBeforeModify := smContext.SMContextState
			smContext.ChangeState(smf_context.SmStatePfcpModify)

			// Sending PFCP modification with flag set to DROP the packets.
			err := sendModificationRequest(ANUPF.UPF.NodeID, smContext, pdrList, farList, barList, qerList, nil, nil, nil, ANUPF.UPF.PFCPPort())
			if err != nil {
				smContext.SubPduSessLog.Errorf("pfcp Session Modification Request failed: %v", err)

				abandonPendingModify(smContext, stateBeforeModify)
			} else {
				awaitingModification = true
			}
		}
	}

	if !awaitingModification {
		// Nothing was sent, so nothing will arrive. Waiting anyway left the AMF's
		// notification unanswered until its client gave up after 30 s, and left a reader
		// parked on a channel of depth one that belongs to this session: the next
		// modification, release or activation for it would have its response consumed
		// here and its own waiter would hang instead.
		smContext.SubPduSessLog.Infoln("no PFCP modification was sent, answering the notification without waiting")
		txn.Rsp = &httpwrapper.Response{Status: http.StatusNoContent}

		return nil
	}

	// Listening PFCP modification response.
	PFCPResponseStatus := <-smContext.SBIPFCPCommunicationChan

	httpResponse = HandlePFCPResponse(smContext, PFCPResponseStatus)
	txn.Rsp = httpResponse
	return nil
}

// abandonPendingModify undoes the bookkeeping for a modification that failed, whatever the
// reason: never sent, refused by the user plane, or unanswered.
//
// Both halves matter and they have to stay together, which is why they are one function.
// Leaving the state at PfcpModify strands the session for every later operation that expects
// to find it settled. Leaving the pending entry is worse and less obvious: the handover path
// merges into whatever PendingUPF already holds rather than replacing it
// (collectHoFARsForPFCPModify in n1n2_data_handler.go), and the response handlers signal
// SBIPFCPCommunicationChan only once the map is empty. An entry for a request that was never
// sent is deleted by no answer, so the next operation to wait on that channel waits for good --
// the indefinite wait this change exists to remove, reintroduced through its own failure path.
func abandonPendingModify(smContext *smf_context.SMContext, previous smf_context.SMContextState) {
	smContext.ChangeState(previous)
	smContext.ResetPendingUPF(nil)
}

// Handles PFCP response depending upon response cause recevied.
func HandlePFCPResponse(smContext *smf_context.SMContext,
	PFCPResponseStatus smf_context.PFCPSessionResponseStatus,
) *httpwrapper.Response {
	smContext.SubPfcpLog.Debugln("in HandlePFCPResponse")
	var httpResponse *httpwrapper.Response

	switch PFCPResponseStatus {
	case smf_context.SessionUpdateSuccess:
		smContext.SubCtxLog.Debugln("PDUSessionSMContextUpdate, PFCP Session Update Success")
		smContext.ChangeState(smf_context.SmStateActive)
		smContext.SubCtxLog.Debugln("SMContextState Change State:", smContext.SMContextState.String())
		httpResponse = &httpwrapper.Response{
			Status: http.StatusNoContent,
			Body:   nil,
		}
	case smf_context.SessionUpdateFailed:
		smContext.SubCtxLog.Debugln("PDUSessionSMContextUpdate, PFCP Session Update Failed")
		smContext.ChangeState(smf_context.SmStateActive)
		smContext.SubCtxLog.Debugln("PDUSessionSMContextUpdate, SMContextState Change State:", smContext.SMContextState.String())
		// It is just a template
		jsonData := models.NewSmContextUpdateError(smferrors.N1SmError)
		errBody := models.NewUpdateSmContext400Response()
		errBody.SetJsonData(*jsonData)
		httpResponse = &httpwrapper.Response{
			Status: http.StatusForbidden,
			Body:   errBody, // Depends on the reason why N4 fail
		}
	// A request never sent is answered as an unanswered one was before it was told apart.
	case smf_context.SessionUpdateTimeout, smf_context.SessionUpdateNotSent:
		smContext.SubCtxLog.Debugln("PDUSessionSMContextUpdate, PFCP Session Modification Timeout")

		problemDetail := smferrors.NewExtProblemDetailsWithCause("PFCP Session Mod Timeout", http.StatusGatewayTimeout, "PFCP Session Modification Timeout", "UPF_NOT_RESPONDING")

		// The release is recorded, and stored, before the user plane is deleted: a restart in between
		// then resumes it and accepts its Release Complete, instead of finding a session whose user
		// plane is gone and to which no Command will ever be sent.
		begun := beginReleaseByTransfer(smContext)

		// The release state, not the modification state: this branch releases the session, and the
		// deletion answers it waits on below are delivered only to a session in SmStatePfcpRelease.
		// In SmStatePfcpModify every one of them was withheld, so the release waited for good, holding
		// the lock of whoever reached it. The branch was unreachable while a modification timeout
		// could not find its session; now that it can, the release it starts has to be answerable.
		smContext.ChangeState(smf_context.SmStatePfcpRelease)
		smContext.SubCtxLog.Debugln("PDUSessionSMContextUpdate, SMContextState Change State:", smContext.SMContextState.String())

		// The answer goes back to the AMF's failure notification, whose callback answers with an empty
		// 204 and reads nothing of it. It carries no Release Command: one staged here reached no UE,
		// and its payload files were never removed. The Command goes by transfer, below.
		jsonData := models.NewSmContextUpdateError(problemDetail)
		responseBody := models.NewUpdateSmContext400Response()
		responseBody.SetJsonData(*jsonData)

		httpResponse = &httpwrapper.Response{
			Status: http.StatusGatewayTimeout,
			Body:   responseBody, // Depends on the reason why N4 fail
		}

		// Lawful Interception IRI-POI: this releases the session's tunnel, so it
		// ends the session as far as the subject's traffic is concerned, and owes
		// the release record and the withdrawal of the triggers it held. Every other
		// release reports before it releases the tunnel, and so does this one: a
		// trigger left installed, which this element still believes in, keeps its
		// keepalives flowing, which is exactly what stops the POI's fail-safe from
		// reclaiming it.
		//
		// This branch does not hold the lock, as beginReleaseByTransfer above takes
		// it itself, so it is taken around these two calls. Both hooks are idempotent —
		// ReportRelease is guarded by LiReleaseReported and UntriggerCC finds nothing
		// the second time — so the Release Complete that ends this release reports
		// nothing more.
		smContext.SMLock.Lock()
		reportAndUntask(smContext)
		smContext.SMLock.Unlock()

		// Bounded, as the Command sent below waits on it.
		err := releaseTunnelBounded(smContext)
		if err != nil {
			smContext.SubCtxLog.Errorf("pfcp session release error: %v ", err.Error())
		}

		// The Command goes through the N1N2 message transfer, with T3592 supervising it, and the
		// session waits for the UE's answer in SmStateInActivePending, as after a UE-requested
		// release, where its Release Complete is handled.
		smContext.ChangeState(smf_context.SmStateInActivePending)
		if begun {
			queueFirstReleaseCommand(smContext)
		}

	default:
		smContext.SubPduSessLog.Warnf("PDUSessionSMContextUpdate, SM Context State [%s] shouldn't be here\n", smContext.SMContextState)
		httpResponse = &httpwrapper.Response{
			Status: http.StatusNoContent,
			Body:   nil,
		}
	}

	smContext.SubPfcpLog.Debugln("out HandlePFCPResponse")
	return httpResponse
}

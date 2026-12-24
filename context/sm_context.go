// SPDX-FileCopyrightText: 2022-present Intel Corporation
// SPDX-FileCopyrightText: 2021 Open Networking Foundation <info@opennetworking.org>
// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"context"
	"fmt"
	"maps"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/omec-project/nas/v2/nasMessage"
	"github.com/omec-project/openapi/v2/Namf_Communication"
	"github.com/omec-project/openapi/v2/Nnrf_NFDiscovery"
	"github.com/omec-project/openapi/v2/Npcf_SMPolicyControl"
	"github.com/omec-project/openapi/v2/models"
	nrfCache "github.com/omec-project/openapi/v2/nrfcache"
	"github.com/omec-project/smf/factory"
	"github.com/omec-project/smf/logger"
	"github.com/omec-project/smf/metrics"
	"github.com/omec-project/smf/msgtypes/svcmsgtypes"
	"github.com/omec-project/smf/nasconv"
	"github.com/omec-project/smf/qos"
	errors "github.com/omec-project/smf/smferrors"
	"github.com/omec-project/smf/transaction"
	util "github.com/omec-project/smf/util"
	"github.com/omec-project/util/httpwrapper"
	mi "github.com/omec-project/util/metricinfo"
	"go.uber.org/zap"
)

const (
	CONNECTED                  = "Connected"
	DISCONNECTED               = "Disconnected"
	IDLE                       = "Idle"
	PDU_SESS_REL_CMD    string = "PDUSessionReleaseCommand"
	PDU_SESS_REL_REJECT string = "PDUSessionReleaseReject"
)

var (
	smContextPool    sync.Map
	canonicalRef     sync.Map
	seidSMContextMap sync.Map
)

var smContextActive atomic.Uint64

type SMContextState uint

const (
	SmStateInit SMContextState = iota
	SmStateActivePending
	SmStateActive
	SmStateInActivePending
	SmStateModify
	SmStatePfcpCreatePending
	SmStatePfcpModify
	SmStatePfcpRelease
	SmStateRelease
	SmStateN1N2TransferPending
	SmStateMax
)

func init() {
}

func incSMContextActive() uint64 {
	// The add returns the new value. Reading the variable again is a plain load racing with every
	// other caller's atomic store, and it can return a count from a different moment than the one
	// this call produced.
	return smContextActive.Add(1)
}

func decSMContextActive() uint64 {
	return smContextActive.Add(^uint64(0))
}

type UeIpAddr struct {
	Ip          net.IP
	UpfProvided bool
	Static      bool // Ip was allocated from staticIpInfo; ask HasStaticUeIpAddr, which UpfProvided overrides
}

// DeferredPolicyDecision is a policy decision held until the session can be modified.
type DeferredPolicyDecision struct {
	Decision *models.SmPolicyDecision
	// Reported is the update whose outcome was reported, when the decision came in the PCF's answer to
	// that report, and nil when it came in a notification.
	Reported *qos.PolicyUpdate
	// Answered are the PCC rules reported on in the chain the answer belongs to (qos.ReportedRules).
	Answered map[string]bool
}

// PendingRuleReport is a report of PCC rule outcomes that is still to be sent to the PCF.
type PendingRuleReport struct {
	Reports []models.RuleReport
	Update  *qos.PolicyUpdate // what they are the outcome of
}

type SMContext struct {
	Ref string `json:"ref" yaml:"ref" bson:"ref"`

	// SUPI or PEI
	Supi        string `json:"supi,omitempty" yaml:"supi" bson:"supi,omitempty"`
	Pei         string `json:"pei,omitempty" yaml:"pei" bson:"pei,omitempty"`
	Identifier  string `json:"identifier" yaml:"identifier" bson:"identifier"`
	Gpsi        string `json:"gpsi,omitempty" yaml:"gpsi" bson:"gpsi,omitempty"`
	Dnn         string `json:"dnn" yaml:"dnn" bson:"dnn"`
	UeTimeZone  string `json:"ueTimeZone,omitempty" yaml:"ueTimeZone" bson:"ueTimeZone,omitempty"` // ignore
	ServingNfId string `json:"servingNfId,omitempty" yaml:"servingNfId" bson:"servingNfId,omitempty"`
	// Guami is the AMF serving this session, as the AMF itself reported it on N11.
	// ServingNfId above is that AMF's instance UUID and cannot yield an AMF
	// identifier; TS 33.128's aMFID needs the region/set/pointer this carries.
	Guami             models.Guami `json:"guami" yaml:"guami" bson:"guami,omitempty"`
	SmStatusNotifyUri string       `json:"smStatusNotifyUri,omitempty" yaml:"smStatusNotifyUri" bson:"smStatusNotifyUri,omitempty"`

	UpCnxState         models.UpCnxState         `json:"upCnxState,omitempty" yaml:"upCnxState" bson:"upCnxState,omitempty"`
	AMFProfile         models.NFProfileDiscovery `json:"amfProfile" yaml:"amfProfile" bson:"amfProfile,omitempty"`
	SelectedPCFProfile models.NFProfileDiscovery `json:"selectedPCFProfile" yaml:"selectedPCFProfile" bson:"selectedPCFProfile,omitempty"`
	AnType             models.AccessType         `json:"anType" yaml:"anType" bson:"anType"`
	// RequestType is the 5GSM request type the AMF supplied when creating this
	// context — whether the UE asked for a new PDU session or for an existing one,
	// and whether it was an emergency request. It is a mandatory field of the
	// Lawful Interception establishment record, which without it would report every
	// session as an initial request.
	RequestType models.RequestType `json:"requestType,omitempty" yaml:"requestType" bson:"requestType,omitempty"`
	RatType     models.RatType     `json:"ratType,omitempty" yaml:"ratType" bson:"ratType,omitempty"`

	// ExtendedNasSmTimer is the AMF's indication that the extended NAS timer values for access
	// via a satellite NG-RAN cell apply to this session (TS 24.501 subclause 4.23.4).
	ExtendedNasSmTimer bool `json:"extendedNasSmTimer,omitempty" yaml:"extendedNasSmTimer" bson:"extendedNasSmTimer,omitempty"`

	// T3591Value and T3591Source are resolved once per session, as subclause 4.23.4 requires the
	// value to be calculated at the start of a procedure and not recalculated until it completes,
	// restarts or aborts. Ordinarily that is at creation, in SetCreateData. A session restored
	// from a record written before this field existed carries zero, and startT3591Locked resolves
	// it there rather than arming a timer with an interval time.NewTicker refuses.
	T3591Value time.Duration `json:"t3591Value,omitempty" yaml:"t3591Value" bson:"t3591Value,omitempty"`

	// T3591 is the live retransmission timer for a modification awaiting the UE's answer. It is
	// a goroutine handle, so it is neither serialised nor restored with the session.
	// NwModificationPending is true from the moment the network commits to modifying this session
	// until the procedure ends, however it ends. It is what makes a colliding UE request
	// recognisable, per TS 24.501 subclause 6.3.2.5 item d.
	//
	// T3591 alone will not do. It is armed only once the Command has gone out, and the procedure
	// starts a PFCP round trip earlier — a UE request arriving in that window is just as much a
	// collision as one arriving later, and would otherwise be refused instead of disregarded.
	//
	// Read and written under SMLock.
	// Not persisted, for the same reason T3591 and Realign are not: it describes a procedure that
	// is in flight right now. Restoring it from the database would leave a session with a
	// modification permanently pending — no timer, no procedure, and every UE modification request
	// for that session disregarded from then on.
	NwModificationPending bool `json:"-" yaml:"-" bson:"-"`

	// NwModificationGen counts the network-requested modifications started on this session, so
	// that a procedure finishing late can tell whether the session has moved on to a later one.
	// Read and written under SMLock; not persisted, for the reason NwModificationPending is not.
	NwModificationGen uint64 `json:"-" yaml:"-" bson:"-"`

	// DeferredPolicyDecisions holds the policy decisions that arrived while a network-requested
	// modification was pending, oldest first. Each is applied as a procedure of its own once the one
	// before it ends. TS 24.501 subclause 6.3.2.5 gives the network no way to run two at once: the
	// UE's answer to a Command carries no procedure transaction identity, so it cannot say which
	// Command it answers. Read and written under SMLock. Not persisted: like NwModificationPending,
	// it belongs to a procedure in flight, and a session restored without that procedure would
	// never start the next one.
	DeferredPolicyDecisions []DeferredPolicyDecision `json:"-" yaml:"-" bson:"-"`

	// PendingRuleReports are the reports of PCC rule outcomes to send to the PCF, oldest first, and
	// SendingRuleReports is true while a goroutine is sending them. One at a time: a rule's later
	// outcome must not be overtaken by an earlier one. Read and written under SMLock; not persisted.
	PendingRuleReports []PendingRuleReport `json:"-" yaml:"-" bson:"-"`
	SendingRuleReports bool                `json:"-" yaml:"-" bson:"-"`

	// NwModificationQuietFor is the T3591 interval of the pending modification once its Command has
	// been retransmitted, and zero before; NwModificationQuietUntil is when the session may start the next
	// network-requested modification after one that was. The UE answers every copy of a Command it
	// receives, and a network-requested Command carries no procedure transaction identity, so a late
	// answer to a retransmission is indistinguishable from an answer to the next Command; for one
	// T3591 interval after such a procedure ends, decisions are held as if it were still pending.
	// TS 24.501 subclause 6.3.2.3 NOTE 5 has the UE keep a PTI it assigned for at least the default
	// T3591 for the same reason; this is the network-side counterpart for the unassigned one. Read
	// and written under SMLock; not persisted, for the reason NwModificationPending is not.
	NwModificationQuietFor   time.Duration `json:"-" yaml:"-" bson:"-"`
	NwModificationQuietUntil time.Time     `json:"-" yaml:"-" bson:"-"`

	// NwModificationUnsent is true from the moment a network-requested modification starts until its
	// Command has been handed to the AMF. An answer arriving while it is set cannot be this
	// procedure's -- the UE has nothing of it to answer -- so it is a late answer to an earlier
	// Command, and is ignored. Read and written under SMLock; not persisted.
	NwModificationUnsent bool `json:"-" yaml:"-" bson:"-"`

	// RevertInFlight is open from the moment a modification whose user plane was programmed is
	// abandoned until the revert that puts the user plane back has finished, and nil otherwise.
	// Every transaction for the session waits for it before processing, and ApplyModification waits
	// for it too: the revert shares the session's uncorrelated PFCP response channel, and a
	// modification built before it would be undone by it. It is only ever set from inside the
	// session's queue (T3591's expiry, the realignment's correction and a held policy decision are
	// queued as session tasks),
	// so a transaction past its wait cannot see it set behind it. Not
	// persisted, as the fields above are not.
	RevertInFlight chan struct{} `json:"-" yaml:"-" bson:"-"`

	// RevertOwed is whether RevertInFlight is open, set and cleared with it under SMLock, and read
	// without the lock by the PFCP modification response handlers. They cannot take SMLock: in
	// adapter mode the response is handled inside the send, on a goroutine whose caller may hold it.
	// The revert's answer is delivered while one is owed whatever the session's state, and the
	// revert leaves the state alone: a NAS or NGAP handler that started it from inside a transaction
	// has its state machine set a state after it returns, possibly while the exchange is out or
	// after it has finished. Nothing else for the session is in flight while a revert is owed, so
	// the answer arriving then is the revert's. A restoration leaves the session alone while one is
	// owed, as it does while RuleExchangeOut is set.
	RevertOwed atomic.Bool `json:"-" yaml:"-" bson:"-"`

	// RuleExchangeOut is true while the PFCP exchange of a network-requested modification, or of the
	// revert of one, is out: set in the hold of SMLock that builds the request's rules in the tunnels,
	// and cleared in the hold that acts on the answer. SMLock is released in between, and a restoration
	// leaves the session alone meanwhile, since it would install rules the answer may take back. Read
	// and written under SMLock; not persisted.
	RuleExchangeOut bool `json:"-" yaml:"-" bson:"-"`

	// RevertFailed is set when a revert could not put the user plane back: the session enforces
	// parameters its UE was never told about, and no modification is started on it again. Only the
	// restart of that user plane clears it: the restoration then installs the committed policy.
	// The failure also marks the session SmStatePfcpRelease, but that mark cannot be relied on: a
	// revert started by a NAS or NGAP handler runs beside the transaction that started it, whose
	// state machine sets the state it returns after the handler, and so can set Active over the mark.
	// Read and written under SMLock; not persisted.
	RevertFailed bool `json:"-" yaml:"-" bson:"-"`

	// FailedRevert is the revert RevertFailed is about, set and cleared with it. The tunnels still hold
	// the rules it was to withdraw, so a restoration applies it to them before it installs them again.
	// Read and written under SMLock; not persisted: a session read back from the datastore is released
	// when its user plane restarts, never re-installed from its tunnels (SessionsAnchoredOn).
	FailedRevert *qos.PolicyUpdate `json:"-" yaml:"-" bson:"-"`

	// RanAnswerPending is true from the moment a modification is sent towards the radio until its
	// response or failure is acted on, or until the modification is abandoned. It is what tells a
	// stale answer from the one this session is waiting for; NwModificationPending cannot, because
	// it tracks the UE's half and the UE can answer before the radio does.
	RanAnswerPending bool `json:"-" yaml:"-" bson:"-"`

	T3591 *Timer `json:"-" yaml:"-" bson:"-"`

	// NwReleasePending is true from the moment a PDU SESSION RELEASE COMMAND is on its way to the UE
	// until the session is removed: PDU SESSION INACTIVE PENDING, which the collision rules of TS
	// 24.501 subclause 6.3.3.5 are about. It is kept apart from T3592 for the reason
	// NwModificationPending is kept apart from T3591: disabling the timer, or arming it only once the
	// update that carries the Command has finished its PFCP work, must not make the release look as
	// though it were not happening. ReleasePti is the PTI the Command carries, kept apart from Pti
	// because a later UE request that is refused overwrites Pti, and every copy of the Command must
	// carry the PTI of the first.
	//
	// T3592 is the live retransmission timer for that Command (subclause 6.3.3), nil while it is
	// disabled or not yet armed.
	//
	// Read and written under SMLock. NwReleasePending and ReleasePti are persisted, unlike
	// NwModificationPending: a release is not undone by a restart, and a session restored without
	// them would accept updates for a session the SMF had already decided to release, and take an
	// answer to any Command as its Release Complete. The restore resumes T3592 for it
	// (ReleaseRestored). The timer itself is a goroutine handle and is not persisted.
	NwReleasePending bool  `json:"nwReleasePending,omitempty" yaml:"nwReleasePending" bson:"nwReleasePending,omitempty"`
	ReleasePti       uint8 `json:"releasePti,omitempty" yaml:"releasePti" bson:"releasePti,omitempty"`
	// ReleaseOwner names the SMF instance that started the release (ReleaseOwnerID), so that at
	// start an instance resumes its own stored releases and not those of another instance sharing
	// the datastore.
	ReleaseOwner string `json:"releaseOwner,omitempty" yaml:"releaseOwner" bson:"releaseOwner,omitempty"`
	T3592        *Timer `json:"-" yaml:"-" bson:"-"`
	// ReleaseStored is true once the datastore has confirmed holding the release, as started: only
	// then is a session missing from it one another SMF instance removed, by completing the release,
	// and not one never stored. Not persisted; a session read back from the datastore was stored.
	ReleaseStored bool `json:"-" yaml:"-" bson:"-"`

	// Realign is set when the radio access network established only part of a modification. It is
	// acted on once the UE acknowledges that modification, not before.
	Realign *PendingRealignment `json:"-" yaml:"-" bson:"-"`

	// CommittedBeforeRanAnswer holds the update a UE completion committed while the radio's answer
	// was still outstanding. The two answers can arrive in either order, and the realignment is
	// normally built by the completion, by pruning the still-pending update to what the radio
	// established. When the UE is first there is no longer a pending update to prune -- it has been
	// committed whole, refused flows and all -- so the answer that follows has to build the
	// correction itself, and this is what it builds it from. Cleared as soon as that answer is
	// acted on, when the modification is abandoned, and when the next one replaces it.
	CommittedBeforeRanAnswer *qos.PolicyUpdate       `json:"-" yaml:"-" bson:"-"`
	T3591Source              NasTimerSource          `json:"t3591Source,omitempty" yaml:"t3591Source" bson:"t3591Source,omitempty"`
	PresenceInLadn           models.PresenceState    `json:"presenceInLadn,omitempty" yaml:"presenceInLadn" bson:"presenceInLadn,omitempty"` // ignore
	HoState                  models.HoState          `json:"hoState,omitempty" yaml:"hoState" bson:"hoState,omitempty"`
	DnnConfiguration         models.DnnConfiguration `json:"dnnConfiguration" yaml:"dnnConfiguration" bson:"dnnConfiguration,omitempty"` // ?

	Snssai         *models.Snssai       `json:"snssai" yaml:"snssai" bson:"snssai"`
	HplmnSnssai    *models.Snssai       `json:"hplmnSnssai,omitempty" yaml:"hplmnSnssai" bson:"hplmnSnssai,omitempty"`
	ServingNetwork models.PlmnIdNid     `json:"servingNetwork" yaml:"servingNetwork" bson:"servingNetwork,omitempty"`
	UeLocation     *models.UserLocation `json:"ueLocation,omitempty" yaml:"ueLocation" bson:"ueLocation,omitempty"`
	AddUeLocation  *models.UserLocation `json:"addUeLocation,omitempty" yaml:"addUeLocation" bson:"addUeLocation,omitempty"` // ignore

	// PDUAddress             net.IP `json:"pduAddress,omitempty" yaml:"pduAddress" bson:"pduAddress,omitempty"`
	PDUAddress *UeIpAddr `json:"pduAddress,omitempty" yaml:"pduAddress" bson:"pduAddress,omitempty"`

	// PolicyReportedIpv4 is the UE IPv4 address the PCF currently believes this session has. It is
	// not always PDUAddress: the policy association is created before the N4 session, so the PCF is
	// told the address the SMF allocated, and a UPF that allocates its own replaces it afterwards.
	// Keeping what was sent is what makes the report idempotent -- the establishment response can
	// arrive once per UPF in the path, and a session whose address never moved must send nothing.
	PolicyReportedIpv4 string `json:"policyReportedIpv4,omitempty" yaml:"policyReportedIpv4" bson:"policyReportedIpv4,omitempty"`

	// Client
	SMPolicyClient      *Npcf_SMPolicyControl.APIClient `json:"smPolicyClient,omitempty" yaml:"smPolicyClient" bson:"smPolicyClient,omitempty"`                // ?
	CommunicationClient *Namf_Communication.APIClient   `json:"communicationClient,omitempty" yaml:"communicationClient" bson:"communicationClient,omitempty"` // ?

	// encountered a cycle via *context.GTPTunnel
	Tunnel *UPTunnel `json:"-" yaml:"tunnel" bson:"-"`

	// LiReleaseReported guards the Lawful Interception release xIRI against a
	// double emit when a teardown traverses both the update-initiated delete and
	// the dedicated release handler. Transient; not serialized.
	LiReleaseReported bool `json:"-" yaml:"-" bson:"-"`

	// LiEstablishmentReported guards the Lawful Interception establishment xIRI,
	// which is emitted when the UPF answers the PFCP Session Establishment Request
	// — the point at which the session's F-SEID and F-TEID first exist. A session
	// spanning several UPFs draws a response from each, so without this the record
	// would be emitted once per UPF. Transient; not serialized.
	LiEstablishmentReported bool `json:"-" yaml:"-" bson:"-"`

	// LiCorrelation is the Lawful Interception correlation identifier of this session: the
	// anchor UPF's F-SEID when the anchor first accepted the session. It is kept for the
	// session's life, so the session's records and content carry one value (TS 103 221-2
	// clause 5.2.8) across a restart of a UPF, which assigns a new F-SEID, and across a
	// restart of the SMF, which reads it back. Set on every session while LI is configured,
	// so it says nothing about interception. Zero until set. Encoded as a string because the
	// datastore document is built through a generic map, whose numbers are float64.
	LiCorrelation uint64 `json:"liCorrelation,omitempty,string" yaml:"liCorrelation" bson:"liCorrelation,omitempty"`

	// LiContentLostReported holds, by warrant XID, the Lawful Interception warrants told that this
	// session's content is no longer intercepted after a failed release withdrew its triggers,
	// so each is told once. Transient; not serialized.
	LiContentLostReported map[string]bool `json:"-" yaml:"-" bson:"-"`

	BPManager *BPManager `json:"bpManager,omitempty" yaml:"bpManager" bson:"bpManager,omitempty"` // ignore

	DNNInfo *SnssaiSmfDnnInfo `json:"dnnInfo,omitempty" yaml:"dnnInfo" bson:"dnnInfo,omitempty"`

	// PCO Related
	ProtocolConfigurationOptions *ProtocolConfigurationOptions `json:"protocolConfigurationOptions" yaml:"protocolConfigurationOptions" bson:"protocolConfigurationOptions"` // ignore

	SubGsmLog      *zap.SugaredLogger `json:"-" yaml:"subGsmLog" bson:"-,"`     // ignore
	SubPfcpLog     *zap.SugaredLogger `json:"-" yaml:"subPfcpLog" bson:"-"`     // ignore
	SubPduSessLog  *zap.SugaredLogger `json:"-" yaml:"subPduSessLog" bson:"-"`  // ignore
	SubCtxLog      *zap.SugaredLogger `json:"-" yaml:"subCtxLog" bson:"-"`      // ignore
	SubConsumerLog *zap.SugaredLogger `json:"-" yaml:"subConsumerLog" bson:"-"` // ignore
	SubFsmLog      *zap.SugaredLogger `json:"-" yaml:"subFsmLog" bson:"-"`      // ignore
	SubQosLog      *zap.SugaredLogger `json:"-" yaml:"subQosLog" bson:"-"`      // ignore

	// encountered a cycle via *context.SMContext
	ActiveTxn *transaction.Transaction `json:"-" yaml:"activeTxn" bson:"-,"` // ignore
	// SM Policy related
	// Updates in policy from PCF
	SmPolicyUpdates []*qos.PolicyUpdate `json:"smPolicyUpdates" yaml:"smPolicyUpdates" bson:"smPolicyUpdates"` // ignore
	// Holds Session/PCC Rules and Qos/Cond/Charging Data
	SmPolicyData qos.SmCtxtPolicyData `json:"smPolicyData" yaml:"smPolicyData" bson:"smPolicyData"`
	// unsupported structure - madatory!
	SBIPFCPCommunicationChan chan PFCPSessionResponseStatus `json:"-" yaml:"sbiPFCPCommunicationChan" bson:"-"` // ignore

	// PendingUPF is excluded from JSON/BSON: it only tracks PFCP requests in flight for the
	// current process, so a DB/API snapshot of it would be stale the instant it is read, and
	// MarshalJSON/ToBsonM encode this field outside of PendingUPFLock (see below), so including
	// it would race the PFCP response handlers that mutate it concurrently.
	PendingUPF PendingUPF `json:"-" yaml:"-" bson:"-"` // ignore
	// PendingUPFLock guards PendingUPF against the same unlocked-handler/SMLock-holder conflict
	// LocalPurged has: releaseTunnel rebuilds PendingUPF under SMLock (both on the normal release
	// path and from HandlePduSessionContextReplacement), while the PFCP modification/deletion
	// response handlers delete from it without SMLock. A plain map under that pattern is a
	// concurrent read/write, which for Go maps is not just a race but a potential process-crashing
	// fatal error - unlike a scalar field, it cannot be made safe with atomic.Bool-style typing, so a
	// dedicated mutex (distinct from SMLock, and never held across a blocking channel op) guards it
	// instead.
	// Every read or write of PendingUPF, anywhere in the codebase, must go through the
	// ResetPendingUPF/AddPendingUPF/MergePendingUPF/DeletePendingUPF/HasPendingUPF/PendingUPFIsEmpty
	// methods below rather than the field directly - a lock only some accessors take does not
	// prevent the concurrent map access the others still cause.
	PendingUPFLock sync.Mutex `json:"-" yaml:"-" bson:"-"` // ignore
	// EstablishmentFailed latches a rejection seen from any UPF while PendingUPF is drained, so the
	// verdict queued once it empties reflects every response gathered, not only the last one.
	EstablishmentFailed bool `json:"-" yaml:"-" bson:"-"` // ignore
	// createInFlight is true from the moment the create FSM starts its establishment until the
	// session leaves SmStatePfcpCreatePending (BeginCreate .. ChangeState). It, not SMContextState, is
	// what tells restoration a create still owns the session: SMContextState is written by ChangeState
	// without SMLock, so a restoration sweep reading it races that write, whereas this is guarded by
	// PendingUPFLock on both sides. Unlike PendingUPF it stays true after the batch drains and after
	// the FSM has taken the queued verdict off the channel, because until the state changes a response
	// to a reissue would still be taken for the create's own.
	createInFlight bool
	// createLegLost latches, while createInFlight, that a UPF restarted after accepting its leg of the
	// create and so no longer holds that leg's rules. FinishCreate turns a success verdict into a
	// failure when it is set; the verdict already queued, or still to be queued, is left untouched.
	// Cleared with createInFlight.
	createLegLost bool
	// NodeID(string form) to PFCP Session Context
	PFCPContext map[string]*PFCPSessionContext `json:"-" yaml:"pfcpContext" bson:"-"`
	// seidToPFCPCtx indexes PFCPContext by each entry's local SEID, giving the entry's stable key
	// (the UPF address resolved when it was allocated) and NodeID without iterating PFCPContext.
	// GetPFCPContextKeyByLocalSEID/GetNodeIDByLocalSEID read it, and they run from handlers that do
	// NOT hold SMLock -- the establishment send-error handler on the transaction goroutine, and the
	// modification/deletion response handlers -- while AllocateLocalSEIDForDataPath inserts
	// PFCPContext entries under SMLock (e.g. a PSA/ULCL branch activation reached from a response
	// handler). Iterating the live PFCPContext map concurrently with that insertion is not just a
	// race but a process-crashing fatal error ("concurrent map iteration and map write"), so those
	// lookups read this index under seidToPFCPCtxLock instead. Taking SMLock in them would deadlock
	// the establishment response handler, which already holds it. Rebuilt wherever PFCPContext is
	// (AllocateLocalSEIDForDataPath and the DB restore path), exactly as PendingUPF is.
	seidToPFCPCtx     map[uint64]seidPFCPRef `json:"-" yaml:"-" bson:"-"`
	seidToPFCPCtxLock sync.RWMutex           `json:"-" yaml:"-" bson:"-"`
	// TxnBus per subscriber
	TxnBus transaction.TxnBus `json:"-" yaml:"txnBus" bson:"-"` // ignore
	// SMTxnBusLock sync.Mutex         `json:"smTxnBusLock,omitempty" yaml:"smTxnBusLock" bson:"smTxnBusLock,omitempty"` // ignore
	SMTxnBusLock sync.Mutex `json:"-" yaml:"smTxnBusLock" bson:"-"` // ignore
	// lock
	// SMLock sync.Mutex `json:"smLock,omitempty" yaml:"smLock" bson:"smLock,omitempty"` // ignore
	SMLock sync.Mutex `json:"-" yaml:"smLock" bson:"-"` // ignore

	// stateLock guards SMContextState between ChangeState, its only writer once the context is
	// published, and the readers that do not share a goroutine or SMLock with that writer. The PFCP
	// modification/deletion response handlers are such readers: they cannot take SMLock (see
	// LocalPurged and RevertOwed), and ChangeState is not always called with it held either. It is
	// held for the one read or write only, so it can be taken with or without SMLock.
	// Those readers go through CurrentState rather than the field.
	stateLock sync.RWMutex `json:"-" yaml:"-" bson:"-"`

	SMContextState                      SMContextState `json:"smContextState" yaml:"smContextState" bson:"smContextState"`
	PDUSessionID                        int32          `json:"pduSessionID" yaml:"pduSessionID" bson:"pduSessionID"`
	OldPduSessionId                     int32          `json:"oldPduSessionId,omitempty" yaml:"oldPduSessionId" bson:"oldPduSessionId,omitempty"`
	SelectedPDUSessionType              uint8          `json:"selectedPDUSessionType,omitempty" yaml:"selectedPDUSessionType" bson:"selectedPDUSessionType,omitempty"`
	UnauthenticatedSupi                 bool           `json:"unauthenticatedSupi,omitempty" yaml:"unauthenticatedSupi" bson:"unauthenticatedSupi,omitempty"`                                                 // sUPIUnauthenticated, TS 33.128 table 6.2.3-1
	PDUSessionRelease_DUE_TO_DUP_PDU_ID bool           `json:"pduSessionRelease_DUE_TO_DUP_PDU_ID,omitempty" yaml:"pduSessionRelease_DUE_TO_DUP_PDU_ID" bson:"pduSessionRelease_DUE_TO_DUP_PDU_ID,omitempty"` // ignore
	// atomic because the PFCP modification/deletion response handlers read it without SMLock:
	// the producer side holds SMLock across its blocking wait on SBIPFCPCommunicationChan, so a
	// handler that took SMLock to send on that channel would deadlock against itself.
	// JSON and BSON exclude this runtime synchronization flag.
	LocalPurged atomic.Bool `json:"-" yaml:"localPurged" bson:"-"`
	// NAS
	Pti                     uint8 `json:"pti,omitempty" yaml:"pti" bson:"pti,omitempty"` // ignore
	EstAcceptCause5gSMValue uint8 `json:"estAcceptCause5gSMValue,omitempty" yaml:"estAcceptCause5gSMValue" bson:"estAcceptCause5gSMValue,omitempty"`

	// activeIP, activeUpf and activeEnterprise are the ip/upf/enterprise labels the
	// smf_pdu_session_profile series was published with on entering SmStateActive. Leaving
	// Active must delete that exact series; re-deriving these labels at that later point can
	// disagree with what was recorded on entry (e.g. the tunnel resolves differently, or
	// PDUAddress.Ip has already been reset by ReleaseUeIpAddr) and leave the original series
	// behind.
	activeIP         string `json:"-" yaml:"-" bson:"-"`
	activeUpf        string `json:"-" yaml:"-" bson:"-"`
	activeEnterprise string `json:"-" yaml:"-" bson:"-"`

	// lastUpfName and lastUpfIP are the UPF identity getSmCtxtUpf most recently resolved from
	// the tunnel. releaseTunnel clears Tunnel before RemoveSMContext publishes the terminal
	// disconnect event, so without this the final Kafka event would report an empty UPF.
	lastUpfName string `json:"-" yaml:"-" bson:"-"`
	lastUpfIP   string `json:"-" yaml:"-" bson:"-"`

	// CreatedSmfCount and CreatedSeq record when the session was created: the smfCount of the SMF
	// start that created it and its place in that start's sequence. They order the sessions stored
	// for one subscriber and PDU session ID, so that after a restart the most recently created is
	// served and the others are released. Zero in a document written before they existed.
	CreatedSmfCount int32  `json:"createdSmfCount,omitempty" yaml:"createdSmfCount" bson:"createdSmfCount,omitempty"`
	CreatedSeq      uint64 `json:"createdSeq,omitempty" yaml:"createdSeq" bson:"createdSeq,omitempty"`

	// restoredFromStore is set on a context read back from the datastore rather than created by this
	// process. Such a session was never counted in the session gauge, and the rule identifiers it
	// carries were allocated by an earlier incarnation, so releasing it frees none of them here. It is
	// not re-installed on a user plane that restarts.
	restoredFromStore bool `json:"-" yaml:"-" bson:"-"`
	// restoreAnnounced is set once SessionRestored has been told of this context, so it is told
	// once however many lookups find it.
	restoreAnnounced atomic.Bool
}

// SessionRestored, when set, is told of each session GetSMContext serves from the datastore, once,
// after the session is in the pool and outside the locks admitting it took. Lawful Interception
// sets it: a warrant provisioned while the session was only in the datastore was applied to the
// sessions in the pool, and this one was not among them. Nil otherwise, which costs a restore
// nothing.
var SessionRestored func(*SMContext)

// announceRestored tells SessionRestored of a session a lookup has just served from the datastore.
func announceRestored(smContext *SMContext) {
	if SessionRestored == nil || smContext == nil || !smContext.restoredFromStore {
		return
	}
	if smContext.restoreAnnounced.CompareAndSwap(false, true) {
		SessionRestored(smContext)
	}
}

func canonicalName(identifier string, pduSessID int32) (canonical string) {
	return fmt.Sprintf("%s-%d", identifier, pduSessID)
}

func ResolveRef(identifier string, pduSessID int32) (ref string, err error) {
	if value, ok := canonicalRef.Load(canonicalName(identifier, pduSessID)); ok {
		ref = value.(string)
		err = nil
	} else {
		ref = ""
		err = fmt.Errorf(
			"UE '%s' - PDUSessionID '%d' not found in SMContext", identifier, pduSessID)
	}
	return
}

func NewSMContext(identifier string, pduSessID int32) (smContext *SMContext) {
	smContext = new(SMContext)
	// Create Ref and identifier
	smContext.Ref = uuid.New().URN()

	smContext.SMContextState = SmStateInit
	smContext.Identifier = identifier
	smContext.PDUSessionID = pduSessID
	smContext.CreatedSmfCount, smContext.CreatedSeq = nextCreationStamp()
	smContext.PFCPContext = make(map[string]*PFCPSessionContext)

	// initialize SM Policy Data
	smContext.SBIPFCPCommunicationChan = make(chan PFCPSessionResponseStatus, 1)
	smContext.SmPolicyUpdates = make([]*qos.PolicyUpdate, 0)
	smContext.SmPolicyData.Initialize()

	smContext.ProtocolConfigurationOptions = &ProtocolConfigurationOptions{
		DNSIPv4Request: false,
		DNSIPv6Request: false,
	}

	// initialise log tags
	smContext.initLogTags()

	// Published only once it is fully built, and this is the last thing built. Anything that finds
	// the context -- by ref, by canonical name, or by ranging the pool -- would otherwise be able
	// to observe one whose maps, channels or loggers have not been assigned yet: a data race on
	// every field above, and a nil dereference on the Sub*Log fields, which every handler uses
	// before it does anything else. Publishing after the maps but before initLogTags would close
	// the first of those and leave the second.
	smContextPool.Store(smContext.Ref, smContext)
	canonicalRef.Store(canonicalName(identifier, pduSessID), smContext.Ref)

	// Sess Stats
	smContextActive := incSMContextActive()
	metrics.SetSessStats(SMF_Self().NfInstanceID, smContextActive)

	return smContext
}

func (smContext *SMContext) initLogTags() {
	smContext.SubPfcpLog = logger.PfcpLog.With("uuid", smContext.Ref, "id", smContext.Identifier, "pduid", smContext.PDUSessionID)
	smContext.SubCtxLog = logger.CtxLog.With("uuid", smContext.Ref, "id", smContext.Identifier, "pduid", smContext.PDUSessionID)
	smContext.SubPduSessLog = logger.PduSessLog.With("uuid", smContext.Ref, "id", smContext.Identifier, "pduid", smContext.PDUSessionID)
	smContext.SubGsmLog = logger.GsmLog.With("uuid", smContext.Ref, "id", smContext.Identifier, "pduid", smContext.PDUSessionID)
	smContext.SubConsumerLog = logger.ConsumerLog.With("uuid", smContext.Ref, "id", smContext.Identifier, "pduid", smContext.PDUSessionID)
	smContext.SubFsmLog = logger.FsmLog.With("uuid", smContext.Ref, "id", smContext.Identifier, "pduid", smContext.PDUSessionID)
	smContext.SubQosLog = logger.QosLog.With("uuid", smContext.Ref, "id", smContext.Identifier, "pduid", smContext.PDUSessionID)
}

// ResetPendingUPF replaces PendingUPF with entries (an empty map if entries is nil).
func (smContext *SMContext) ResetPendingUPF(entries PendingUPF) {
	if entries == nil {
		entries = make(PendingUPF)
	}
	smContext.PendingUPFLock.Lock()
	defer smContext.PendingUPFLock.Unlock()
	smContext.PendingUPF = entries
	// A fresh batch starts clean. AggregateEstablishmentResponse clears EstablishmentFailed only when
	// it drains the batch to empty and produces a verdict; a batch abandoned before that (e.g. another
	// request fails synchronously and wakes the create waiter, then a retry replaces PendingUPF) would
	// otherwise carry a stale rejection into the new batch and report an all-accepted retry as failed.
	// Reset under the same lock as the map so the latch and the batch it tracks never disagree.
	smContext.EstablishmentFailed = false
}

// AddPendingUPF marks nodeIP as awaiting a PFCP response, creating PendingUPF first if nil.
func (smContext *SMContext) AddPendingUPF(nodeIP string) {
	smContext.PendingUPFLock.Lock()
	defer smContext.PendingUPFLock.Unlock()
	if smContext.PendingUPF == nil {
		smContext.PendingUPF = make(PendingUPF)
	}
	smContext.PendingUPF[nodeIP] = true
}

// MergePendingUPF adds every entry of entries into PendingUPF without clearing what is already
// there (unlike ResetPendingUPF), creating PendingUPF first if nil.
func (smContext *SMContext) MergePendingUPF(entries PendingUPF) {
	if len(entries) == 0 {
		return
	}
	smContext.PendingUPFLock.Lock()
	defer smContext.PendingUPFLock.Unlock()
	if smContext.PendingUPF == nil {
		smContext.PendingUPF = make(PendingUPF)
	}
	maps.Copy(smContext.PendingUPF, entries)
}

// DeletePendingUPF removes nodeIP and reports whether PendingUPF is now empty, as one atomic
// operation: splitting the delete and the emptiness check across two lock acquisitions would let
// a concurrent writer's entry land in between and be missed by the check.
func (smContext *SMContext) DeletePendingUPF(nodeIP string) (empty bool) {
	smContext.PendingUPFLock.Lock()
	defer smContext.PendingUPFLock.Unlock()
	delete(smContext.PendingUPF, nodeIP)
	return smContext.PendingUPF.IsEmpty()
}

// HasPendingUPF reports whether nodeIP is already recorded in PendingUPF.
func (smContext *SMContext) HasPendingUPF(nodeIP string) bool {
	smContext.PendingUPFLock.Lock()
	defer smContext.PendingUPFLock.Unlock()
	_, exist := smContext.PendingUPF[nodeIP]
	return exist
}

// PendingUPFIsEmpty reports whether PendingUPF currently has no entries.
func (smContext *SMContext) PendingUPFIsEmpty() bool {
	smContext.PendingUPFLock.Lock()
	defer smContext.PendingUPFLock.Unlock()
	return smContext.PendingUPF.IsEmpty()
}

// BeginCreate marks the start of the create FSM's establishment: from here until the session leaves
// SmStatePfcpCreatePending (see FinishCreate) the create owns the session, and restoration leaves it
// alone. Called before the rules are sent, so no
// response can arrive for a create not yet marked.
func (smContext *SMContext) BeginCreate() {
	smContext.PendingUPFLock.Lock()
	defer smContext.PendingUPFLock.Unlock()
	smContext.createInFlight = true
	smContext.createLegLost = false
}

// NoteRestartDuringCreate is restoration's one question to a session's create. It reports whether a
// create is in flight, in which case the session is not restoration's to touch: reissuing over it
// resets the pending batch and rejection latch, and drains a verdict the FSM has yet to read, so a
// rejected create can come out a success. legLost says the restarted UPF had already accepted its
// leg and has lost it; that is latched here and applied by FinishCreate, so the create completes as
// a failure rather than a success without that node's rules -- whether the batch is still waiting on
// other UPFs or has already drained and queued its verdict. It does nothing, and reports false, when
// no create is in flight.
func (smContext *SMContext) NoteRestartDuringCreate(legLost bool) (inFlight bool) {
	smContext.PendingUPFLock.Lock()
	defer smContext.PendingUPFLock.Unlock()
	if !smContext.createInFlight {
		return false
	}
	if legLost {
		smContext.createLegLost = true
	}
	return true
}

// FinishCreate returns the verdict the create is to act on: the one it received, except that a
// success becomes a failure when a UPF lost its leg to a restart while the create was in flight.
// Called as soon as the FSM has taken the verdict off the session's channel.
//
// It does not end the create's ownership of the session. The FSM changes the state only after its
// handler returns -- and, when the create failed, only once the failure handler has told the AMF and
// begun the rollback -- and until then the state is still SmStatePfcpCreatePending, which is what
// the establishment response handler gates its verdict on. A restoration sweep that found the
// session free in that interval would reissue its rules, and an immediate response would queue a
// second establishment verdict for whichever unrelated modification or release next reads the
// channel. Ownership ends in ChangeState, when the session leaves that state.
func (smContext *SMContext) FinishCreate(verdict PFCPSessionResponseStatus) PFCPSessionResponseStatus {
	smContext.PendingUPFLock.Lock()
	defer smContext.PendingUPFLock.Unlock()
	if smContext.createLegLost && verdict == SessionEstablishSuccess {
		return SessionEstablishFailed
	}
	return verdict
}

// endCreate ends the create's ownership of the session, so restoration may touch it again.
func (smContext *SMContext) endCreate() {
	smContext.PendingUPFLock.Lock()
	defer smContext.PendingUPFLock.Unlock()
	smContext.createInFlight = false
	smContext.createLegLost = false
}

// AggregateEstablishmentResponse folds one UPF's establishment verdict into the batch the create
// procedure waits on, as a single atomic operation under PendingUPFLock. The establishment response
// handlers hold SMLock, but the modification and deletion response handlers mutate PendingUPF
// without it, so SMLock does not serialize all accesses -- only PendingUPFLock does. The map and the
// EstablishmentFailed latch it drains alongside must therefore be touched only through this (and the
// sibling PendingUPF helpers), never the field directly.
//
// upfIP is the UPF that just responded and accepted is its verdict. tracked reports whether that
// UPF belonged to the pending batch; only those responses count toward the create verdict, so a
// response from an unrelated PSA/ULCL branch addition (BPManager.PendingUPF, a separate map)
// returns tracked=false and changes nothing. When the response was tracked and draining it empties
// the batch, signal is true and verdict carries the aggregate: SessionEstablishFailed if any UPF in
// the batch rejected, SessionEstablishSuccess otherwise. EstablishmentFailed latches a rejection
// across responses and is cleared once the verdict is produced, so the next batch starts clean.
//
// The channel send that delivers the verdict is deliberately left to the caller: PendingUPFLock is
// never held across a blocking channel operation, so the caller performs the (non-blocking) send
// after this returns.
func (smContext *SMContext) AggregateEstablishmentResponse(upfIP string, accepted bool) (tracked, signal bool, verdict PFCPSessionResponseStatus) {
	smContext.PendingUPFLock.Lock()
	defer smContext.PendingUPFLock.Unlock()

	if _, pending := smContext.PendingUPF[upfIP]; !pending {
		return false, false, verdict
	}
	delete(smContext.PendingUPF, upfIP)
	if !accepted {
		smContext.EstablishmentFailed = true
	}
	if !smContext.PendingUPF.IsEmpty() {
		return true, false, verdict
	}
	verdict = SessionEstablishSuccess
	if smContext.EstablishmentFailed {
		verdict = SessionEstablishFailed
	}
	smContext.EstablishmentFailed = false
	return true, true, verdict
}

// WaitForOwedRevert blocks while a revert is owed on the session, and returns holding nothing. The
// caller must hold neither SMLock nor the transaction bus lock: the revert takes SMLock to build.
func (smContext *SMContext) WaitForOwedRevert() {
	for {
		smContext.SMLock.Lock()
		owed := smContext.RevertInFlight
		smContext.SMLock.Unlock()
		if owed == nil {
			return
		}
		<-owed
	}
}

// CurrentState returns the session's state. It is safe without SMLock; see stateLock.
func (smContext *SMContext) CurrentState() SMContextState {
	smContext.stateLock.RLock()
	defer smContext.stateLock.RUnlock()
	return smContext.SMContextState
}

func (smContext *SMContext) ChangeState(nextState SMContextState) {
	currentState := smContext.CurrentState()
	if currentState == nextState {
		// Not a real transition (e.g. a retry/no-op ChangeState call with the same target
		// state): skip the metrics/Kafka publish below so callers that re-invoke ChangeState
		// for logging purposes don't emit duplicate terminal events.
		return
	}
	if currentState == SmStateRelease {
		// RemoveSMContext already deleted this session from the pool. The FSM handler that
		// triggered it still returns a "next" state of its own (e.g. SmStateInit) and
		// HandleEvent applies it unconditionally, so without this guard a released session
		// would keep mutating state and re-publishing Kafka events (potentially resurrecting
		// it downstream) after it no longer exists. Release is terminal.
		return
	}

	// Update Subscriber profile Metrics
	if nextState == SmStateActive || currentState == SmStateActive {
		if nextState == SmStateActive {
			upf, _ := smContext.getSmCtxtUpf()

			// enterprise name
			ent := "na"
			if smfContext.EnterpriseList != nil {
				entMap := *smfContext.EnterpriseList
				smContext.SubCtxLog.Debugf("context state change, Enterprises configured = [%v], subscriber slice sst [%v], sd [%v]",
					entMap, smContext.Snssai.GetSst(), smContext.Snssai.GetSd())
				ent = entMap[strconv.Itoa(int(smContext.Snssai.GetSst()))+smContext.Snssai.GetSd()]
			} else {
				smContext.SubCtxLog.Debug("context state change, enterprise info not available")
			}

			smContext.activeIP = smContext.PDUAddress.Ip.String()
			smContext.activeUpf = upf
			smContext.activeEnterprise = ent
			metrics.SetSessProfileStats(smContext.Identifier, smContext.activeIP, nextState.String(),
				upf, ent, 1)
		} else {
			// Delete the exact series recorded on entry rather than setting a fresh one to 0:
			// re-deriving the ip/upf/enterprise labels now can disagree with what was recorded
			// then (e.g. ReleaseUeIpAddr has already reset PDUAddress.Ip to 0.0.0.0 by this point)
			// and leave the original "active" series behind forever, showing the session twice.
			metrics.DeleteSessProfileStats(smContext.Identifier, smContext.activeIP, currentState.String(),
				smContext.activeUpf, smContext.activeEnterprise)
		}
	}

	smContext.SubCtxLog.Infof("context state change, current state[%v] next state[%v]",
		currentState.String(), nextState.String())
	smContext.stateLock.Lock()
	smContext.SMContextState = nextState
	smContext.stateLock.Unlock()
	if nextState != SmStatePfcpCreatePending {
		// After the state is written, not before: with the guard down while the state still read
		// create-pending, a restoration sweep would find the session free in a state that makes a
		// reissue's response look like the create's own.
		smContext.endCreate()
	}

	// Published after the state is updated so the Kafka event reports the state being entered,
	// not the one being left.
	smContext.PublishSmCtxtInfo()
}

// RangeSMContexts calls fn for each live SM context (fn returns false to stop).
// The Lawful Interception POI uses it to scan already-established sessions when a
// warrant is activated over X1.
func RangeSMContexts(fn func(*SMContext) bool) {
	smContextPool.Range(func(_, v any) bool {
		sc, ok := v.(*SMContext)
		if !ok {
			return true
		}
		return fn(sc)
	})
}

// *** add unit test ***//
func GetSMContext(ref string) (smContext *SMContext) {
	if value, ok := smContextPool.Load(ref); ok {
		smContext = value.(*SMContext)
	} else if factory.SmfConfig.Configuration.EnableDbStore && !IsSmContextDeleteFailed(ref) {
		// IsSmContextDeleteFailed excludes refs whose by-ref document RemoveSMContextLocked
		// could not delete: without that check, a pool miss right after a failed delete would
		// read the still-present, released document back from Mongo and resurrect it here.
		if dbContext := GetSMContextByRefInDB(ref); dbContext != nil {
			// Read before admission: once admitted, the context is published, and another request
			// can change it under its lock. ReleaseRestored checks the live state again under it.
			releasePending := dbContext.NwReleasePending
			// A stored session superseded by a later one for the same PDU session is released here
			// rather than served as live.
			smContext = admitRestored(dbContext)
			announceRestored(smContext)
			// Only the context this call admitted: one another caller restored first has had its
			// release resumed already.
			if smContext == dbContext && releasePending && ReleaseRestored != nil {
				ReleaseRestored(smContext)
			}
		}
	}

	return
}

// ReleaseRestored resumes the release of a session restored from the datastore with its release
// pending. The producer package sets it: it owns the release procedure, and this package cannot
// import it. Called holding no lock.
var ReleaseRestored func(smContext *SMContext)

// SessionsAnchoredOn returns the SM contexts that hold a PFCP session on the given node.
//
// There is no index from a user-plane node to the sessions anchored on it, so this ranges the
// pool. The PFCP context of each session is keyed by the node's address, which is the same key
// the session establishment path uses, so membership is a lookup rather than a walk of the data
// path.
//
// The result is a snapshot. Sessions established after it are already correct on a node that has
// just restarted and must not be re-installed, and sessions released after it must not be
// resurrected — so callers work from the list as taken and re-check liveness before acting on any
// entry.
//
// recovery is the node's recovery timestamp after the restart being repaired, and it covers the
// sessions the snapshot alone does not: those the restarted node acknowledged *before* the
// snapshot was taken. A UE that re-attaches while the restart is still being detected has its new
// session established on the restarted node, and without this it would be re-established over
// itself. Zero excludes nothing on this ground.
// The second return names the sessions that could not be examined, rather than counting them.
//
// A session whose lock could not be taken cannot have its PFCPContext read, so there is no way to
// tell whether it is anchored on this node or on another one -- and counting it against this node
// makes a UPF with nothing on it report sessions it does not have. The references are returned so
// the caller can decide which of them it has previously seen on this node; Ref is assigned before
// the context is published to the pool and never changes, so reading it without the lock is safe.
// The third return counts sessions anchored here whose first establishment is still outstanding.
// They are excluded from restoration deliberately -- reissuing over an establishment in flight
// overwrites it -- but a caller that sees no anchored sessions must not conclude the node is empty
// when this is non-zero.
//
// Sessions read back from the datastore after this process started are returned with the others,
// whatever else would exclude them, unless a later session superseded them, and the caller tells
// them apart by RestoredFromStore: they are not re-installed but released, since their UE addresses
// were allocated by an earlier start of the SMF, and this one has them reserved only if it could
// read the stored sessions at startup.
func SessionsAnchoredOn(nodeID NodeID, recovery time.Time) (anchoredSessions []*SMContext, couldNotExamine []string, stillEstablishing int) {
	nodeIP := nodeID.ResolveNodeIdToIp().String()

	anchored := make([]*SMContext, 0)
	unexaminable := make([]string, 0)
	restored := 0
	scanned, superseded, establishing, recreated := 0, 0, 0, 0
	otherKeys := make(map[string]int)
	smContextPool.Range(func(_, value any) bool {
		smContext, ok := value.(*SMContext)
		if !ok || smContext == nil {
			return true
		}
		scanned++

		// TryLock, never Lock. This ranges every session in the pool, so blocking on one session's
		// lock makes a global sweep wait on a single session's procedure. The codebase holds SMLock
		// across network calls -- the N1N2 transfer to the AMF, among others -- so that wait is
		// unbounded, and a sweep stuck behind it never returns. Observed on a cluster: one session
		// held the lock and every subsequent restoration for that UPF stopped before its first log
		// line.
		//
		// Skipping a session whose lock is held is the right answer rather than a concession. A
		// session mid-procedure is being established, modified or torn down, and none of those is a
		// session the restarted node was holding.
		if !smContext.SMLock.TryLock() {
			unexaminable = append(unexaminable, smContext.Ref)
			return true
		}
		// By the node, not by nodeIP: an FQDN UPF can come back at another address than the one the
		// session was allocated under (MovePFCPContext).
		pfcpKey, onThisNode := smContext.PFCPContextKeyForNode(nodeID)
		pfcpContext := smContext.PFCPContext[pfcpKey]
		// A session the node has never acknowledged is not a session it was holding. The entry is
		// created when the rules are allocated and RemoteSEID is filled in only when the
		// establishment response arrives, so a zero that restoration did not write means an
		// establishment is still outstanding: a session being set up alongside the restart rather
		// than one lost to it.
		//
		// Restoring one overwrites the establishment in flight. Seen on a cluster, three
		// milliseconds either side of the race: the UE address was pinned to the SMF's placeholder
		// before the UPF had chosen one, and the subscriber came up on an address outside the pool
		// with no downlink -- a worse outcome than the stall this change exists to fix.
		neverAcknowledged := onThisNode && pfcpContext.RemoteSEID == 0 && !pfcpContext.ClearedByRestoration
		// A session the restarted incarnation itself acknowledged is not one it lost: the UE
		// re-attached while the restart was being detected, and its new session is already on the
		// node. Restoring it re-establishes a live session, the node answers with a second SEID,
		// and the first is left behind on it. See AcknowledgedAtRecovery for why the timestamp,
		// not the time, is what identifies the incarnation.
		acknowledgedByRestarted := onThisNode && !neverAcknowledged && !recovery.IsZero() &&
			pfcpContext.AcknowledgedAtRecovery.Unix() == recovery.Unix()
		// A session whose create is still in flight is being set up, not recovered from this restart,
		// even when the restarted node has already acknowledged its own leg: a create whose data path
		// spans several UPFs only completes once every one of them has answered, and the others may
		// still be outstanding (or one may have rejected). Reissuing over it is worse than the
		// neverAcknowledged case above -- SendPFCPRules resets PendingUPF while the context is
		// SmStatePfcpCreatePending, and reissue drains a verdict the create has not yet read -- so the
		// create's rejection latch could be cleared or its verdict lost, turning a create that one UPF
		// rejected into a false success. So the create is left to finish and this sweep skips the
		// session. That includes a create whose batch has already drained: its verdict is queued and
		// only the FSM may consume it.
		//
		// The one case that cannot simply be skipped: the restarted node had already accepted its leg
		// (acknowledged under an earlier incarnation) and then lost it in the restart while the create
		// has yet to finish. No later sweep would revisit it -- re-association has already recorded the
		// new recovery timestamp, so unchanged heartbeats do not trigger one -- and the create would
		// complete as a success with no forwarding rules on this node. Reissuing is still wrong, so the
		// loss is latched on the create (NoteRestartDuringCreate) and FinishCreate turns its verdict
		// into a failure; the failure path then runs.
		//
		// Whether a create is in flight is read from the create's own lifecycle, guarded by
		// PendingUPFLock, and not from the session's state: the loss has to be latched in the same hold
		// that finds the create in flight, and ChangeState does not take SMLock (see fsm/handler.go),
		// so a state read here, even through CurrentState, could have moved on before the latch.
		lostAcceptedLeg := onThisNode && !neverAcknowledged && !acknowledgedByRestarted && !recovery.IsZero()
		createInFlight := onThisNode && smContext.NoteRestartDuringCreate(lostAcceptedLeg)
		if createInFlight && lostAcceptedLeg {
			smContext.SubPfcpLog.Warnf("UPF[%s] restarted after accepting this session's create, which has not finished; "+
				"failing the create instead of completing it without that node's rules", nodeIP)
		}
		identifier, pduSessionID, ref := smContext.Identifier, smContext.PDUSessionID, smContext.Ref
		wasRestored := smContext.restoredFromStore
		if !onThisNode {
			for key := range smContext.PFCPContext {
				otherKeys[key]++
			}
		}
		smContext.SMLock.Unlock()

		if !onThisNode {
			return true
		}
		if wasRestored {
			// Unless a later session for the same subscriber and PDU session superseded it. Releasing
			// it tells the AMF to release the subscriber's PDU session, which is now that later one.
			if smContext.SupersededByAnother() {
				superseded++
				return true
			}
			restored++
			anchored = append(anchored, smContext)
			return true
		}
		if neverAcknowledged || createInFlight {
			establishing++
			return true
		}
		if acknowledgedByRestarted {
			recreated++
			return true
		}
		if !isCurrent(identifier, pduSessionID, ref) {
			superseded++
			return true
		}
		anchored = append(anchored, smContext)
		return true
	})

	// Logged unconditionally. A sweep that reports only when it skipped something is silent in the
	// case that matters most -- finding nothing at all -- and that silence cost a diagnosis round:
	// "no sessions anchored" with no way to tell an empty pool from a mis-keyed lookup.
	logger.CtxLog.Infof("sessions anchored on %s: %d of %d scanned (%d could not be examined and may be "+
		"on any node, %d superseded by a later session for the same subscriber, %d still being established, "+
		"%d already established on the restarted node; %d of those found were restored from the datastore and are to be released)",
		nodeIP, len(anchored), scanned, len(unexaminable), superseded, establishing, recreated, restored)
	if len(anchored) == 0 && len(otherKeys) > 0 {
		// Separates an empty pool from a lookup that did not match: if sessions are anchored under
		// some other key, the node identity resolved differently here than when they were created.
		logger.CtxLog.Warnf("no session matched %s, but the pool holds sessions anchored under %v",
			nodeIP, otherKeys)
	}
	return anchored, unexaminable, establishing
}

// isCurrent reports whether this context is still the one the subscriber's PDU session resolves to.
//
// A context is superseded rather than released when a UE establishes the same PDU session again
// without the old one being torn down -- a simulator restarted, a UE that re-attached after losing
// the network. The canonical reference for that subscriber and session identifier is repointed at
// the new context, and the old one stays in the pool describing a session nothing will ever use.
//
// Restoring one is worse than skipping it. It programs the recovered user plane with a rule for a UE
// address that is gone, and it spends restoration effort the live session needed. Observed on a
// cluster: the rule installed after a restart named a UE address two sessions out of date, while the
// live session was never restored.
func isCurrent(identifier string, pduSessionID int32, ref string) bool {
	current, err := ResolveRef(identifier, pduSessionID)
	if err != nil {
		return false
	}
	return current == ref
}

// *** add unit test ***//
func RemoveSMContext(ref string) {
	var smContext *SMContext
	value, ok := smContextPool.Load(ref)
	if !ok {
		logger.CtxLog.Warnf("RemoveSMContext: no SMContext found for ref %s", ref)
		return
	}

	smContext, ok = value.(*SMContext)
	if !ok || smContext == nil {
		logger.CtxLog.Warnf("removeSMContext: invalid SMContext type or nil for ref %s", ref)
		return
	}

	smContext.SMLock.Lock()
	defer smContext.SMLock.Unlock()
	RemoveSMContextLocked(smContext)
}

// RemoveSMContextLocked does the release transition, DB deletes, and pool/canonicalRef cleanup for
// smContext. The caller must already hold smContext.SMLock: RemoveSMContext acquires it before
// calling this; producer's restoration release path (markReleasedAndBuild) already holds it - to
// keep the release atomic with the N1N2 release-command build that follows - and calls this
// directly instead of RemoveSMContext to avoid relocking the same, non-reentrant mutex.
//
// Holding SMLock here also serializes this against AsyncStoreSmContextInDB, which takes the same
// lock and checks for SmStateRelease before enqueueing: a write can never be enqueued after the DB
// deletes below and resurrect the document.
func RemoveSMContextLocked(smContext *SMContext) {
	smContext.SubCtxLog.Infof("RemoveSMContext, SM context released ")
	smContext.ChangeState(SmStateRelease)

	// A network-requested modification of a removed session ends here. Left running, T3591 went on
	// retransmitting its Command for the removed context -- after a replacement establishment, to
	// the UE's new session with the same PDU session ID -- and later abandoned it; cancelling it and
	// dropping the handle makes both callbacks find their timer superseded. Decisions held for the
	// session go with it.
	smContext.StopT3591()
	smContext.DeferredPolicyDecisions = nil
	// So does a release awaiting the UE's answer: whatever removed the context, the Command has
	// nothing left to repeat.
	smContext.StopT3592()

	for _, pfcpSessionContext := range smContext.PFCPContext {
		// Only this session's own entries: the index is keyed by the SEID alone, so an entry may be
		// another session's.
		seidSMContextMap.CompareAndDelete(pfcpSessionContext.LocalSEID, smContext)
		if factory.SmfConfig.Configuration.EnableDbStore {
			DeleteSmContextInDBBySEID(pfcpSessionContext.LocalSEID, smContext.Ref)
		}
	}

	if factory.SmfConfig.Configuration.EnableDbStore {
		// The SEID loop above only reaches the main by-ref document via a SEID mapping, so a
		// context released before any PFCP session was ever established (e.g. a create
		// rollback) still needs this unconditional delete to remove its by-ref document -
		// otherwise a stale, non-terminal document could be read back and resurrected into the
		// pool by a later GetSMContext.
		DeleteSmContextInDBByRef(smContext.Ref)
	}

	// Release UE IP-Address
	err := smContext.ReleaseUeIpAddr()
	if err != nil {
		smContext.SubCtxLog.Errorf("release UE IP-Address failed, %v", err)
	}

	smContextPool.Delete(smContext.Ref)

	// NewSMContext registers the canonical entry under Identifier, not Supi -- and Supi is still
	// empty here for a context that never ran SetCreateData. Deleting by Supi in that case would
	// leave the canonical entry behind, resolvable to a ref that no longer exists in the pool.
	// Use CompareAndDelete so a replacement context (created after this one was superseded via
	// restoration) is not accidentally unlinked from the canonical map.
	canonicalRef.CompareAndDelete(canonicalName(smContext.Identifier, smContext.PDUSessionID), smContext.Ref)
	// Sess Stats. A context read back from the datastore was never counted -- only NewSMContext
	// counts -- and decrementing for it would undercount the live sessions by one, or wrap the
	// unsigned count when none is counted.
	if !smContext.restoredFromStore {
		smContextActive := decSMContextActive()
		metrics.SetSessStats(SMF_Self().NfInstanceID, smContextActive)
	}
}

// GetSMContextInPool returns the SM context named ref if this process holds it, and nil
// otherwise. Unlike GetSMContext it never reads the datastore: a caller asking whether a session
// it already knew of is still live wants this process's answer, and the datastore read blocks on
// Mongo and, for a stored document, admits the session into the pool and announces it restored.
func GetSMContextInPool(ref string) *SMContext {
	if value, ok := smContextPool.Load(ref); ok {
		return value.(*SMContext)
	}

	return nil
}

// *** add unit test ***//
func GetSMContextBySEID(SEID uint64) (smContext *SMContext) {
	if value, ok := seidSMContextMap.Load(SEID); ok {
		smContext = value.(*SMContext)
	} else {
		if factory.SmfConfig.Configuration.EnableDbStore {
			smContext = GetSMContextBySEIDInDB(SEID)
		}
	}
	return
}

// HasStaticUeIpAddr reports whether the address this session holds came from staticIpInfo.
//
// Static is what was allocated; UpfProvided is what replaced it, and the 0.0.0.0 ReleaseUeIpAddr
// writes back is not an address at all. Either answers no, because a rule may name only an
// address the UE actually holds.
func (smContext *SMContext) HasStaticUeIpAddr() bool {
	if smContext.PDUAddress == nil || smContext.PDUAddress.Ip == nil {
		return false
	}
	if smContext.PDUAddress.UpfProvided || smContext.PDUAddress.Ip.IsUnspecified() {
		return false
	}

	return smContext.PDUAddress.Static
}

func (smContext *SMContext) ReleaseUeIpAddr() error {
	if smContext.PDUAddress == nil {
		logger.CtxLog.Warnf("ReleaseUeIpAddr: PduSessionUeAddress is nil, skipping release")
		return nil
	}
	// net.IPv4zero is the sentinel this function itself writes back below once an address has
	// been released: callers on independent cleanup paths (NAS release, PFCP session report,
	// ReleaseSmContext) can each reach this function for the same context, and without this guard
	// a second call would release the sentinel into the allocator instead of being a no-op.
	ip := smContext.PDUAddress.Ip
	if ip == nil || ip.Equal(net.IPv4zero) || smContext.PDUAddress.UpfProvided {
		return nil
	}
	smContext.SubPduSessLog.Infof("Release IP[%s]", ip.String())
	// The allocator a restored session carries has no pool; its address is reserved by its ref.
	if !ueAddresses.releaseStored(smContext.Ref) {
		smContext.DNNInfo.UeIPAllocator.Release(smContext.Supi, ip)
	}
	smContext.PDUAddress.Ip = net.IPv4(0, 0, 0, 0)
	return nil
}

// *** add unit test ***//
func (smContext *SMContext) SetCreateData(createData *models.SmContextCreateData) {
	smContext.Gpsi = createData.GetGpsi()
	smContext.Supi = createData.GetSupi()
	smContext.Dnn = createData.GetDnn()
	smContext.Snssai = createData.SNssai
	smContext.HplmnSnssai = createData.HplmnSnssai
	smContext.ServingNetwork = createData.GetServingNetwork()
	smContext.AnType = createData.GetAnType()
	smContext.RequestType = createData.GetRequestType()
	smContext.RatType = createData.GetRatType()
	smContext.ExtendedNasSmTimer = createData.GetExtendedNasSmTimerInd()
	smContext.T3591Value, smContext.T3591Source = ResolveT3591(
		factory.SmfConfig.Configuration.T3591, smContext.ExtendedNasSmTimer)
	smContext.SubCtxLog.Infof("T3591 for this session is %s, decided by %s",
		smContext.T3591Value, smContext.T3591Source)
	metrics.IncrementNasTimerStats("T3591", string(smContext.T3591Source), smContext.T3591Value.String())
	smContext.PresenceInLadn = createData.GetPresenceInLadn()
	smContext.UeLocation = createData.UeLocation
	smContext.UeTimeZone = createData.GetUeTimeZone()
	smContext.AddUeLocation = createData.AddUeLocation
	smContext.OldPduSessionId = createData.GetOldPduSessionId()
	smContext.ServingNfId = createData.GetServingNfId()
	// Guami and UnauthenticatedSupi are both mandatory conditional fields of the
	// Lawful Intercept session records, and the AMF sends both, so they are kept here
	// for the same reason as RequestType above.
	//
	// ServingNfId is not a substitute for Guami: it is an NF instance UUID, while
	// TS 33.128's aMFID is the AMF region/set/pointer of TS 23.003 clause 2.10.1.
	if guami, ok := createData.GetGuamiOk(); ok {
		smContext.Guami = *guami
	}
	smContext.UnauthenticatedSupi = createData.GetUnauthenticatedSupi()
	// The PEI is a Lawful Interception target identity and a field of its records.
	smContext.Pei = createData.GetPei()
}

// RebuildCommunicationClient reconstructs the Namf_Communication API client
// from the stored AMFProfile. This is needed after recovering an SMContext from
// MongoDB, since CommunicationClient is not serializable.
func (smContext *SMContext) RebuildCommunicationClient() {
	// Clear any existing client first so stale data does not linger if the
	// (re-discovered) AMF profile has no namf-comm service.
	smContext.CommunicationClient = nil
	service, ok := util.FindServiceByName(util.NFProfileDiscoveryServices(&smContext.AMFProfile), models.SERVICENAME_NAMF_COMM)
	if !ok {
		return
	}
	communicationConf := Namf_Communication.NewConfiguration()
	serverConfig := &communicationConf.Servers[0]
	if apiRootVar, exists := serverConfig.Variables["apiRoot"]; exists {
		apiRootVar.DefaultValue = service.GetApiPrefix()
		serverConfig.Variables["apiRoot"] = apiRootVar
	}
	smContext.CommunicationClient = Namf_Communication.NewAPIClient(communicationConf)
}

// RebuildSMPolicyClient reconstructs the Npcf_SMPolicyControl API client
// from the stored SelectedPCFProfile after recovering an SMContext from MongoDB.
func (smContext *SMContext) RebuildSMPolicyClient() {
	smContext.SMPolicyClient = nil
	service, ok := util.FindServiceByName(util.NFProfileDiscoveryServices(&smContext.SelectedPCFProfile), models.SERVICENAME_NPCF_SMPOLICYCONTROL)
	if !ok {
		return
	}
	cfg := Npcf_SMPolicyControl.NewConfiguration()
	serverConfig := &cfg.Servers[0]
	if apiRootVar, exists := serverConfig.Variables["apiRoot"]; exists {
		apiRootVar.DefaultValue = service.GetApiPrefix()
		serverConfig.Variables["apiRoot"] = apiRootVar
	}
	smContext.SMPolicyClient = Npcf_SMPolicyControl.NewAPIClient(cfg)
}

func (smContext *SMContext) BuildCreatedData() (createdData *models.SmContextCreatedData) {
	createdData = models.NewSmContextCreatedData()
	createdData.SNssai = smContext.Snssai
	return
}

func (smContext *SMContext) PDUAddressToNAS() (addr [12]byte, addrLen uint8) {
	copy(addr[:], smContext.PDUAddress.Ip)
	switch smContext.SelectedPDUSessionType {
	case nasMessage.PDUSessionTypeIPv4:
		addrLen = 4 + 1
	case nasMessage.PDUSessionTypeIPv6:
	case nasMessage.PDUSessionTypeIPv4IPv6:
		addrLen = 12 + 1
	}
	return
}

// PCFSelection will select PCF for this SM Context
func (smContext *SMContext) PCFSelection() error {
	// Send NFDiscovery for find PCF
	localVarOptionals := Nnrf_NFDiscovery.ApiSearchNFInstancesRequest{}

	var rep *models.SearchResult
	var res *http.Response
	var err error

	if SMF_Self().EnableNrfCaching {
		rep, err = nrfCache.SearchNFInstances(context.Background(), SMF_Self().NrfUri, models.NFTYPE_PCF, models.NFTYPE_SMF, localVarOptionals)
		if err != nil {
			return err
		}
	} else {
		localVarOptionals := SMF_Self().
			NFDiscoveryClient.
			NFInstancesStoreAPI.
			SearchNFInstances(context.TODO())
		localVarOptionals = localVarOptionals.TargetNfType(models.NFTYPE_PCF)
		localVarOptionals = localVarOptionals.RequesterNfType(models.NFTYPE_SMF)
		rep, res, err = SMF_Self().
			NFDiscoveryClient.
			NFInstancesStoreAPI.
			SearchNFInstancesExecute(localVarOptionals)
		if err != nil {
			metrics.IncrementSvcNrfMsgStats(SMF_Self().NfInstanceID, string(svcmsgtypes.NnrfNFDiscoveryPcf), "In", "Failure", err.Error())
			return err
		}
		defer func() {
			if rspCloseErr := res.Body.Close(); rspCloseErr != nil {
				logger.PduSessLog.Errorf("SmfEventExposureNotification response body cannot close: %+v", rspCloseErr)
			}
		}()

		if res != nil {
			if status := res.StatusCode; status != http.StatusOK {
				metrics.IncrementSvcNrfMsgStats(SMF_Self().NfInstanceID, string(svcmsgtypes.NnrfNFDiscoveryPcf), "In", "Failure", "")
				logger.CtxLog.Warnf("NFDiscovery PCF return status: %d", status)
			}
		}

		// Select PCF from available PCF
		metrics.IncrementSvcNrfMsgStats(SMF_Self().NfInstanceID, string(svcmsgtypes.NnrfNFDiscoveryPcf), "In", http.StatusText(res.StatusCode), "")
	}

	smContext.SelectedPCFProfile = rep.GetNfInstances()[0]

	// Create SMPolicyControl Client for this SM Context
	if service, ok := util.FindServiceByName(util.NFProfileDiscoveryServices(&smContext.SelectedPCFProfile), models.SERVICENAME_NPCF_SMPOLICYCONTROL); ok {
		cfg := Npcf_SMPolicyControl.NewConfiguration()
		serverConfig := &cfg.Servers[0]
		if apiRootVar, exists := serverConfig.Variables["apiRoot"]; exists {
			apiRootVar.DefaultValue = service.GetApiPrefix()
			serverConfig.Variables["apiRoot"] = apiRootVar
		}
		smContext.SMPolicyClient = Npcf_SMPolicyControl.NewAPIClient(cfg)
	}

	return nil
}

// seidPFCPRef is a PFCPContext entry's stable identity: its map key (the UPF address resolved when
// the entry was allocated) and NodeID. Held in SMContext.seidToPFCPCtx so a local SEID can be
// resolved to either without iterating PFCPContext. See that field's comment.
type seidPFCPRef struct {
	key    string
	nodeID NodeID
}

// recordPFCPCtxRef indexes the PFCPContext entry at key (local SEID localSEID, UPF nodeID) so the
// SEID-keyed lookups below find it without iterating PFCPContext. Called wherever a PFCPContext entry
// is created or rekeyed (AllocateLocalSEIDForDataPath, the DB restore path and MovePFCPContext), under
// seidToPFCPCtxLock so it is safe against the unlocked response/send-error handlers that read the index.
func (smContext *SMContext) recordPFCPCtxRef(localSEID uint64, key string, nodeID NodeID) {
	smContext.seidToPFCPCtxLock.Lock()
	defer smContext.seidToPFCPCtxLock.Unlock()
	if smContext.seidToPFCPCtx == nil {
		smContext.seidToPFCPCtx = make(map[uint64]seidPFCPRef)
	}
	smContext.seidToPFCPCtx[localSEID] = seidPFCPRef{key: key, nodeID: nodeID}
}

func (smContext *SMContext) GetNodeIDByLocalSEID(seid uint64) (nodeID NodeID) {
	smContext.seidToPFCPCtxLock.RLock()
	defer smContext.seidToPFCPCtxLock.RUnlock()
	return smContext.seidToPFCPCtx[seid].nodeID
}

// GetPFCPContextKeyByLocalSEID returns the PFCPContext map key for the session whose local SEID is
// seid, and whether such an entry exists. The key is the UPF address resolved once when the session
// was allocated (AllocateLocalSEIDForDataPath), or moved to since (MovePFCPContext,
// FollowMovedUPFs) -- the same
// string the send paths look the PFCPContext entry up by and that SendPFCPRules/AddPendingUPF record in
// PendingUPF. A PFCP response or send
// failure must correlate back to PendingUPF through this stored key rather than by re-resolving the
// NodeID: for an FQDN UPF the periodic DNS refresh (see ResolveNodeIdToIp) can move the address while
// a request is in flight, and a re-resolved key would miss PendingUPF, leaving the awaited batch
// pending forever and the create/modify/release FSM blocked on SBIPFCPCommunicationChan.
//
// Reads the seidToPFCPCtx index under seidToPFCPCtxLock rather than iterating PFCPContext: it is
// called from handlers that do not hold SMLock, and a concurrent insert into PFCPContext would make
// a live iteration a process-crashing fatal error. See seidToPFCPCtx's declaration.
func (smContext *SMContext) GetPFCPContextKeyByLocalSEID(seid uint64) (key string, ok bool) {
	smContext.seidToPFCPCtxLock.RLock()
	defer smContext.seidToPFCPCtxLock.RUnlock()
	ref, ok := smContext.seidToPFCPCtx[seid]
	return ref.key, ok
}

// RemoteSEIDByLocalSEID returns the SEID the user-plane function assigned to the session
// this element knows by seid.
//
// A PFCP message carries the SEID assigned by whoever receives it, so a request the UPF
// sends arrives under this element's own SEID and the response to it has to go back under
// the UPF's. Echoing the request's value instead -- which is what this element did, with a
// TODO admitting it -- is inert only for as long as no cause is sent that makes the peer
// read the field.
func (smContext *SMContext) RemoteSEIDByLocalSEID(seid uint64) (uint64, bool) {
	for _, pfcpCtx := range smContext.PFCPContext {
		if pfcpCtx.LocalSEID == seid {
			return pfcpCtx.RemoteSEID, true
		}
	}

	return 0, false
}

func (smContext *SMContext) AllocateLocalSEIDForDataPath(dataPath *DataPath) {
	logger.PduSessLog.Debugln("in AllocateLocalSEIDForDataPath")
	for curDataPathNode := dataPath.FirstDPNode; curDataPathNode != nil; curDataPathNode = curDataPathNode.Next() {
		// By the node first: one whose address has moved holds the session under the old one, and a second
		// entry for it would leave which of the two a lookup finds to map order.
		if _, held := smContext.PFCPContextKeyForNode(curDataPathNode.UPF.NodeID); held {
			continue
		}
		NodeIDtoIP := curDataPathNode.UPF.NodeID.ResolveNodeIdToIp().String()
		logger.PduSessLog.Debugln("NodeIDtoIP:", NodeIDtoIP)
		if _, exist := smContext.PFCPContext[NodeIDtoIP]; !exist {
			allocatedSEID, err := AllocateLocalSEID()
			if err != nil {
				logger.PduSessLog.Errorf("allocateLocalSEID failed, %v", err)
			}
			smContext.PFCPContext[NodeIDtoIP] = &PFCPSessionContext{
				PDRs:      make(map[uint16]*PDR),
				NodeID:    curDataPathNode.UPF.NodeID,
				LocalSEID: allocatedSEID,
			}
			// Index the new entry by its local SEID so the SEID-keyed lookups need not iterate
			// PFCPContext (seidToPFCPCtx's declaration explains why that iteration is unsafe).
			smContext.recordPFCPCtxRef(allocatedSEID, NodeIDtoIP, curDataPathNode.UPF.NodeID)

			seidSMContextMap.Store(allocatedSEID, smContext)

			if factory.SmfConfig.Configuration.EnableDbStore {
				StoreSeidContextInDB(allocatedSEID, smContext)
				StoreRefToSeidInDB(allocatedSEID, smContext)
			}
		}
	}
}

func (smContext *SMContext) PutPDRtoPFCPSession(nodeID NodeID, pdrList map[string]*PDR) error {
	// TODO: Iterate over PDRS
	// The address for a node that shares its entry with another at that address, which records only one.
	NodeIDtoIP := smContext.PFCPContextKeyOrAddress(nodeID)
	if pfcpSessCtx, exist := smContext.PFCPContext[NodeIDtoIP]; exist {
		for name, pdr := range pdrList {
			pfcpSessCtx.PDRs[pdrList[name].PDRID] = pdr
		}
	} else {
		return fmt.Errorf("error, can't find PFCPContext[%s] to put PDR(%v)", NodeIDtoIP, pdrList)
	}
	return nil
}

// PFCPContextKeyForNode returns the PFCPContext key of the session held on nodeID, and whether there
// is one. The entry is matched on the NodeID it was created with, not on the node's address as it
// resolves now: the key is the address resolved once, when the session was allocated, and an FQDN
// UPF's address can move under the periodic DNS refresh (see ResolveNodeIdToIp) while the session is
// still held. A key built from a fresh resolution then names no entry, or one held on another UPF, which
// had that address before. Every entry records its NodeID, a stored one included.
//
// Iterates PFCPContext, so the caller holds SMLock, as it must to read the map at all. The one exception is
// the create, before its first request is sent: see SendPFCPRules.
func (smContext *SMContext) PFCPContextKeyForNode(nodeID NodeID) (string, bool) {
	for key, pfcpSessCtx := range smContext.PFCPContext {
		if pfcpSessCtx != nil && pfcpSessCtx.NodeID.Equal(nodeID) {
			return key, true
		}
	}

	return "", false
}

// MovePFCPContext rekeys the session held on nodeID to nodeIP, the address the node has now, for a
// restoration that re-establishes it there: the send paths, and everything else that resolves the node,
// look it up by that address. It reports whether the session is held under nodeIP afterwards, which it is
// not if it is not held on the node, or if another node's session has that key.
//
// The caller holds SMLock, and has checked that no answer is awaited: PendingUPF holds the old key.
func (smContext *SMContext) MovePFCPContext(nodeID NodeID, nodeIP string) bool {
	key, held := smContext.PFCPContextKeyForNode(nodeID)
	if !held || key == nodeIP {
		return held
	}
	if _, taken := smContext.PFCPContext[nodeIP]; taken {
		return false
	}
	pfcpSessCtx := smContext.PFCPContext[key]
	smContext.PFCPContext[nodeIP] = pfcpSessCtx
	delete(smContext.PFCPContext, key)
	smContext.recordPFCPCtxRef(pfcpSessCtx.LocalSEID, nodeIP, nodeID)
	return true
}

// PFCPContextKeyOrAddress returns the key of the session held on nodeID, or, with none held, the address the
// node has now. It is what a UPF is registered under in PendingUPF: the response handlers drain it by the
// session's key. The caller holds SMLock, as for PFCPContextKeyForNode.
func (smContext *SMContext) PFCPContextKeyOrAddress(nodeID NodeID) string {
	if key, held := smContext.PFCPContextKeyForNode(nodeID); held {
		return key
	}
	return nodeID.ResolveNodeIdToIp().String()
}

// FollowMovedUPFs rekeys the sessions no UPF has acknowledged to the addresses their UPFs have now. The
// create calls it before it sends: an FQDN UPF's address can move after the session was allocated, and the
// establishment is sent to the key, which would be the node's old address. If two of the session's user
// planes are then at one address, nothing is rekeyed and it returns an error, for the create to fail rather
// than send to an address that can be another UPF's. It takes SMLock.
func (smContext *SMContext) FollowMovedUPFs() error {
	smContext.SMLock.Lock()
	defer smContext.SMLock.Unlock()

	// Built whole, so that UPFs that took over each other's addresses do not collide on the way.
	moved := make(map[string]*PFCPSessionContext, len(smContext.PFCPContext))
	for key, pfcpSessCtx := range smContext.PFCPContext {
		// Cached: resolving a name the cache lacks is a DNS lookup with no timeout, under SMLock.
		if ip := pfcpSessCtx.NodeID.ResolveNodeIdToIpCached(); ip != nil && pfcpSessCtx.RemoteSEID == 0 {
			key = ip.String()
		}
		if _, taken := moved[key]; taken {
			return fmt.Errorf("two of the session's user planes are at address %s", key)
		}
		moved[key] = pfcpSessCtx
	}
	smContext.PFCPContext = moved
	for key, pfcpSessCtx := range moved {
		smContext.recordPFCPCtxRef(pfcpSessCtx.LocalSEID, key, pfcpSessCtx.NodeID)
	}
	return nil
}

// RemovePDRfromPFCPSession forgets pdr in the session held on nodeID. A node holding no session is
// not an error: it is what a teardown finds when the session never reached the node, or when the
// context has already been dropped.
func (smContext *SMContext) RemovePDRfromPFCPSession(nodeID NodeID, pdr *PDR) {
	key, ok := smContext.PFCPContextKeyForNode(nodeID)
	if !ok {
		return
	}
	delete(smContext.PFCPContext[key].PDRs, pdr.PDRID)
}

// QueuePFCPVerdict puts verdict on SBIPFCPCommunicationChan for the exchange waiting on it, and
// reports whether it was queued. It never blocks. The channel holds one verdict, and a deletion
// response handler runs either on the UDP read loop or, in adapter mode, inline in the very
// goroutine that will read the channel once it has sent every request -- a send that waits for room
// there waits for a read that is behind it, with SMLock held. A verdict that finds the slot taken is
// dropped: the waiter is already resumed, which is all a second one could do.
func (smContext *SMContext) QueuePFCPVerdict(verdict PFCPSessionResponseStatus) bool {
	select {
	case smContext.SBIPFCPCommunicationChan <- verdict:
		return true
	default:
		return false
	}
}

func (smContext *SMContext) isAllowedPDUSessionType(requestedPDUSessionType uint8) error {
	dnnPDUSessionType := smContext.DnnConfiguration.GetPduSessionTypes()
	if !dnnPDUSessionType.HasDefaultSessionType() {
		return fmt.Errorf("this SMContext[%s] has no subscription pdu session type info", smContext.Ref)
	}

	allowIPv4 := false
	allowIPv6 := false
	allowEthernet := false

	for _, allowedPDUSessionType := range dnnPDUSessionType.GetAllowedSessionTypes() {
		switch allowedPDUSessionType {
		case models.PDUSESSIONTYPE_IPV4:
			allowIPv4 = true
		case models.PDUSESSIONTYPE_IPV6:
			allowIPv6 = true
		case models.PDUSESSIONTYPE_IPV4_V6:
			allowIPv4 = true
			allowIPv6 = true
		case models.PDUSESSIONTYPE_ETHERNET:
			allowEthernet = true
		}
	}

	supportedPDUSessionType := SMF_Self().SupportedPDUSessionType
	switch supportedPDUSessionType {
	case "IPv4":
		if !allowIPv4 {
			return fmt.Errorf("no SupportedPDUSessionType[%q] in DNN[%s] configuration", supportedPDUSessionType, smContext.Dnn)
		}
	case "IPv6":
		if !allowIPv6 {
			return fmt.Errorf("no SupportedPDUSessionType[%q] in DNN[%s] configuration", supportedPDUSessionType, smContext.Dnn)
		}
	case "IPv4v6":
		if !allowIPv4 && !allowIPv6 {
			return fmt.Errorf("no SupportedPDUSessionType[%q] in DNN[%s] configuration", supportedPDUSessionType, smContext.Dnn)
		}
	case "Ethernet":
		if !allowEthernet {
			return fmt.Errorf("no SupportedPDUSessionType[%q] in DNN[%s] configuration", supportedPDUSessionType, smContext.Dnn)
		}
	}

	smContext.EstAcceptCause5gSMValue = 0
	switch nasconv.PDUSessionTypeToModels(requestedPDUSessionType) {
	case models.PDUSESSIONTYPE_IPV4:
		if allowIPv4 {
			smContext.SelectedPDUSessionType = nasconv.ModelsToPDUSessionType(models.PDUSESSIONTYPE_IPV4)
		} else {
			return fmt.Errorf("PduSessionType_IPV4 is not allowed in DNN[%s] configuration", smContext.Dnn)
		}
	case models.PDUSESSIONTYPE_IPV6:
		if allowIPv6 {
			smContext.SelectedPDUSessionType = nasconv.ModelsToPDUSessionType(models.PDUSESSIONTYPE_IPV6)
		} else {
			return fmt.Errorf("PduSessionType_IPV6 is not allowed in DNN[%s] configuration", smContext.Dnn)
		}
	case models.PDUSESSIONTYPE_IPV4_V6:
		if allowIPv4 && allowIPv6 {
			smContext.SelectedPDUSessionType = nasconv.ModelsToPDUSessionType(models.PDUSESSIONTYPE_IPV4_V6)
		} else if allowIPv4 {
			smContext.SelectedPDUSessionType = nasconv.ModelsToPDUSessionType(models.PDUSESSIONTYPE_IPV4)
			smContext.EstAcceptCause5gSMValue = nasMessage.Cause5GSMPDUSessionTypeIPv4OnlyAllowed
		} else if allowIPv6 {
			smContext.SelectedPDUSessionType = nasconv.ModelsToPDUSessionType(models.PDUSESSIONTYPE_IPV6)
			smContext.EstAcceptCause5gSMValue = nasMessage.Cause5GSMPDUSessionTypeIPv6OnlyAllowed
		} else {
			return fmt.Errorf("PduSessionType_IPV4_V6 is not allowed in DNN[%s] configuration", smContext.Dnn)
		}
	case models.PDUSESSIONTYPE_ETHERNET:
		if allowEthernet {
			smContext.SelectedPDUSessionType = nasconv.ModelsToPDUSessionType(models.PDUSESSIONTYPE_ETHERNET)
		} else {
			return fmt.Errorf("PduSessionType_ETHERNET is not allowed in DNN[%s] configuration", smContext.Dnn)
		}
	case models.PDUSESSIONTYPE_UNSTRUCTURED:
		smContext.SelectedPDUSessionType = nasconv.ModelsToPDUSessionType(models.PDUSESSIONTYPE_UNSTRUCTURED)
		return fmt.Errorf("unstructured PDU Session type")
	default:
		return fmt.Errorf("requested PDU Sesstion type[%d] is not supported", requestedPDUSessionType)
	}
	return nil
}

// SM Policy related operation

// SelectedSessionRule - return the SMF selected session rule for this SM Context
func (smContext *SMContext) SelectedSessionRule() *models.SessionRule {
	logger.CtxLog.Debugf("SelectedSessionRule len(smContext.SmPolicyUpdates): %v", len(smContext.SmPolicyUpdates))

	if len(smContext.SmPolicyUpdates) > 0 {
		policyUpdate := smContext.SmPolicyUpdates[0]
		if policyUpdate != nil {
			logger.CtxLog.Debugf("SelectedSessionRule smContext.SmPolicyUpdates[0]: %v", policyUpdate)
			if policyUpdate.SessRuleUpdate != nil {
				logger.CtxLog.Debugf("SelectedSessionRule smContext.SmPolicyUpdates[0].SessRuleUpdate: %v", policyUpdate.SessRuleUpdate)
				if policyUpdate.SessRuleUpdate.ActiveSessRule != nil {
					logger.CtxLog.Debugf("SelectedSessionRule smContext.SmPolicyUpdates[0].SessRuleUpdate.ActiveSessRule: %v", policyUpdate.SessRuleUpdate.ActiveSessRule)
					return policyUpdate.SessRuleUpdate.ActiveSessRule
				}
			}
		}
	}

	logger.CtxLog.Debugf("SelectedSessionRule smContext.SmPolicyData: %v", smContext.SmPolicyData)
	logger.CtxLog.Debugf("SelectedSessionRule smContext.SmPolicyData.SmCtxtSessionRules: %v", smContext.SmPolicyData.SmCtxtSessionRules)
	logger.CtxLog.Debugf("SelectedSessionRule smContext.SmPolicyData.SmCtxtSessionRules.ActiveRule: %v", smContext.SmPolicyData.SmCtxtSessionRules.ActiveRule)

	return smContext.SmPolicyData.SmCtxtSessionRules.ActiveRule
}

func (smContextState SMContextState) String() string {
	switch smContextState {
	case SmStateInit:
		return "SmStateInit"
	case SmStateActivePending:
		return "SmStateActivePending"
	case SmStateActive:
		return "SmStateActive"
	case SmStateInActivePending:
		return "SmStateInActivePending"
	case SmStateModify:
		return "SmStateModify"
	case SmStatePfcpCreatePending:
		return "SmStatePfcpCreatePending"
	case SmStatePfcpModify:
		return "SmStatePfcpModify"
	case SmStatePfcpRelease:
		return "SmStatePfcpRelease"
	case SmStateRelease:
		return "SmStateRelease"
	case SmStateN1N2TransferPending:
		return "SmStateN1N2TransferPending"

	default:
		return "Unknown State"
	}
}

func (smContext *SMContext) GeneratePDUSessionEstablishmentReject(cause string) *httpwrapper.Response {
	responseBody := models.NewPostSmContexts400Response()
	responseBody.SetJsonData(models.SmContextCreateError{
		Error: errors.ErrorType[cause],
	})
	httpResponse := &httpwrapper.Response{
		Header: nil,
		Status: int(*errors.ErrorType[cause].Status),
		Body:   responseBody,
	}

	if buf, err := BuildGSMPDUSessionEstablishmentReject(
		smContext,
		errors.ErrorCause[cause]); err != nil {
		return httpResponse
	} else {
		tmpFile, err := util.CreatePayloadTempFile(buf)
		if err != nil {
			logger.PduSessLog.Errorln(err)
		} else {
			body := httpResponse.Body.(*models.PostSmContexts400Response)
			body.SetBinaryDataN1SmMessage(tmpFile)
			jsonData := body.GetJsonData()
			jsonData.SetN1SmMsg(models.RefToBinaryData{ContentId: "n1SmMsg"})
			body.SetJsonData(jsonData)
		}
	}

	return httpResponse
}

// CommitSmPolicyDecision applies or discards the pending policy update, taking SMLock itself.
//
// Callers that already hold SMLock must use CommitSmPolicyDecisionLocked instead. SMLock is a
// plain mutex and is not reentrant, so calling this from under it deadlocks the session — and
// because the update path holds the lock with a defer, the session stays wedged and its HTTP
// handler never returns.
func (smContext *SMContext) CommitSmPolicyDecision(status bool) error {
	smContext.SMLock.Lock()
	defer smContext.SMLock.Unlock()
	return smContext.CommitSmPolicyDecisionLocked(status)
}

// CommitSmPolicyDecisionLocked is CommitSmPolicyDecision for a caller that already holds SMLock.
func (smContext *SMContext) CommitSmPolicyDecisionLocked(status bool) error {
	if len(smContext.SmPolicyUpdates) == 0 {
		// Nothing pending. Reachable whenever a message that commits or discards arrives without
		// a modification in flight — a retransmitted PDU SESSION MODIFICATION COMPLETE is the
		// ordinary case — and indexing here would take the SMF down.
		outcome := "discard"
		if status {
			outcome = "commit"
		}

		logger.CtxLog.Warnf("no pending SM policy update to %s", outcome)
		return nil
	}

	if status {
		err := qos.CommitSmPolicyDecision(&smContext.SmPolicyData, smContext.SmPolicyUpdates[0])
		if err != nil {
			logger.CtxLog.Errorf("failed to commit SM Policy Decision, %v", err)
		}
	}

	// Release 0th index update
	if len(smContext.SmPolicyUpdates) >= 1 {
		smContext.SmPolicyUpdates = smContext.SmPolicyUpdates[1:]
	}

	// The PCF is told of a discarded update by the caller, which knows why it was discarded.
	return nil
}

func (smContext *SMContext) getSmCtxtUpf() (name, ip string) {
	var upfName, upfIP string
	// Keyed on Tunnel/data-path presence rather than SMContextState: the state field already
	// reflects whichever side of the transition PublishSmCtxtInfo is called on, so gating on
	// SmStateActive here would drop the UPF the session is leaving on every disconnect event.
	// The default path is resolved by lookup rather than assuming pool key 1, since a tunnel
	// can exist with no data path yet (e.g. the no-available-path failure in
	// PDUSessionSMContextCreate), in which case there's nothing to report.
	if smContext.Tunnel == nil {
		// releaseTunnel already cleared the tunnel by the time RemoveSMContext publishes the
		// terminal disconnect event; fall back to the UPF this last resolved to rather than
		// reporting none.
		return smContext.lastUpfName, smContext.lastUpfIP
	}
	defaultPath := smContext.Tunnel.DataPathPool.GetDefaultPath()
	if defaultPath == nil || defaultPath.FirstDPNode == nil || defaultPath.FirstDPNode.UPF == nil {
		return smContext.lastUpfName, smContext.lastUpfIP
	}
	upf := defaultPath.FirstDPNode.UPF

	// Set UPF FQDN name if provided else IP-address
	if upf.NodeID.NodeIdType == NodeIdTypeFqdn {
		upfName = string(upf.NodeID.NodeIdValue)
		upfName = strings.Split(upfName, ".")[0]
		// Cache-only lookup: this runs under SMLock on every state transition, so a
		// synchronous DNS resolution here (as ResolveNodeIdToIp would do on a cache miss)
		// could block release/modify/create request goroutines on a slow/unresponsive resolver.
		if ip := upf.NodeID.ResolveNodeIdToIpCached(); ip != nil {
			upfIP = ip.String()
		}
	} else {
		upfName = upf.GetUPFIP()
		upfIP = upf.GetUPFIP()
	}
	if upfIP == "" {
		// A transient FQDN cache miss with the tunnel still present (e.g. HandlePduSessionContextReplacement
		// calls RemoveSMContext, which publishes the terminal event, before releaseTunnel runs): fall
		// back to the last resolved UPF instead of reporting none for this event.
		return smContext.lastUpfName, smContext.lastUpfIP
	}
	// Not updated on a miss (handled above): the snapshot must only ever hold a fully resolved UPF.
	smContext.lastUpfName, smContext.lastUpfIP = upfName, upfIP
	return upfName, upfIP
}

// Collect Ctxt info and publish on Kafka stream
func (smContext *SMContext) PublishSmCtxtInfo() {
	if !*factory.SmfConfig.Configuration.KafkaInfo.EnableKafka {
		return
	}
	var op mi.SubscriberOp
	kafkaSmCtxt := mi.CoreSubscriber{}

	// Populate kafka sm ctxt struct
	kafkaSmCtxt.Imsi = smContext.Supi
	if smContext.PDUAddress != nil && smContext.PDUAddress.Ip != nil {
		kafkaSmCtxt.IPAddress = smContext.PDUAddress.Ip.String()
	}
	kafkaSmCtxt.SmfSubState, op = mapPduSessStateToMetricStateAndOp(smContext.SMContextState)
	if op == mi.SubsOpDel && smContext.SupersededByAnother() {
		// The end of a stored session that a later session for the same PDU session replaced is not
		// the end of the subscriber's session: consumers key subscribers by IMSI, and reporting it
		// would remove the record of the live one.
		return
	}
	kafkaSmCtxt.SmfId = smContext.Ref
	kafkaSmCtxt.Slice = "sd:" + smContext.Snssai.GetSd() + " sst:" + strconv.Itoa(int(smContext.Snssai.GetSst()))
	kafkaSmCtxt.Dnn = smContext.Dnn
	kafkaSmCtxt.UpfName, kafkaSmCtxt.UpfAddr = smContext.getSmCtxtUpf()
	kafkaSmCtxt.SmfIp = SMF_Self().PodIp

	// Send to stream
	err := publishPduSessEvent(kafkaSmCtxt, op)
	if err != nil {
		smContext.SubCtxLog.Errorf("failed to publish sm ctxt info on kafka stream: %v", err)
	}
}

// publishPduSessEvent is a seam over metrics.GetWriter().PublishPduSessEvent so tests can
// capture published Kafka events without a real broker.
var publishPduSessEvent = func(ctxt mi.CoreSubscriber, op mi.SubscriberOp) error {
	return metrics.GetWriter().PublishPduSessEvent(ctxt, op)
}

func mapPduSessStateToMetricStateAndOp(state SMContextState) (string, mi.SubscriberOp) {
	switch state {
	case SmStateInit:
		// Never the terminal transition: teardown paths (a PFCP send failure while
		// SmStatePfcpCreatePending, the UE-driven release complete, the duplicate-PDU-ID
		// path) all call ChangeState(SmStateInit) immediately before RemoveSMContext enters
		// SmStateRelease, which is what actually removes the session and reports Del.
		// Reporting Del here too would double it; report the in-progress Mod instead.
		return IDLE, mi.SubsOpMod
	case SmStateActivePending:
		return IDLE, mi.SubsOpMod
	case SmStateActive:
		return CONNECTED, mi.SubsOpMod
	case SmStateInActivePending:
		return IDLE, mi.SubsOpMod
	case SmStateModify:
		return CONNECTED, mi.SubsOpMod
	case SmStatePfcpCreatePending:
		// Only reachable from SmStateInit (a brand-new PDU session waiting on its first
		// PFCP session establishment), so this is always the subscriber's initial create.
		return IDLE, mi.SubsOpAdd
	case SmStatePfcpModify:
		return CONNECTED, mi.SubsOpMod
	case SmStatePfcpRelease:
		// Releasing the PFCP session is the start of teardown, not its completion: this can
		// still roll back to SmStateActive (PFCP release timeout/failure) or continue on to
		// SmStateInActivePending without the session ever being removed. Reporting a Del here
		// as well as on the SmStateRelease transition that follows would tell downstream
		// consumers about a deletion that may not happen, and doubles the one that does.
		// SmStateRelease - reached only via RemoveSMContext, which also deletes the pool
		// entry - is the sole terminal transition that reports Del.
		return IDLE, mi.SubsOpMod
	case SmStateRelease:
		return DISCONNECTED, mi.SubsOpDel
	case SmStateN1N2TransferPending:
		return IDLE, mi.SubsOpMod
	default:
		return "unknown", mi.SubsOpDel
	}
}

// StopT3592 stops the release retransmission timer if one is running. The caller must hold
// SMLock, and it is idempotent, for the reasons given on StopT3591; Cancel rather than Stop for
// the same reason too.
func (smContext *SMContext) StopT3592() {
	if smContext.T3592 == nil {
		return
	}
	smContext.T3592.Cancel()
	smContext.T3592 = nil
}

// StopT3591 stops the modification retransmission timer if one is running.
//
// The caller must hold SMLock. NwModificationPending and T3591 are session state like any other
// here, and every current call site is already under it: the N1 and N2 update handlers run under
// the lock HandlePDUSessionSMContextUpdate takes, and startT3591Locked is documented as requiring
// it. There is deliberately no unlocked variant - SMLock is not reentrant, so one taken here would
// wedge the session for its callers.
//
// It is idempotent, and safe to call when no modification is in flight, because both happen: an
// acknowledgement can arrive after the timer has already abandoned the procedure, and a UE can
// retransmit that acknowledgement.
func (smContext *SMContext) StopT3591() {
	// Cleared before the nil check, not after: the network's procedure is pending from the moment
	// it commits, which is a PFCP round trip before T3591 is armed. A terminus reached inside that
	// window still has to settle the session.
	smContext.NwModificationPending = false
	if smContext.T3591 == nil {
		return
	}
	// Cancel, not Stop: the caller holds SMLock, which T3591's retransmission callback takes, and Stop
	// would wait for that callback's goroutine -- which may be blocked on the lock -- until its
	// timeout. A late callback instead checks, under SMLock, that its timer is still the session's
	// T3591, and dropping the handle below is what makes a late one find it is not.
	smContext.T3591.Cancel()
	smContext.T3591 = nil
}

// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	gocontext "context"
	"errors"
	"fmt"
	"maps"
	"net"
	"runtime/debug"
	"slices"
	"sync"
	"time"

	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/smf/consumer"
	"github.com/omec-project/smf/context"
	"github.com/omec-project/smf/factory"
	"github.com/omec-project/smf/logger"
	"github.com/omec-project/smf/metrics"
	"github.com/omec-project/smf/util"
)

// maxRestorationsInFlight bounds how many session establishments are outstanding against a UPF
// that has just restarted.
//
// Every session anchored on the node needs re-installing at the same moment, and the node that
// must accept them has just started. Issuing them as fast as they can be generated points the
// whole anchored population at a cold node, and a node that falls over under that load restarts
// again. The bound is on requests outstanding rather than on a delay between them, so a UPF that
// answers slowly slows the restoration down instead of receiving more of it.
var maxRestorationsInFlight = 8

// restorationSettleTimeout bounds how long one wave is waited on before the next is issued. A UPF
// that never answers must not stall the restoration indefinitely; the sessions it did not answer
// for are left for the failure path rather than blocking the rest.
var restorationSettleTimeout = 10 * time.Second

// restorationPollInterval is how often a wave is checked for completion while it settles.
var restorationPollInterval = 100 * time.Millisecond

// maxConsecutiveFailedWaves bounds how long a node that answers nothing is persisted with.
var maxConsecutiveFailedWaves = 2

// associationWaitTimeout bounds how long a restoration waits for the PFCP association to come back
// before giving up. ProbeInactiveUpfs re-associates on its own cycle, so this only has to outlast
// that.
var associationWaitTimeout = 60 * time.Second

// enumerationWindow bounds how long sweeps are repeated when every session was busy. Measured
// against the thing being waited for: a session is locked because a procedure holds it, and those
// resolve in seconds. The previous bound was 20 attempts at the poll interval -- two seconds -- and
// a cluster run at 20 sessions found every one of them locked for longer than that, so the sweep
// gave up and the whole population was left dead.
//
// Waiting longer costs nothing here. This path is only reached when nothing was found, so there is
// no session being held back by the wait.
var enumerationWindow = 30 * time.Second

// ruleExchangeWaitTimeout bounds how long a run comes back to a session whose policy update has a
// PFCP request out, or a revert owed, from when it first found it so. The native transport ends such an
// exchange within its retries, about ten seconds, so there the bound is met only by an exchange that is
// stuck. The adapter's POST has a 30 s timeout of its own, so there a hung POST can meet it.
var ruleExchangeWaitTimeout = 30 * time.Second

// lockAcquireTimeout bounds how long restoration waits for one session's lock. Long enough to ride
// out an ordinary in-memory critical section, far short of anything that makes a network call.
var lockAcquireTimeout = 50 * time.Millisecond

func init() {
	context.OnRestart = RestoreSessionsOnUPF
	context.ReleaseRestoredSession = ReleaseRestoredSession
}

var restorationsInProgress sync.Map // UPF NodeID.Key -> *restorationRun

// restorationGoroutines counts the background goroutines RestoreSessionsOnUPF has spawned and
// not yet returned from. Tests use it to wait for a restoration to actually finish, rather than
// leaving one running to race a later test's access to shared package state (e.g. the UPF
// registry) purely because the goroutine had not yet been scheduled.
var restorationGoroutines sync.WaitGroup

// sessionsLastSeenOn remembers which sessions a completed sweep found anchored on each node.
//
// A sweep that cannot take a session's lock cannot read its PFCPContext, so it cannot tell whether
// that session belongs to this node or another one. Counting every unexaminable session against the
// node being restored makes a UPF with nothing anchored on it report sessions it does not have.
// Intersecting with what was last seen here gives a number that can be defended.
var sessionsLastSeenOn sync.Map // UPF NodeID.Key -> map[string]struct{} of SMContext refs

func rememberAnchored(nodeID context.NodeID, anchored []*context.SMContext) {
	refs := make(map[string]struct{}, len(anchored))
	for _, smContext := range anchored {
		refs[smContext.Ref] = struct{}{}
	}
	sessionsLastSeenOn.Store(nodeID.Key(), refs)
}

// rememberAlso adds sessions a sweep found anchored on the node to those last seen there, keeping
// the rest. A sweep that found nothing to re-install has not examined the sessions whose locks it
// could not take, and what was last seen of those is what attributes them to this node.
func rememberAlso(nodeID context.NodeID, found []*context.SMContext) {
	refs := make(map[string]struct{}, len(found))
	if value, ok := sessionsLastSeenOn.Load(nodeID.Key()); ok {
		if seen, ok := value.(map[string]struct{}); ok {
			maps.Copy(refs, seen)
		}
	}
	for _, smContext := range found {
		refs[smContext.Ref] = struct{}{}
	}
	sessionsLastSeenOn.Store(nodeID.Key(), refs)
}

// attributableTo counts how many of the sessions that could not be examined were last seen anchored
// on this node. Sessions never seen here are left out: they are somebody else's problem, and naming
// them here would be a guess.
func attributableTo(nodeID context.NodeID, unexaminable []string) int {
	value, ok := sessionsLastSeenOn.Load(nodeID.Key())
	if !ok {
		return 0
	}
	refs, ok := value.(map[string]struct{})
	if !ok {
		return 0
	}
	count := 0
	for _, ref := range unexaminable {
		if _, seenHere := refs[ref]; seenHere {
			count++
		}
	}
	return count
}

type restorationRun struct {
	superseded bool
	// The recovery state of the restart this run is repairing. It is what tells a second observation
	// of the same restart from a node that has restarted again.
	recovery time.Time
	// Set when this run displaced one that had not finished. The displaced run abandons at its next
	// checkpoint, but it can still be inside reissue holding a session's lock, and this run's sweep
	// will then skip that session. Recorded so the sweep can say so instead of reporting a fault.
	displacedAPriorRun bool
	mu                 sync.Mutex
}

func (r *restorationRun) supersede() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.superseded = true
}

// sameRestartAs reports whether this run is already repairing the restart that the given recovery
// state describes. Compared at second resolution, as HasRestarted compares it: that is the
// resolution the timestamp is carried at on the wire.
func (r *restorationRun) sameRestartAs(recovery time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return !r.recovery.IsZero() && r.recovery.Unix() == recovery.Unix()
}

func (r *restorationRun) isSuperseded() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.superseded
}

// RestoreSessionsOnUPF re-installs, on a user-plane function that has restarted, the sessions this
// SMF still holds for it.
//
// The UPF has forgotten its rules; this SMF has not. Its record of them is therefore the
// description of what each session needs, and re-installing from that record is the whole of the
// repair. The identifiers are carried over unchanged: they mean something to a UPF only while it
// holds the rules they name, and a restarted one holds none.
//
// Runs asynchronously. Callers detect the restart while holding the UPF lock, which the send path
// also takes.
func RestoreSessionsOnUPF(nodeID context.NodeID, recovery time.Time) {
	nodeIP := nodeID.ResolveNodeIdToIp().String()

	run := &restorationRun{recovery: recovery}
	if previous, loaded := restorationsInProgress.LoadOrStore(nodeID.Key(), run); loaded {
		prior, ok := previous.(*restorationRun)
		// One restart, observed twice. A liveness response and the re-association that follows it
		// carry the same recovery state seconds apart, and both are meant to reach this function --
		// the spec requires every exchange that can see a restart to act on it, precisely so none of
		// them is the only one wired. What must not follow is a second restoration: it displaces the
		// first, and at 49 sessions the two displaced each other until neither finished and the
		// population was left part-restored.
		//
		// Deduplicated here rather than by recording the recovery state at the first observation.
		// Recording it there silences every later exchange, including the one that would otherwise
		// notice a UPF that came back after this run had already given up waiting for it.
		if ok && prior.sameRestartAs(recovery) {
			// Nothing to store: LoadOrStore did not replace the entry when it loaded one, so the run
			// already repairing this restart is still the recorded one. Re-storing it would risk
			// clobbering a newer run that a concurrent detection had put there in the meantime.
			logger.PfcpLog.Infof("UPF[%s] restart already being restored; this is the same restart seen "+
				"on another exchange, not a second one", nodeIP)
			return
		}
		// The node restarted again while we were still repairing the last restart. Everything the
		// run in progress is working from describes an incarnation that is already gone, so it is
		// abandoned rather than completed against a node that has discarded its results.
		if ok {
			prior.supersede()
		}
		run.displacedAPriorRun = true
		restorationsInProgress.Store(nodeID.Key(), run)
		logger.PfcpLog.Warnf("UPF[%s] restarted again during a restoration; the one in progress is abandoned", nodeIP)
	}

	restorationGoroutines.Go(func() {
		defer restorationsInProgress.CompareAndDelete(nodeID.Key(), run)
		// A panic here must not escape: this repairs one restarted UPF on a background goroutine,
		// and an unrecovered panic in any goroutine takes down the whole process -- turning one UPF's
		// restart into an SMF restart that loses every session on every UPF, not just this one.
		defer func() {
			if r := recover(); r != nil {
				logger.PfcpLog.Errorf("UPF[%s] restoration panicked and was abandoned: %v\n%s", nodeIP, r, debug.Stack())
			}
		}()
		restoreSessions(nodeID, nodeIP, run)
	})
}

// enumerateWithRetry looks again when the sweep found nothing only because sessions were locked.
//
// Enumeration takes each session's lock with TryLock and skips what it cannot take, so that one
// session's procedure cannot stall a sweep of all of them. Giving up on the first attempt is too
// blunt: a session is locked briefly and often, and under back-to-back restarts every session can be
// busy at the instant the sweep runs. Measured on a cluster: three restarts in succession, and the
// second and third each reported "no sessions anchored" while both sessions were merely locked, so
// nothing was restored and service never came back.
//
// Retrying only when sessions were locked out keeps the distinction that matters. A sweep that found
// nothing because there is nothing has finished; a sweep that found nothing because everything was
// busy has not looked yet.
func enumerateWithRetry(nodeID context.NodeID, nodeIP string, run *restorationRun) (anchoredSessions []*context.SMContext, unexaminableAtTheEnd []string, stillEstablishing int) {
	deadline := time.Now().Add(enumerationWindow)
	for attempt := 0; ; attempt++ {
		anchored, unexaminable, establishing := context.SessionsAnchoredOn(nodeID, run.recovery)
		// Sessions restored from the datastore are released rather than re-installed, so finding only
		// those is no reason to stop looking at the sessions that were busy.
		reinstall, _ := splitRestoredFromStore(anchored)
		if len(reinstall) > 0 || len(unexaminable) == 0 || !time.Now().Before(deadline) || run.isSuperseded() {
			if len(unexaminable) > 0 && len(reinstall) == 0 {
				// Reported as a fault only when nothing explains it. A run that displaced another
				// is the expected case: the displaced one abandons at its next checkpoint but can
				// still hold a session's lock inside reissue until then, and calling that "none
				// could be restored" reads as a defect in the restoration rather than two runs
				// handing over.
				if run.displacedAPriorRun {
					logger.PfcpLog.Warnf("UPF[%s] found nothing to re-install on %d attempt(s) and %d session(s) could "+
						"not be examined; the restoration this one displaced has not released them yet, "+
						"so they are left to the sweep that follows", nodeIP, attempt+1, len(unexaminable))
				} else {
					logger.PfcpLog.Errorf("UPF[%s] found nothing to re-install on %d attempt(s) and %d session(s) could "+
						"not be examined; %d of those were last seen anchored here",
						nodeIP, attempt+1, len(unexaminable), attributableTo(nodeID, unexaminable))
				}
			}
			return anchored, unexaminable, establishing
		}
		time.Sleep(restorationPollInterval)
	}
}

func restoreSessions(nodeID context.NodeID, nodeIP string, run *restorationRun) {
	if !waitForAssociation(nodeID, nodeIP, run) {
		return
	}

	anchored, unexaminable, establishing := enumerateWithRetry(nodeID, nodeIP, run)
	// Sessions read back from the datastore are released rather than re-installed, and only once the
	// others have been dealt with: each release waits on the AMF, which must not hold up the sessions
	// that can be restored.
	anchored, fromStore := splitRestoredFromStore(anchored)
	if len(anchored) == 0 {
		if len(fromStore) > 0 {
			rememberAlso(nodeID, fromStore)
		}
		notReleased := releaseRestoredFromStore(fromStore, nodeIP)
		// Two different outcomes, and only one of them is good news. A node with nothing anchored on
		// it needs nothing done. A node whose every session was locked for the whole window has a
		// population that is just as dead as before, and saying "nothing to restore" about it --
		// with the gauge set to zero -- is the exact failure this change exists to remove: a record
		// that reads healthy over a service that is not. Seen on a cluster at 20 sessions, where the
		// error naming the locked sweep and the line claiming there was nothing to do were logged
		// one after the other, and the metric agreed with the wrong one.
		if stranded := attributableTo(nodeID, unexaminable); stranded > 0 {
			logger.PfcpLog.Errorf("UPF[%s] restarted and %d session(s) last seen anchored on it could not be "+
				"examined within %s; they are left unrestored, not absent (%d session(s) were unexaminable "+
				"in total, the rest belong elsewhere)", nodeIP, stranded, enumerationWindow, len(unexaminable))
			metrics.SetUpfUnrestoredSessions(context.SMF_Self().NfInstanceID, nodeIP, stranded+notReleased)
			return
		}
		if len(unexaminable) > 0 {
			// Unexaminable, but none of them was ever seen on this node. Saying nothing is anchored
			// here is the best available answer, and claiming otherwise would put another node's
			// problem under this node's label.
			logger.PfcpLog.Warnf("UPF[%s] restarted with nothing anchored on it that could be found; "+
				"%d session(s) elsewhere could not be examined", nodeIP, len(unexaminable))
		}
		if establishing > 0 {
			// Not an empty node. These are being set up right now and their own establishment owns
			// them; restoration must not touch one, but nor should it report the node as bare.
			//
			// One of these may be a session this node had already accepted before it restarted, whose
			// create has yet to finish. Its rules were lost, so SessionsAnchoredOn latches that on the
			// create (NoteRestartDuringCreate) and the create completes as a failure rather than a
			// success over a leg this node no longer holds.
			logger.PfcpLog.Infof("UPF[%s] restarted with no established sessions to restore; %d are "+
				"still being set up and are left to the paths establishing them", nodeIP, establishing)
		} else if len(fromStore) > 0 {
			logger.PfcpLog.Infof("UPF[%s] restarted with no sessions to re-install; the %d anchored on it were "+
				"restored from the datastore and are released instead (%d could not be)", nodeIP, len(fromStore), notReleased)
		} else {
			logger.PfcpLog.Infof("UPF[%s] restarted with no sessions anchored on it; nothing to restore", nodeIP)
		}
		metrics.SetUpfUnrestoredSessions(context.SMF_Self().NfInstanceID, nodeIP, notReleased)
		return
	}
	logger.PfcpLog.Infof("UPF[%s] restarted; restoring %d session(s)", nodeIP, len(anchored))
	rememberAnchored(nodeID, slices.Concat(anchored, fromStore))

	// Every anchored session is currently not carrying traffic; the gauge falls as they come back,
	// so it reads as the outstanding backlog while a restoration is running and as the sessions
	// left behind once one has finished.
	metrics.SetUpfUnrestoredSessions(context.SMF_Self().NfInstanceID, nodeIP, len(anchored))

	restored, skipped, unknown, gone := 0, 0, 0, 0
	unrestored := make([]*context.SMContext, 0)
	consecutiveFailedWaves := 0
	population := len(anchored)
	waitUntil := map[*context.SMContext]time.Time{}
	// Moved on by what each wave took, not by its bound: a deferred session is added behind a wave that
	// can be shorter.
	for wave, end := 0, 0; wave < len(anchored); wave = end {
		if run.isSuperseded() {
			logger.PfcpLog.Warnf("UPF[%s] restoration abandoned after %d of %d session(s): superseded by a later restart",
				nodeIP, restored, population)
			// Deliberately without resolving the failures collected so far. They are still anchored
			// on the node, so the run that superseded this one enumerates them again and may well
			// restore them against the incarnation that is now current. Releasing them here would
			// tear down sessions that are about to be repaired, on the evidence of a UPF that no
			// longer exists. The sessions restored from the datastore are left to that run too: this
			// path releases them in finish, after the waves. A run with nothing to re-install has
			// released them already, superseded or not.
			return
		}

		end = min(wave+maxRestorationsInFlight, len(anchored))
		batch := anchored[wave:end]

		// Only what was actually sent is waited on. A session reissue skipped was never sent
		// anything, so the node's silence about it is not evidence of a refusal, and letting it into
		// the wave would put it on the list this run releases.
		sent := make([]*context.SMContext, 0, len(batch))
		deferred := 0
		for _, smContext := range batch {
			_, waited := waitUntil[smContext]
			switch outcome := reissue(smContext, nodeID); {
			case outcome == reissueSent:
				sent = append(sent, smContext)
			case outcome == reissueDeferred, waited && outcome == reissueBusy:
				// Tried again after the others: no later sweep comes for it, since the node's restart is
				// noticed once. One found busy when the run comes back is still waited for: an accepted
				// update goes on to hold the lock while its Command is handed to the AMF.
				if !waited {
					smContext.SubPfcpLog.Infof("%s; restoring the session once it is over", deferredFor(smContext))
					waitUntil[smContext] = time.Now().Add(ruleExchangeWaitTimeout)
				}
				if time.Now().Before(waitUntil[smContext]) {
					anchored = append(anchored, smContext)
					deferred++
					continue
				}
				smContext.SubPfcpLog.Errorf("%s, and has kept the session from being restored for %s; it is "+
					"left unrestored on UPF[%s]", deferredFor(smContext), ruleExchangeWaitTimeout, nodeIP)
				unknown++
			case outcome == reissueUnsettled:
				// The node holds none of its rules, and is not to be sent them. Released with the
				// sessions this run could not restore, rather than left with no user plane. That
				// release sends this node no PFCP deletion: its old SEID could name another session by now.
				unrestored = append(unrestored, smContext)
			case unsupervisedRelease(smContext):
				// Not restored, and with no T3592 to end it: released with the sessions this run
				// could not restore, rather than left in the pool with no user plane.
				unrestored = append(unrestored, smContext)
			default:
				skipped++
			}
		}

		if len(sent) == 0 && deferred > 0 {
			time.Sleep(restorationPollInterval)
			continue
		}

		settled := settleWave(sent, nodeID)
		restored += settled.answered
		unknown += settled.unknown
		gone += settled.gone
		unrestored = append(unrestored, settled.unanswered...)

		// A node that is refusing or ignoring everything will not start answering because more is
		// sent to it. Continuing turns a recoverable restart into a loop that keeps a cold node
		// under load, so the run stops and says how far it got rather than working through a
		// population that cannot be restored.
		//
		// Judged on answers, not on the absence of them: a wave in which nothing could be examined
		// is not a wave the node refused, and counting it as one used to stop the run early.
		if len(sent) > 0 && settled.answered == 0 {
			consecutiveFailedWaves++
			if consecutiveFailedWaves >= maxConsecutiveFailedWaves {
				logger.PfcpLog.Errorf("UPF[%s] restoration stopped after %d consecutive wave(s) with no response: "+
					"%d restored, %d not restored, %d never attempted, %d could not be examined",
					nodeIP, consecutiveFailedWaves, restored, len(unrestored), skipped, unknown)
				finish(nodeIP, restored, skipped, unknown, gone, unrestored, fromStore)
				return
			}
		} else {
			consecutiveFailedWaves = 0
		}
	}

	logger.PfcpLog.Infof("UPF[%s] restoration complete: %d restored, %d not restored, %d not attempted "+
		"(busy, purged, or no longer live), %d could not be examined, %d no longer on this node",
		nodeIP, restored, len(unrestored), skipped, unknown, gone)
	finish(nodeIP, restored, skipped, unknown, gone, unrestored, fromStore)
}

// splitRestoredFromStore separates the sessions read back from the datastore after this SMF started
// from the ones it can re-install.
func splitRestoredFromStore(anchored []*context.SMContext) (reinstall, fromStore []*context.SMContext) {
	reinstall = make([]*context.SMContext, 0, len(anchored))
	for _, smContext := range anchored {
		if smContext.RestoredFromStore() {
			fromStore = append(fromStore, smContext)
		} else {
			reinstall = append(reinstall, smContext)
		}
	}
	return reinstall, fromStore
}

// releaseRestoredFromStore resolves the sessions anchored on the restarted node that were read back
// from the datastore after this SMF started, as sessions that cannot be restored: released, with the
// AMF and the PCF told. Re-installing one would program the user plane for a UE address allocated
// by an earlier start of the SMF, which this one may have given to another UE since if it could not
// read the stored sessions at startup to reserve it; leaving one in place reports a session as active
// that carries nothing. It returns how many could not be released, which are still without service.
func releaseRestoredFromStore(restored []*context.SMContext, nodeIP string) (notReleased int) {
	if len(restored) == 0 {
		return 0
	}
	released, gone := 0, 0
	for _, smContext := range restored {
		smContext.SubPfcpLog.Warnf("session was restored from the datastore and is not re-installed on UPF[%s]; releasing it", nodeIP)
		if err := releaseOneSession(smContext, nil); errors.Is(err, errSessionGone) {
			smContext.SubPfcpLog.Infof("session was released or replaced meanwhile; not releasing it again")
			gone++
			continue
		} else if err != nil {
			smContext.SubPfcpLog.Errorf("releasing the restored session failed: %v", err)
			continue
		}
		released++
	}
	notReleased = len(restored) - released - gone
	logger.PfcpLog.Infof("UPF[%s] %d session(s) restored from the datastore were released rather than re-installed, "+
		"%d were released or replaced meanwhile, %d could not be", nodeIP, released, gone, notReleased)
	metrics.AddUpfRestorationStats(context.SMF_Self().NfInstanceID, nodeIP, "releasedRestoredFromStore", released)
	return notReleased
}

// finish records the outcome, settles whatever the node would not accept, and releases the sessions
// restored from the datastore, which were never offered to it.
//
// The counts are separate on purpose. A restoration that restored some sessions and released the
// rest must not be readable as one that simply completed -- that conflation is the shape of the
// failure this whole change exists to remove, where every available signal reported health while
// the sessions carried nothing.
//
// The unrestored gauge counts what is known to be without service: sessions the node refused, plus
// those nothing could be learned about. A session that could not be examined has not been shown to
// be healthy, and leaving it out of the count is how a restoration comes to report success over a
// population that is still dead.
func finish(nodeIP string, restored, skipped, unknown, gone int, unrestored, fromStore []*context.SMContext) {
	smfID := context.SMF_Self().NfInstanceID
	metrics.AddUpfRestorationStats(smfID, nodeIP, "restored", restored)
	metrics.AddUpfRestorationStats(smfID, nodeIP, "skipped", skipped)
	metrics.AddUpfRestorationStats(smfID, nodeIP, "unexaminable", unknown)
	metrics.AddUpfRestorationStats(smfID, nodeIP, "gone", gone)
	// Counted after the releases, not before. A session that was torn down is no longer a session
	// without service -- the UE will establish a new one -- whereas one the release could not reach
	// still is, and so is one nothing could be learned about.
	stillWithoutService := unknown + resolveUnrestorable(unrestored, nodeIP) + releaseRestoredFromStore(fromStore, nodeIP)
	metrics.SetUpfUnrestoredSessions(smfID, nodeIP, stillWithoutService)
}

// unsupervisedRelease reports whether the session's release awaits the UE's answer with no T3592
// to end it -- the timer is disabled by configuration -- so that the sweep, which does not restore
// it, releases it instead. A session busy past the bound is left for the next sweep.
func unsupervisedRelease(smContext *context.SMContext) bool {
	if enabled, _ := context.EffectiveT3592(t3592Config()); enabled {
		return false
	}
	if !tryLockFor(&smContext.SMLock, lockAcquireTimeout) {
		return false
	}
	defer smContext.SMLock.Unlock()
	return smContext.NwReleasePending && smContext.SMContextState != context.SmStateRelease && !smContext.LocalPurged.Load()
}

// reissueOutcome is what reissue did with a session.
type reissueOutcome int

const (
	reissueSkipped   reissueOutcome = iota // not to be restored
	reissueBusy                            // its lock was not to be had; only a deferred session is tried again
	reissueSent                            // its establishment was sent
	reissueDeferred                        // a PFCP exchange is out, or a revert owed; to be tried again after it
	reissueUnsettled                       // it cannot be re-established as its UE was told; to be released
)

// deferredFor says what a deferred session is waiting for, for the log.
func deferredFor(smContext *context.SMContext) string {
	if smContext.RevertOwed.Load() {
		return "a revert of its last modification is owed"
	}
	return "a PFCP exchange is out"
}

// reissue clears the remote session identifier for this node and re-runs the ordinary activation.
// Clearing it is what makes that path send an establishment rather than a modification, which is
// the correct message for a node that holds no session.
//
// The liveness re-check is deliberate: the snapshot bounds which sessions are candidates, and this
// decides whether each one still should be. A session released between the two must not be
// resurrected.
func reissue(smContext *context.SMContext, nodeID context.NodeID) reissueOutcome {
	// Taken with a bounded attempt, not held for. Live subscriber signalling holds this lock too,
	// and a repair that queues ahead of it delays the subscriber for no benefit -- the session can
	// as easily be restored on the next sweep. This bounds how long restoration waits; sending
	// outside the lock, below, bounds how long it holds.
	if !tryLockFor(&smContext.SMLock, lockAcquireTimeout) {
		smContext.SubPfcpLog.Infof("session is busy; not restoring it now")
		return reissueBusy
	}
	unlocked := false
	release := func() {
		if !unlocked {
			smContext.SMLock.Unlock()
			unlocked = true
		}
	}
	defer release()
	settled := false

	pfcpContext, stillAnchored := smContext.PFCPSessionOn(nodeID)
	if !stillAnchored {
		return reissueSkipped
	}
	if smContext.SMContextState == context.SmStateRelease {
		return reissueSkipped
	}
	// Nor a session whose release awaits the UE's answer. One that followed a failed modification
	// keeps its tunnel and SmStateActive, but its rules are not to be installed again: T3592 ends it
	// with the UE's Release Complete or a local release (TS 24.501 clause 6.3.3.5). With T3592
	// disabled, the sweep releases it instead (unsupervisedRelease).
	if smContext.NwReleasePending {
		smContext.SubPfcpLog.Infof("session is being released; not restoring it")
		return reissueSkipped
	}
	// Set as the first act of replacing a session. The context is on its way out and the
	// replacement is waiting for this very lock, so restoring it would repair something that is
	// about to be discarded while delaying the session taking its place.
	if smContext.LocalPurged.Load() {
		smContext.SubPfcpLog.Infof("session has been purged and replaced; not restoring it")
		return reissueSkipped
	}
	// Restoration walks every session anchored on the node, including any caught part-way through
	// establishment or teardown. The activation path dereferences the tunnel, so a session without
	// one is skipped rather than allowed to panic a goroutine that is repairing an outage.
	if smContext.Tunnel == nil {
		smContext.SubPfcpLog.Warnf("session has no tunnel and cannot be restored")
		return reissueSkipped
	}

	// Nor while a policy update's request is out. Its rules are in the tunnels already, so this
	// establishment, or the modification SendPFCPRules sends the session's other user planes, could
	// install rules that the answer then takes back: the user plane would enforce them with the SMF
	// holding no record to withdraw them by. The run tries the session again once the exchange is over.
	//
	// Nor while a revert is owed, which it is from the abandonment, before the revert is built: the
	// abandoned rules are still in the tunnels, so the establishment would install them again. A revert
	// addressed to this node then fails, since the node no longer knows the session (TS 29.244 clause
	// 6.3.3.3), and is settled below.
	if smContext.RuleExchangeOut || smContext.RevertOwed.Load() {
		return reissueDeferred
	}

	// The node lost the rules it was still to remove, too.
	pending := len(smContext.PendingWithdrawals)
	forgetWithdrawalsLocked(smContext, func(withdrawal *context.PendingWithdrawal) bool {
		return withdrawal.NodeID.Equal(nodeID)
	})
	forgotten := len(smContext.PendingWithdrawals) < pending

	// A revert that failed on this node, before its restart or because of it, left the abandoned rules in
	// its tunnels. Settling it resets PendingUPF, so not under a modification that is awaited.
	//
	// One that failed on another node is no reason to wait: this node's tunnels hold the committed policy
	// (takeOffOtherNodesLocked), and no later run would come back for the session.
	if revertFailedOn(smContext, nodeID) {
		if smContext.CurrentState() == context.SmStatePfcpModify {
			return reissueDeferred
		}
		if err := settleFailedRevertLocked(smContext); err != nil {
			smContext.SubPfcpLog.Errorf("the revert that failed on UPF[%s] could not be applied, and the session is not restored with the parameters it was to undo: %v", nodeID.Key(), err)
			return reissueUnsettled
		}
		settled = true
	}

	// Take back the response to the last establishment this restoration issued, in case one slipped
	// past the state gate in HandlePfcpSessionEstablishmentResponse and was left unconsumed.
	//
	// SBIPFCPCommunicationChan holds one value. HandlePfcpSessionEstablishmentResponse now sends into
	// it only when smContext.SMContextState == SmStatePfcpCreatePending, and reissue never sets that
	// state, so the response to this establishment should not reach the channel at all. That gate is
	// what actually closes the bug this drain was originally written to work around: before it
	// existed, every response was sent unconditionally, so the second restoration of a session found
	// the channel full, the handler's send -- made *while holding SMLock* -- blocked forever, and the
	// session's lock was never released again. Observed on a cluster: 20 sessions, all permanently
	// locked, 20 goroutines parked in `chan send` inside that handler.
	//
	// Kept as a second line of defence rather than removed. This is a best-effort, non-blocking drain
	// of any already-buffered stale value, taken under SMLock so local state changes can't race it.
	// Sessions still being established (RemoteSEID==0 and not ClearedByRestoration) are excluded from
	// enumeration, so we should not steal a response that a first-time establishment is awaiting.
	//
	// Nor while a modification is awaited. A verdict is queued only for the request a session waits on,
	// so what the channel holds then is that request's answer, queued before its waiter has read it:
	// taken here, the waiter waits for good. A session awaiting a revert was deferred above.
	if smContext.CurrentState() != context.SmStatePfcpModify {
		select {
		case <-smContext.SBIPFCPCommunicationChan:
			smContext.SubPfcpLog.Debugf("discarded an unconsumed PFCP response from an earlier restoration")
		default:
		}
	}

	pfcpContext.RemoteSEID = 0
	pfcpContext.ClearedByRestoration = true
	markRulesUncreated(smContext, nodeID)
	nameTheUeAddressInUse(smContext, nodeID)
	pinUplinkTunnelsToTheirExistingTeids(smContext, nodeID)

	// Sent under the lock, as the establishment path does. SendPFCPRules reads the tunnel, the data
	// path and the PFCP context, all of which other code mutates under this lock, so releasing first
	// would trade the stall this change fixes for a race -- which the race detector duly caught when
	// it was tried. On the native datapath the send is a UDP write and the hold is microseconds.
	//
	// It is not bounded on the adapter datapath, where the same call becomes an HTTP POST. That is
	// recorded as a follow-up rather than fixed here: it needs the rules snapshotting so the send
	// can happen outside the lock, and it cannot be reached in a deployment that has the adapter
	// disabled.
	SendPFCPRules(smContext)

	// The stored copy is the one the failed revert left, with the abandoned rules and possibly in the state
	// that handles no release, or still names the withdrawals forgotten above. This is no transaction, which
	// would store the session when it ends. On a goroutine of its own, since the store waits for the lock
	// held here, and the run waits for none.
	if (settled || forgotten) && factory.SmfConfig.Configuration.EnableDbStore {
		restorationGoroutines.Go(func() { storeSmContext(smContext) })
	}
	return reissueSent
}

// revertFailedOn reports whether a revert failed on nodeID: the first node of the default path, which is
// the one a modification is sent to (SendPfcpSessionModifyReq). A path no longer activated is one being
// released, and is not re-installed. The caller holds SMLock.
func revertFailedOn(smContext *context.SMContext, nodeID context.NodeID) bool {
	if smContext.FailedRevert == nil {
		return false
	}
	defaultPath := smContext.Tunnel.DataPathPool.GetDefaultPath()
	return defaultPath != nil && defaultPath.Activated && isOn(defaultPath.FirstDPNode, nodeID)
}

// isOn reports whether node is on the UPF configured as nodeID.
func isOn(node *context.DataPathNode, nodeID context.NodeID) bool {
	return node != nil && node.UPF != nil && node.UPF.NodeID.Equal(nodeID)
}

// tryLockFor acquires the lock if it can be had within d, and reports whether it did.
//
// sync.Mutex offers TryLock but no bounded wait, and neither extreme suits a repair: failing on the
// first attempt gives up while a lock is held for microseconds, and waiting without limit is what
// let restoration stall a subscriber.
func tryLockFor(mu *sync.Mutex, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for {
		if mu.TryLock() {
			return true
		}
		if !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(time.Millisecond)
	}
}

// markRulesUncreated puts the session's rules for this node back to the state that means "not yet
// on the user plane", because that is now true of all of them.
//
// The establishment builder emits a rule only when its state is RULE_INITIAL, and advances it to
// RULE_CREATE once sent. After the first establishment the session's FARs and QERs therefore say
// they exist on the user plane. They did, on the incarnation that is gone. Re-sending without
// correcting that produces an establishment carrying a PDR and nothing else: the packet matches the
// rule and then has no forwarding action and no QoS rule to act under. Measured on a cluster as a
// correct PDR installed alongside "need at least 1 QER in PDR or 2 QERs in session".
//
// PDRs are re-sent today only because the builder never advances their state, which is an asymmetry
// in that code rather than a decision. Resetting all three makes the behaviour deliberate instead of
// dependent on it.
//
// Scoped to the node that restarted: rules on another user plane are still installed there, and
// telling this session they are not would re-create them on a node that already has them.
// nameTheUeAddressInUse corrects the UE address on every rule for this node, in both directions.
//
// The uplink rule matches on the tunnel, the downlink rule matches on the UE address, and both were
// built carrying the address the SMF proposed rather than the one the user plane allocated. Fixing
// only the uplink leaves downlink matching an address the UE does not have, so traffic reaches the
// subscriber's session and no reply ever comes back -- which reads exactly like the uplink still
// being broken.
func nameTheUeAddressInUse(smContext *context.SMContext, nodeID context.NodeID) {
	for _, dataPath := range smContext.Tunnel.DataPathPool {
		for node := dataPath.FirstDPNode; node != nil; node = node.Next() {
			if !isOn(node, nodeID) {
				continue
			}
			for _, tunnel := range []*context.GTPTunnel{node.UpLinkTunnel, node.DownLinkTunnel} {
				if tunnel == nil {
					continue
				}
				for _, pdr := range tunnel.PDR {
					if pdr != nil {
						pinUeAddress(smContext, pdr)
					}
				}
			}
		}
	}
}

func markRulesUncreated(smContext *context.SMContext, nodeID context.NodeID) {
	rules := 0
	for _, dataPath := range smContext.Tunnel.DataPathPool {
		for node := dataPath.FirstDPNode; node != nil; node = node.Next() {
			if !isOn(node, nodeID) {
				continue
			}
			for _, tunnel := range []*context.GTPTunnel{node.UpLinkTunnel, node.DownLinkTunnel} {
				if tunnel == nil {
					continue
				}
				for _, pdr := range tunnel.PDR {
					if pdr == nil {
						continue
					}
					pdr.State = context.RULE_INITIAL
					rules++
					if pdr.FAR != nil {
						pdr.FAR.State = context.RULE_INITIAL
						rules++
					}
					for _, qer := range pdr.QER {
						if qer != nil {
							qer.State = context.RULE_INITIAL
							rules++
						}
					}
				}
			}
		}
	}
	smContext.SubPfcpLog.Infof("marked %d rule(s) for UPF[%s] as not yet installed, so the "+
		"re-establishment carries all of them", rules, nodeID.Key())
}

// pinUplinkTunnelsToTheirExistingTeids makes the re-installed uplink PDRs name the tunnel the RAN is
// already using, rather than asking the UPF to allocate a new one.
//
// Establishment normally sets the F-TEID's CHOOSE flag and lets the UPF pick, and the SMF then tells
// the RAN which tunnel to send on. That is right the first time and wrong on a restart: the UPF picks
// a second TEID, the RAN is never told, and every uplink packet keeps arriving on the old one and
// misses the table. Observed on a cluster as pdrLookupFail counting every packet while the
// restoration reported success.
//
// A restarted UPF holds no tunnels, so the one it used before is free for it to be given back. This
// is the same reasoning as carrying the rule identifiers over: the value means something to the UPF
// only while it holds the rule that names it.
func pinUplinkTunnelsToTheirExistingTeids(smContext *context.SMContext, nodeID context.NodeID) {
	pinned, skipped := 0, 0
	for _, dataPath := range smContext.Tunnel.DataPathPool {
		for node := dataPath.FirstDPNode; node != nil; node = node.Next() {
			if !isOn(node, nodeID) {
				continue
			}
			if node.UpLinkTunnel == nil || node.UpLinkTunnel.TEID == 0 {
				// Never established, so there is no tunnel to preserve. Not a fault.
				continue
			}
			access := accessAddressOf(node.UPF, smContext.SelectedPDUSessionType)
			if access == nil {
				// Said out loud, because the alternative is a repair that quietly does nothing. An
				// F-TEID carrying the V4 flag and no address is malformed and the UPF rejects the
				// whole establishment, so the pin is skipped instead -- and a silent skip is
				// indistinguishable, from outside, from a pin that worked.
				smContext.SubPfcpLog.Warnf("uplink tunnel NOT pinned for UPF[%s]: no N3 address "+
					"(session type %d, %d N3 interface(s)); the UPF will choose a new TEID and the RAN "+
					"will keep sending on the old one",
					nodeID.Key(), smContext.SelectedPDUSessionType, n3InterfaceCount(node.UPF))
				skipped++
				continue
			}
			// Counted per node as well as in total. The line below names this node's TEID and
			// address, so reporting the running total beside them would attribute another node's
			// rules to this one -- and would log a pin for a node that pinned nothing, as soon as
			// any earlier node had pinned something.
			nodePinned := 0
			for _, pdr := range node.UpLinkTunnel.PDR {
				if pdr == nil || pdr.PDI.LocalFTeid == nil {
					continue
				}
				pdr.PDI.LocalFTeid = &context.FTEID{
					V4:          true,
					Teid:        node.UpLinkTunnel.TEID,
					Ipv4Address: access,
				}
				nodePinned++
			}
			pinned += nodePinned
			if nodePinned > 0 {
				smContext.SubPfcpLog.Infof("uplink tunnel pinned for UPF[%s]: TEID %#x at %s, %d rule(s)",
					nodeID.Key(), node.UpLinkTunnel.TEID, access, nodePinned)
			}
		}
	}
	if pinned == 0 && skipped == 0 {
		smContext.SubPfcpLog.Warnf("uplink tunnel NOT pinned for UPF[%s]: no uplink rule on this node "+
			"carried a tunnel to preserve", nodeID.Key())
	}
}

// pinUeAddress makes the re-installed rule name the address the UE actually holds.
//
// Where the user plane allocates UE addresses, it returns its choice in the establishment response
// and the SMF records it on the session — but the rule that was built before the request still
// carries the address the SMF had proposed. That never mattered, because the node had chosen the
// address itself and installed the rule accordingly. On a restart it matters completely: the SMF
// re-sends the rule it built, the node installs it verbatim, and the rule names an address the UE
// does not have. Observed on a cluster as a restored rule for 192.168.100.1 while the live UE held
// 192.168.100.3, with every uplink packet missing the table.
//
// This is the same fault as the tunnel identifier, in a second field: a value the user plane chose,
// of which the SMF holds a stale copy that only surfaces when the rule is sent a second time.
func pinUeAddress(smContext *context.SMContext, pdr *context.PDR) {
	if pdr.PDI.UEIPAddress == nil || smContext.PDUAddress == nil || smContext.PDUAddress.Ip == nil {
		return
	}
	if !pdr.PDI.UEIPAddress.CHV4 && pdr.PDI.UEIPAddress.Ipv4Address.Equal(smContext.PDUAddress.Ip) {
		return
	}
	smContext.SubPfcpLog.Infof("re-installed rule asked the UPF to choose a UE address (CHV4=%t, "+
		"carried %v); naming the address in use instead, %s",
		pdr.PDI.UEIPAddress.CHV4, pdr.PDI.UEIPAddress.Ipv4Address, smContext.PDUAddress.Ip)

	// Clearing CHV4 is the whole of it. Setting the address while the choose flag is still set
	// changes nothing: the user plane ignores the value and allocates from its own pool, which a
	// restart has just reset, so it hands out an address the UE has never held. Observed on a
	// cluster as a restored rule for 192.168.100.1 while the UE held 192.168.100.2.
	pdr.PDI.UEIPAddress.CHV4 = false
	pdr.PDI.UEIPAddress.V4 = true
	pdr.PDI.UEIPAddress.Ipv4Address = smContext.PDUAddress.Ip
}

func n3InterfaceCount(upf *context.UPF) int {
	upf.UpfLock.RLock()
	defer upf.UpfLock.RUnlock()
	return len(upf.N3Interfaces)
}

// accessAddressOf returns the N3 address the RAN was told to send to.
//
// It resolves it the same way the N2 setup did, through UPFInterfaceInfo.IP on the first N3
// interface. Reading IPv4EndPointAddresses directly is not equivalent: an interface configured by
// FQDN carries no address there, and an earlier version of this returned nil for exactly that
// reason, then built an F-TEID with the V4 flag and no address, which the UPF rejected as missing a
// mandatory IE.
//
// Deriving it the same way as the N2 build is the point, not a convenience: the address pinned here
// has to be the one the RAN is sending to, and that is the only way to be sure of it.
func accessAddressOf(upf *context.UPF, pduSessionType uint8) net.IP {
	upf.UpfLock.RLock()
	defer upf.UpfLock.RUnlock()
	if len(upf.N3Interfaces) == 0 {
		return nil
	}
	address, err := upf.N3Interfaces[0].IP(pduSessionType)
	if err != nil {
		return nil
	}
	return address
}

// A wave is given a chance to settle before the next is issued, so the bound is on requests
// outstanding rather than on how fast a loop can run.
//
// A session in a wave ends in one of four states, and conflating any two of them has cost a defect.
// "Answered" and "not answered" are conclusions; "could not be examined" is the absence of one, and
// treating it as either a success or a refusal is how a wave came to report sessions restored that
// nobody had looked at.
type waveOutcome int

const (
	waveAnswered   waveOutcome = iota // the node accepted it: it has a remote identifier again
	waveUnanswered                    // examined, and the node has not answered
	waveUnknown                       // its lock could not be taken, so nothing is known
	waveGone                          // no longer anchored on this node; not this run's business
)

func outcomeOf(smContext *context.SMContext, nodeID context.NodeID) waveOutcome {
	// TryLock, for the same reason the enumeration uses it: SMLock is held across network calls in
	// this codebase, so a blocking acquire here is an unbounded wait inside the wave loop. It hung a
	// run at 50 sessions on a cluster.
	if !smContext.SMLock.TryLock() {
		return waveUnknown
	}
	defer smContext.SMLock.Unlock()

	pfcpContext, onThisNode := smContext.PFCPSessionOn(nodeID)
	switch {
	case !onThisNode:
		return waveGone
	case pfcpContext.RemoteSEID == 0:
		return waveUnanswered
	default:
		return waveAnswered
	}
}

type waveResult struct {
	answered   int
	unanswered []*context.SMContext
	unknown    int
	gone       int
}

// settleWave gives the UPF a chance to answer the establishments this wave issued, and reports what
// is actually known when the time is up.
//
// Only sessions this wave issued are passed in. A session reissue skipped was never sent anything,
// so the node's silence about it says nothing -- and it must never reach the unanswered set, which
// is what gets released.
func settleWave(issued []*context.SMContext, nodeID context.NodeID) waveResult {
	deadline := time.Now().Add(restorationSettleTimeout)
	result := waveResult{unanswered: make([]*context.SMContext, 0)}
	pending := issued

	for {
		stillPending := make([]*context.SMContext, 0, len(pending))
		for _, smContext := range pending {
			switch outcomeOf(smContext, nodeID) {
			case waveAnswered:
				result.answered++
			case waveGone:
				result.gone++
			case waveUnanswered, waveUnknown:
				stillPending = append(stillPending, smContext)
			}
		}
		pending = stillPending
		if len(pending) == 0 || !time.Now().Before(deadline) {
			break
		}
		time.Sleep(restorationPollInterval)
	}

	// Classify once more at the deadline so a session whose lock freed at the last moment is judged
	// on what it says rather than on the fact that it was busy earlier.
	for _, smContext := range pending {
		switch outcomeOf(smContext, nodeID) {
		case waveAnswered:
			result.answered++
		case waveGone:
			result.gone++
		case waveUnknown:
			result.unknown++
		case waveUnanswered:
			result.unanswered = append(result.unanswered, smContext)
		}
	}
	return result
}

// resolveUnrestorable settles the sessions the UPF would not accept.
//
// The outcome that must not occur is the one that exists before this change for every session: a
// record describing a working service that does not exist. A released session is a fact the rest of
// the system can act on; a session reported as active but forwarding nothing is undiagnosable from
// the control plane, because every signal it offers says the service is running.
func resolveUnrestorable(unrestored []*context.SMContext, nodeIP string) (notReleased int) {
	if len(unrestored) == 0 {
		return 0
	}
	released, gone := 0, 0
	for _, smContext := range unrestored {
		smContext.SubPfcpLog.Errorf("session could not be restored on UPF[%s]; releasing it", nodeIP)
		if err := releaseOneSession(smContext, nil); errors.Is(err, errSessionGone) {
			smContext.SubPfcpLog.Infof("session was released or replaced meanwhile; not releasing it again")
			gone++
			continue
		} else if err != nil {
			smContext.SubPfcpLog.Errorf("releasing the unrestorable session failed: %v", err)
			continue
		}
		released++
	}
	logger.PfcpLog.Errorf("UPF[%s] %d session(s) could not be restored, %d released, %d released or replaced meanwhile",
		nodeIP, len(unrestored), released, gone)
	metrics.AddUpfRestorationStats(context.SMF_Self().NfInstanceID, nodeIP, "released", released)
	return len(unrestored) - released - gone
}

// releaseUnrestorableSession tears down a session the restarted UPF would not accept, and tells the
// peers that hold state for it.
//
// The UE has to be told. It observed nothing when the UPF restarted — the radio is up, the cell is
// present, its mobility state did not change — so there is no procedure on its side that would
// discover the loss and no timer that expires into one. A session left in place is one the UE
// believes it can use indefinitely. Releasing it is what lets the UE establish a working one.
//
// Both peers are told even if one fails, because a session half-released is worse than either
// outcome: the PCF holding a policy association for a session the UE has been told to drop, or the
// UE still holding a session whose policy is gone.
// releaseOneSession isolates a single release, so one session cannot take the process with it.
//
// This runs on a background goroutine, over whatever sessions happen to be anchored on the node,
// while the network is already degraded. Some of them are caught part-way through establishment and
// do not yet carry the fields the release path reads. A panic here would turn a UPF restart into an
// SMF restart, which loses every session on every UPF rather than the ones on this one.
func releaseOneSession(smContext *context.SMContext, run *restorationRun) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("releasing the session panicked: %v\n%s", r, debug.Stack())
		}
	}()
	return releaseUnrestorableSession(smContext, run)
}

var errSessionBusy = errors.New("session is busy")

// errSessionGone is a session that was released, or replaced by its subscriber, after the sweep that
// listed it for release.
var errSessionGone = errors.New("session was released or replaced since it was listed")

// errSessionReleasing is a session whose own release is in progress. It counts as one released
// meanwhile.
var errSessionReleasing = fmt.Errorf("%w: its release is in progress", errSessionGone)

// errRunSuperseded is a release not made because the run making it was superseded by a later restart.
var errRunSuperseded = errors.New("the run releasing the session was superseded by a later restart")

// markReleasedAndBuild does the in-memory half of the release under SMLock: the state change and
// assembling the transfer, both of which touch fields other paths mutate under that lock.
//
// The unlock is deferred rather than written after the work. ChangeState indexes into the data path
// pool and can panic on a malformed context, and releaseOneSession recovers -- so an un-deferred
// unlock leaks the lock silently, and every later sweep then finds the session unexaminable. That
// is not hypothetical: it happened while making this very change, and the sweep tests caught it.
//
// It returns the user planes the session is still to be deleted from (sendDeletions), also when the build
// failed. The caller sends those once the lock is released.
func markReleasedAndBuild(smContext *context.SMContext, run *restorationRun) (*models.N1N2MessageTransferRequest, []deletionTarget, error) {
	if !tryLockFor(&smContext.SMLock, lockAcquireTimeout) {
		return nil, nil, errSessionBusy
	}
	defer smContext.SMLock.Unlock()

	// Asked here, holding the lock the later run's reissue takes, and not only by the caller before
	// it: a run superseded while it waited for this lock finds a session the later run has re-issued,
	// which nothing below tells from one still to be released. A nil run is not asked.
	if run != nil && run.isSuperseded() {
		return nil, nil, errRunSuperseded
	}

	// Both callers release sessions a sweep listed before the restoration waves, after the waves. One
	// released since, or replaced by its UE re-establishing the PDU session, is left alone: the release
	// command names the subscriber and the PDU session ID, and the AMF would release the session that
	// replaced it. LocalPurged is kept, though both purge paths set SmStateRelease with it under this
	// lock, as reissue keeps it: against a state written back over SmStateRelease.
	if smContext.SMContextState == context.SmStateRelease || smContext.LocalPurged.Load() || smContext.SupersededByAnother() {
		return nil, nil, errSessionGone
	}
	// Nor one whose release already awaits the UE's answer under T3592's supervision: T3592 ends it,
	// with the UE's Release Complete or a local release, and a one-off Command here would replace the
	// Command's PTI. That includes a release whose first Command is still queued, which starts T3592
	// once sent. A release T3592 does not supervise -- disabled by configuration -- has nothing to
	// end it, and is released here as any other.
	if enabled, _ := context.EffectiveT3592(t3592Config()); smContext.NwReleasePending && enabled {
		return nil, nil, errSessionReleasing
	}

	// Lawful Interception IRI-POI: the session ends here, whether the restarted UPF would not take
	// it back or it was read back from the datastore, and owes the agency its release record and
	// the withdrawal of its triggers like any other teardown. Before RemoveSMContextLocked, while
	// the session can still be read. Silent no-op unless LI is configured.
	reportAndUntask(smContext)

	// RemoveSMContextLocked both transitions to SmStateRelease (publishing the terminal Kafka
	// event) and removes the pool/canonicalRef entries; a bare ChangeState left them resolvable
	// after Kafka consumers were told the session was gone. The Locked variant is used, not
	// RemoveSMContext, because this function already holds smContext.SMLock above and the lock
	// is not reentrant.
	context.RemoveSMContextLocked(smContext)
	n1n2Request, err := buildReleaseCommandForUE(smContext)

	// The rules' identifiers go back to their UPFs' pools, which nothing does once the context is gone, and
	// the session is deleted from the UPFs that still hold it. Not from the restarted one, which lost it and
	// may have given its SEID to another session.
	targets, _ := takeDownTunnel(smContext, true)

	// A modification or revert whose request is out waits for an answer that no longer finds the session,
	// which has left the SEID index. Its wait is ended here, and its sender finds the session released.
	if smContext.RuleExchangeOut {
		smContext.QueuePFCPVerdict(context.SessionReleaseSuccess)
	}

	return n1n2Request, targets, err
}

// deleteSmPolicy terminates the policy association with SMLock held, as the ordinary release path
// does at producer/pdu_session.go. This is a PCF call without the re-discovery loop that made the
// AMF transfer too dangerous to hold the lock for.
func deleteSmPolicy(smContext *context.SMContext) error {
	if !tryLockFor(&smContext.SMLock, lockAcquireTimeout) {
		return errSessionBusy
	}
	defer smContext.SMLock.Unlock()

	_, err := consumer.SendSMPolicyAssociationDelete(smContext, models.NewReleaseSmContextRequest())
	return err
}

func releaseUnrestorableSession(smContext *context.SMContext, run *restorationRun) error {
	n1n2Request, targets, buildErr := markReleasedAndBuild(smContext, run)

	// Last, and whatever happens to the rest: the tunnel is gone from the session, so nothing deletes it from
	// those user planes later. Not under SMLock, which the UE's next establishment of the session takes, and
	// not ahead of the peers, whom a user plane that does not answer would keep waiting.
	defer func() { sendDeletions(smContext, targets) }()

	// Cleaned up whether or not the build succeeded: a build that failed part-way has already staged
	// the payloads it got through, and the request is returned for exactly that reason.
	if n1n2Request != nil {
		defer util.CleanupMultipartTempFiles(n1n2Request)
	}
	if buildErr != nil {
		return buildErr
	}

	var firstErr error
	// The transfer is deliberately not under SMLock -- see the note inside transferReleaseCommand's
	// body. The residual is that AMF re-discovery can mutate the serving-AMF fields while this reads
	// them; accepted, because holding the lock here was measured to stop an unrelated subscriber from
	// establishing a session at all.
	if err := transferReleaseCommand(smContext, n1n2Request); err != nil {
		firstErr = err
	}

	if err := deleteSmPolicy(smContext); err != nil {
		smContext.SubPduSessLog.Errorf("terminating the SM policy association failed: %v", err)
		if firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// buildReleaseCommandForUE assembles the transfer. The caller must hold SMLock: every field read
// here is one other paths mutate under it. The caller is also responsible for releasing the
// temporary files, which is why the cleanup is not deferred inside.
func buildReleaseCommandForUE(smContext *context.SMContext) (*models.N1N2MessageTransferRequest, error) {
	n1n2Request := models.NewN1N2MessageTransferRequest()

	n2InfoContent := models.NewN2InfoContent(models.RefToBinaryData{ContentId: n2SmInformationContentID})
	n2InfoContent.SetNgapIeType(models.NGAPIETYPE_PDU_RES_REL_CMD)
	smInfo := models.NewN2SmInformation(smContext.PDUSessionID)
	smInfo.SetN2InfoContent(*n2InfoContent)
	if smContext.Snssai != nil {
		smInfo.SetSNssai(*smContext.Snssai)
	}
	n2InfoContainer := models.NewN2InfoContainer(models.N2INFORMATIONCLASS_SM)
	n2InfoContainer.SetSmInfo(*smInfo)

	n1MessageClass, err := models.NewN1MessageClassFromValue("SM")
	if err != nil {
		return n1n2Request, fmt.Errorf("create N1 message class: %w", err)
	}
	n1MsgContainer := models.NewN1MessageContainer(*n1MessageClass, *models.NewRefToBinaryData("GSM_NAS"))

	n1n2Request.SetJsonData(*models.NewN1N2MessageTransferReqData())
	jsonData := n1n2Request.GetJsonData()
	jsonData.SetPduSessionId(smContext.PDUSessionID)
	n1n2Request.SetJsonData(jsonData)

	// The network starts this release: TS 24.501 subclause 6.3.3.2 has the Command carry "No
	// procedure transaction identity assigned", not the PTI the UE's establishment used.
	nasBuf, err := context.BuildGSMPDUSessionReleaseCommandWithPTI(smContext, context.PTI)
	if err != nil {
		return n1n2Request, fmt.Errorf("build PDU Session Release Command: %w", err)
	}
	nasFile, err := util.CreatePayloadTempFile(nasBuf)
	if err != nil {
		return n1n2Request, fmt.Errorf("stage the N1 payload: %w", err)
	}
	n1n2Request.SetBinaryDataN1Message(nasFile)
	jsonData = n1n2Request.GetJsonData()
	jsonData.SetN1MessageContainer(*n1MsgContainer)
	n1n2Request.SetJsonData(jsonData)

	n2Pdu, err := context.BuildPDUSessionResourceReleaseCommandTransfer(smContext)
	if err != nil {
		return n1n2Request, fmt.Errorf("build PDUSessionResourceReleaseCommandTransfer: %w", err)
	}
	n2File, err := util.CreatePayloadTempFile(n2Pdu)
	if err != nil {
		return n1n2Request, fmt.Errorf("stage the N2 payload: %w", err)
	}
	n1n2Request.SetBinaryDataN2Information(n2File)
	jsonData = n1n2Request.GetJsonData()
	jsonData.SetN2InfoContainer(*n2InfoContainer)
	n1n2Request.SetJsonData(jsonData)

	// Deliberately NOT under SMLock, unlike the QoS transfer in callback.go.
	//
	// That one holds the lock across its transfer so AMF re-discovery's mutation of the serving-AMF
	// fields cannot race other users of the context, and for request-scoped code that is right: the
	// call is bounded by the caller's timeout and it blocks only the subscriber it is serving.
	//
	// This is a background sweep over whatever sessions happen to be anchored on a restarted node,
	// and the same lock is what a replacing session needs in order to purge the context it is
	// replacing. Holding it across an AMF call with re-discovery and retries therefore stops an
	// unrelated subscriber from establishing a session at all. Measured on a cluster while the AMF
	// was answering 404: the purge logged and then hung, and the UE retransmitted until T3580 for
	// minutes. A best-effort repair must not be able to do that.
	return n1n2Request, nil
}

// transferReleaseCommand sends what was built, without SMLock.
func transferReleaseCommand(smContext *context.SMContext, n1n2Request *models.N1N2MessageTransferRequest) error {
	rspData, err := consumer.SendN1N2TransferWithRediscovery(gocontext.Background(), smContext, n1n2Request)
	if err != nil {
		return fmt.Errorf("N1N2 transfer: %w", err)
	}
	if rspData.GetCause() == models.N1N2MESSAGETRANSFERCAUSE_N1_MSG_NOT_TRANSFERRED {
		return fmt.Errorf("N1N2 transfer refused: %v", rspData.GetCause())
	}
	return nil
}

// waitForAssociation holds the restoration back until the PFCP association with the restarted UPF
// has been re-established.
//
// A restart is noticed on the heartbeat path before the association is back: that path marks the
// UPF NotAssociated precisely so ProbeInactiveUpfs will re-associate it. Session establishments
// issued in that gap are rejected -- observed on a cluster as PFCP cause 72 -- and, worse, a
// rejection is indistinguishable from a session the UPF will not accept, so restoration would
// release sessions that were only asked too early.
//
// Returns false if the association does not come back in time, or if a later restart has
// superseded this run, in which case there is nothing useful left to do here.
func waitForAssociation(nodeID context.NodeID, nodeIP string, run *restorationRun) bool {
	deadline := time.Now().Add(associationWaitTimeout)
	for {
		if run.isSuperseded() {
			return false
		}
		upf := context.RetrieveUPFNodeByNodeID(nodeID)
		if upf == nil {
			logger.PfcpLog.Errorf("UPF[%s] is no longer known; abandoning the restoration", nodeIP)
			return false
		}
		upf.UpfLock.RLock()
		associated := upf.UPFStatus == context.AssociatedSetUpSuccess
		upf.UpfLock.RUnlock()
		if associated {
			return true
		}
		if !time.Now().Before(deadline) {
			logger.PfcpLog.Errorf("UPF[%s] did not re-associate within %s; sessions are left un-restored "+
				"rather than established into a node that cannot accept them", nodeIP, associationWaitTimeout)
			return false
		}
		time.Sleep(restorationPollInterval)
	}
}

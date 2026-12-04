// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package lawfulintercept

import (
	"fmt"
	"runtime"
	"sync"
	"testing"
	"time"

	smfctx "github.com/omec-project/smf/context"
	"github.com/omec-project/util/li/types"
)

// The sessions the tests below release, as installSessions names them.
const (
	drainSession0 = "session-0"
	drainSession1 = "session-1"
)

// installSessions installs one trigger at trigNodeA for each of n sessions, session-0 to
// session-<n-1>, under warrant.
func installSessions(t *testing.T, s *subsystem, warrant types.InterceptTask, n int) {
	t.Helper()
	for i := range n {
		s.installFor(fmt.Sprintf("session-%d", i), []types.InterceptTask{warrant},
			[]upfSession{{node: upfNode(trigNodeA), seid: uint64(100 + i)}}, uint64(1000+i))
	}
	if got := len(s.triggers.installed); got != n {
		t.Fatalf("%d triggers installed, want %d", got, n)
	}
}

// drainClock stands in for the drainer's backoff timer: each wait is counted, and ends when the
// test releases it.
type drainClock struct {
	mu      sync.Mutex
	waits   int
	release chan time.Time
	entered chan int
}

func newDrainClock(s *subsystem) *drainClock {
	c := &drainClock{release: make(chan time.Time), entered: make(chan int, 16)}
	s.triggers.after = func(time.Duration) <-chan time.Time {
		c.mu.Lock()
		c.waits++
		n := c.waits
		c.mu.Unlock()
		select {
		case c.entered <- n:
		default:
		}

		return c.release
	}

	return c
}

func (c *drainClock) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.waits
}

// awaitWait waits for the drainer to start its n-th wait.
func (c *drainClock) awaitWait(t *testing.T, n int) {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		select {
		case got := <-c.entered:
			if got >= n {
				return
			}
		case <-deadline:
			t.Fatalf("the drainer did not start wait %d", n)
		}
	}
}

// attempted counts the pending withdrawals at least one attempt has failed for.
func attempted(s *subsystem) int {
	s.triggers.mu.Lock()
	defer s.triggers.mu.Unlock()
	n := 0
	for _, p := range s.triggers.pending {
		if p.failureReported {
			n++
		}
	}

	return n
}

func awaitAttempted(t *testing.T, s *subsystem, want int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if attempted(s) >= want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("%d withdrawals attempted, want %d", attempted(s), want)
}

// awaitWithdrawn waits until nothing is left to withdraw and the POI's drainer has ended.
func awaitWithdrawn(t *testing.T, s *subsystem) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		s.triggers.mu.Lock()
		draining := s.triggers.withdrawing[trigNodeA]
		s.triggers.mu.Unlock()
		if s.triggers.pendingCount() == 0 && !draining {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("pending = %d, want 0 and the drainer ended", s.triggers.pendingCount())
}

func refusing(poi *fakePOI, refuse bool) {
	poi.mu.Lock()
	poi.refuse = refuse
	poi.mu.Unlock()
}

// Releasing sessions while their POI refuses withdrawals runs one drainer for that POI, not a
// goroutine per session: a goroutine per withdrawal stays for as long as the POI goes on refusing,
// so their number grew with every intercepted session released and never shrank. Each withdrawal
// handed to the drainer while it waits out its backoff is made at once, and all of them again when
// the wait ends.
func TestReleasesAtAPOIThatRefusesShareOneDrainer(t *testing.T) {
	const sessions = 40
	poi := newFakePOI(t)
	s := triggerSubsystem(t, poi)
	warrant := types.InterceptTask{XID: testXIDPrimary, Products: []types.ProductType{types.ProductCC}}
	installSessions(t, s, warrant, sessions)
	refusing(poi, true)
	clock := newDrainClock(s)

	before := runtime.NumGoroutine()
	s.untriggerCC(&smfctx.SMContext{Ref: drainSession0})
	clock.awaitWait(t, 1)
	for i := 1; i < sessions; i++ {
		s.untriggerCC(&smfctx.SMContext{Ref: fmt.Sprintf("session-%d", i)})
	}
	awaitAttempted(t, s, sessions)

	if grown := runtime.NumGoroutine() - before; grown > 3 {
		t.Errorf("releasing %d sessions at a refusing POI added %d goroutines; want one drainer for the POI",
			sessions, grown)
	}
	if n := clock.count(); n != 1 {
		t.Errorf("%d backoff waits started, want 1: one drainer, still in its first wait", n)
	}
	if n := s.triggers.pendingCount(); n != sessions {
		t.Errorf("pending = %d, want %d: a withdrawal handed to the drainer must stay tracked", n, sessions)
	}

	refusing(poi, false)
	close(clock.release)
	awaitWithdrawn(t, s)
}

// A POI that does not answer at all is asked about one withdrawal a round. Each unanswered request
// waits for the requester's deadline, so asking about every withdrawal in turn would make one round
// as long as that deadline times the withdrawals outstanding. The next round starts with the
// withdrawals the last one did not reach, so one that keeps failing does not keep the others from
// being asked.
func TestAPOIThatDoesNotAnswerIsAskedOncePerRound(t *testing.T) {
	const sessions = 5
	poi := newFakePOI(t)
	s := triggerSubsystem(t, poi)
	warrant := types.InterceptTask{XID: testXIDPrimary, Products: []types.ProductType{types.ProductCC}}
	installSessions(t, s, warrant, sessions)
	poi.srv.Close()
	clock := newDrainClock(s)
	// Ends the drainer: with the endpoint gone its next round forgets what it holds. Deleted
	// while the drainer waits, and the close is what orders the two.
	t.Cleanup(func() {
		delete(s.triggers.endpoints, trigNodeA)
		close(clock.release)
		awaitWithdrawn(t, s)
	})

	var pending []withdrawal
	for i := range sessions {
		pending = append(pending, s.triggers.takeForSession(fmt.Sprintf("session-%d", i))...)
	}
	s.withdrawLater(pending)

	clock.awaitWait(t, 1)
	if n := attempted(s); n != 1 {
		t.Errorf("%d withdrawals were attempted in the first round against a POI that does not answer, want 1", n)
	}
	clock.release <- time.Time{}
	clock.awaitWait(t, 2)
	if n := attempted(s); n != 2 {
		t.Errorf("%d withdrawals attempted after two rounds, want 2: the second round asked about the "+
			"one the first had already failed", n)
	}
	if n := s.triggers.pendingCount(); n != sessions {
		t.Errorf("pending = %d, want %d: the withdrawals not attempted stay tracked", n, sessions)
	}
}

// A drainer that has withdrawn everything ends, and a withdrawal handed over after that starts a
// new one and is made at once.
func TestAWithdrawalAfterTheDrainerEndedIsMadeAtOnce(t *testing.T) {
	poi := newFakePOI(t)
	s := triggerSubsystem(t, poi)
	warrant := types.InterceptTask{XID: testXIDPrimary, Products: []types.ProductType{types.ProductCC}}
	installSessions(t, s, warrant, 2)
	clock := newDrainClock(s)

	s.untriggerCC(&smfctx.SMContext{Ref: drainSession0})
	awaitWithdrawn(t, s)
	s.untriggerCC(&smfctx.SMContext{Ref: drainSession1})
	awaitWithdrawn(t, s)

	if n := clock.count(); n != 0 {
		t.Errorf("withdrawals the POI acknowledged waited %d times, want no wait", n)
	}
	if n := poi.countMessages("DeactivateTaskRequest"); n != 2 {
		t.Errorf("sent %d withdrawals, want 2", n)
	}
}

// A withdrawal handed to a drainer while its round is still running is made in the next round at
// once when that round withdrew everything: the backoff is for what is still outstanding, and none
// is.
func TestAWithdrawalHandedOverDuringASuccessfulRoundIsNotDelayed(t *testing.T) {
	poi := newFakePOI(t)
	s := triggerSubsystem(t, poi)
	warrant := types.InterceptTask{XID: testXIDPrimary, Products: []types.ProductType{types.ProductCC}}
	installSessions(t, s, warrant, 2)
	clock := newDrainClock(s)

	// The first withdrawal is held at the POI while the second is handed over.
	held, release := make(chan struct{}), make(chan struct{})
	poi.mu.Lock()
	poi.delayOn = deactivateTaskRequest
	poi.delay = func() {
		close(held)
		<-release
	}
	poi.mu.Unlock()

	s.untriggerCC(&smfctx.SMContext{Ref: drainSession0})
	select {
	case <-held:
	case <-time.After(10 * time.Second):
		t.Fatal("the first withdrawal never reached the POI")
	}
	s.untriggerCC(&smfctx.SMContext{Ref: drainSession1})
	close(release)
	awaitWithdrawn(t, s)

	if n := clock.count(); n != 0 {
		t.Errorf("a withdrawal handed over during a round the POI acknowledged waited %d times, want no wait", n)
	}
	if n := poi.countMessages("DeactivateTaskRequest"); n != 2 {
		t.Errorf("sent %d withdrawals, want 2", n)
	}
}

// A withdrawal handed to a drainer that is waiting out its backoff is made at once, not when the
// wait ends: the backoff belongs to the withdrawal the POI refused, and a warrant withdrawn
// meanwhile at the same POI must not wait behind it while its trigger goes on matching the
// subject's traffic.
func TestAWithdrawalHandedOverDuringTheBackoffIsMadeAtOnce(t *testing.T) {
	poi := newFakePOI(t)
	s := triggerSubsystem(t, poi)
	warrant := types.InterceptTask{XID: testXIDPrimary, Products: []types.ProductType{types.ProductCC}}
	installSessions(t, s, warrant, 2)
	refusing(poi, true)
	clock := newDrainClock(s)

	s.untriggerCC(&smfctx.SMContext{Ref: drainSession0})
	clock.awaitWait(t, 1)
	s.untriggerCC(&smfctx.SMContext{Ref: drainSession1})
	awaitAttempted(t, s, 2)
	if n := clock.count(); n != 1 {
		t.Errorf("%d backoff waits started, want 1: the withdrawal was made inside the first", n)
	}

	refusing(poi, false)
	close(clock.release)
	awaitWithdrawn(t, s)
}

// A withdrawal handed to a drainer while a round the POI refuses is still running is made as soon
// as that round ends, not when the backoff that follows it does: the wake it sent belongs to it,
// and taking it into the round's outstanding withdrawals before the wait would spend that wake on
// nothing and leave it to wait out the backoff, while a withdrawn warrant's trigger goes on
// matching the subject's traffic.
func TestAWithdrawalHandedOverDuringAFailingRoundIsMadeAtOnce(t *testing.T) {
	poi := newFakePOI(t)
	s := triggerSubsystem(t, poi)
	warrant := types.InterceptTask{XID: testXIDPrimary, Products: []types.ProductType{types.ProductCC}}
	installSessions(t, s, warrant, 2)
	refusing(poi, true)
	clock := newDrainClock(s)

	// The first withdrawal is held at the POI while the second is handed over.
	held, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	poi.mu.Lock()
	poi.delayOn = deactivateTaskRequest
	poi.delay = func() {
		once.Do(func() { close(held) })
		<-release
	}
	poi.mu.Unlock()

	s.untriggerCC(&smfctx.SMContext{Ref: drainSession0})
	select {
	case <-held:
	case <-time.After(10 * time.Second):
		t.Fatal("the first withdrawal never reached the POI")
	}
	s.untriggerCC(&smfctx.SMContext{Ref: drainSession1})
	close(release)

	clock.awaitWait(t, 1)
	awaitAttempted(t, s, 2)
	if n := clock.count(); n != 1 {
		t.Errorf("%d backoff waits started, want 1: the withdrawal was made inside the first", n)
	}

	refusing(poi, false)
	close(clock.release)
	awaitWithdrawn(t, s)
}

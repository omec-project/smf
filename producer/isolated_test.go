// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"context"
	_ "embed"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// isolatedTestEnv names, to a process started by runsIsolated, the test it was started to run.
const isolatedTestEnv = "SMF_ISOLATED_TEST"

const (
	// isolatedProcessDeadline bounds a process runsIsolated starts, if even its own -test.timeout does
	// not end it.
	isolatedProcessDeadline = 20 * time.Second
	// isolatedStackMargin is at most how much sooner than that its own -test.timeout fires, so that it fails
	// with every goroutine's stack before it is killed without one.
	isolatedStackMargin = 5 * time.Second
	// isolatedReapMargin is at most what is kept back from this binary's own deadline, to kill the process,
	// collect what it wrote and report it -- before that deadline ends this binary with the process
	// still running.
	isolatedReapMargin = 3 * time.Second
)

// runsIsolated has a test that can hang run in a process of its own, and reports whether the caller
// is that process, which goes on to run the test's body; the test that started it returns.
//
// It is for a test whose regression is a hang nothing inside the test can end: a goroutine stuck
// holding SMLock, which the cleanups then wait on, or a synctest bubble whose goroutines are blocked
// where its fake clock does not advance. In the test binary that would stall every test after it, or
// panic the package. In a process of its own, the test is killed instead: its own -test.timeout fails
// it first, with every goroutine's stack, and a deadline here bounds the process if even that hangs.
// Both are brought forward when this binary's own deadline is nearer (isolatedBudget), so it is never
// this binary that times out with the process left running.
//
// A -trace, -cpuprofile or other profile records this process, not the one the test body runs in. To
// profile the body, run it in this process by naming the test exactly in SMF_ISOLATED_TEST, and keep
// a -timeout, since nothing here then bounds it:
//
//	SMF_ISOLATED_TEST=TestRollbackFailedCreateDoesNotTakeAStaleEstablishmentVerdictForTheAnswer \
//		go test -run '^TestRollbackFailedCreateDoesNotTakeAStaleEstablishmentVerdictForTheAnswer$' \
//		-timeout 30s -cpuprofile cpu.out ./producer/
func runsIsolated(t *testing.T) bool {
	t.Helper()
	if os.Getenv(isolatedTestEnv) == t.Name() {
		return true
	}
	args := []string{
		"-test.run=^" + regexp.QuoteMeta(t.Name()) + "$", "-test.count=1", "-test.v",
		// The processor limit of this run: under -cpu=1,4 the test runs at each, and its process
		// would otherwise run at its default both times.
		"-test.cpu=" + strconv.Itoa(runtime.GOMAXPROCS(0)),
	}
	// Under -cover, a test binary writes its counters to its coverage directory on exit, and merges
	// every file there into the profile -- reading them all, whether or not it writes one. The process
	// is given a directory of its own, so that it reads only its own, and what it wrote is moved into
	// this binary's afterwards: the code only an isolated test covers is in the profile with the rest.
	// shareCoverDir makes sure this binary has a directory to move it to.
	coverDir := ""
	if dir := flag.Lookup("test.gocoverdir"); dir != nil && dir.Value.String() != "" {
		coverDir = dir.Value.String()
	}
	var ownCoverDir string
	if coverDir != "" {
		ownCoverDir = t.TempDir()
		args = append(args, "-test.gocoverdir="+ownCoverDir)
	}
	out, deadline, killed, err := runThisBinary(t, args, isolatedTestEnv+"="+t.Name())
	if ownCoverDir != "" {
		if moveErr := moveCoverFiles(ownCoverDir, coverDir); moveErr != nil {
			t.Errorf("collecting the coverage of the test's process: %v", moveErr)
		}
	}
	switch {
	case killed:
		t.Fatalf("the test's process was killed after %v, so the test is taken to be stuck:\n%s", deadline, isolatedOutput(out))
	case err != nil:
		t.Fatalf("the test failed in its own process: %v\n%s", err, isolatedOutput(out))
	case strings.Contains(string(out), "--- SKIP: "+t.Name()+" "):
		// Skipped there, it is skipped here, for the reason it gave.
		t.Skipf("skipped in its own process:\n%s", isolatedOutput(out))
	case !strings.Contains(string(out), "--- PASS: "+t.Name()+" "):
		// A process that ran no test exits as cleanly as one that passed or skipped it.
		t.Fatalf("the test's process did not run it:\n%s", isolatedOutput(out))
	}
	// What the test logged, shown with this test as it would have been had it run here.
	if testing.Verbose() {
		if logged := isolatedOutput(out); logged != "" {
			t.Logf("output of the test's process:\n%s", logged)
		}
	}
	return false
}

// runThisBinary runs this test binary again, with args and with env added to its environment, and
// returns what it wrote, the deadline it was run under, whether it was killed at that deadline, and
// how it exited. The process is bounded as isolatedBudget gives: its own -test.timeout fails it first,
// with every goroutine's stack, and the deadline kills it if even that hangs -- both brought forward
// when this binary's own deadline is nearer, so it is never this binary that times out with the
// process left running.
func runThisBinary(t *testing.T, args []string, env ...string) (out []byte, deadline time.Duration, killed bool, err error) {
	t.Helper()
	// One reading of the clock, for both the time left and the process's deadline: measured from a
	// later one, the deadline would move past the margin kept before this binary's own.
	now := time.Now()
	left, bounded := time.Duration(0), false
	if end, ok := t.Deadline(); ok {
		left, bounded = end.Sub(now), true
	}
	deadline, timeout := isolatedBudget(left, bounded)
	// The binary itself, not os.Args[0]: started by a bare name, that is not a path exec resolves.
	self, err := os.Executable()
	if err != nil {
		t.Fatalf("finding the test binary to run the test in: %v", err)
	}
	// The process's own timeout counts from when it starts, so what has gone since the clock was read
	// is taken off it, as the deadline below already counts from that reading.
	timeout -= time.Since(now)
	if timeout <= 0 {
		t.Fatalf("too little of the test binary's -test.timeout is left to run the test in a process of its own: %v", left)
	}

	ctx, cancel := context.WithDeadline(t.Context(), now.Add(deadline))
	defer cancel()
	cmd := exec.CommandContext(ctx, self, append(args, "-test.timeout="+timeout.String())...)
	// Under -race the process would otherwise sleep a second on exit, for late reports; the cleanups
	// have drained the test's goroutines by then, and the second is most of what the process costs.
	cmd.Env = append(os.Environ(), append(env,
		"GORACE="+strings.TrimSpace(os.Getenv("GORACE")+" atexit_sleep_ms=0"))...)
	cmd.WaitDelay = time.Second
	out, err = cmd.CombinedOutput()
	// Read now: what the caller does next takes time of its own, and a process that passed just
	// before the deadline is not one that was killed at it.
	return out, deadline, err != nil && ctx.Err() != nil, err
}

// isolatedOutput is what a process runsIsolated started wrote, without the lines that frame its
// run: the start and result of its test, and its overall verdict and coverage. This test reports its
// own start and result; repeated inside its log, they would read as a second run of it.
func isolatedOutput(out []byte) string {
	var kept []string
	for line := range strings.SplitSeq(strings.TrimRight(string(out), "\n"), "\n") {
		trimmed := strings.TrimLeft(line, " \t")
		switch {
		case strings.HasPrefix(trimmed, "=== "), strings.HasPrefix(trimmed, "--- "),
			trimmed == "PASS", trimmed == "FAIL", strings.HasPrefix(trimmed, "coverage: "):
			continue
		}
		kept = append(kept, line)
	}
	return strings.Join(kept, "\n")
}

// isolatedBudget gives the deadline for a process runsIsolated starts and the -test.timeout it is
// given, from how long this binary has left before its own deadline (left, when bounded). Each is at
// most its fixed bound, and with a nearer deadline the margins kept behind them shrink with the time
// left -- to a quarter of it each -- so a short -test.timeout still runs a test that returns at once,
// in what is actually available.
func isolatedBudget(left time.Duration, bounded bool) (deadline, timeout time.Duration) {
	deadline = isolatedProcessDeadline
	if bounded {
		deadline = min(deadline, left-min(isolatedReapMargin, left/4))
	}
	return deadline, deadline - min(isolatedStackMargin, deadline/4)
}

// moveCoverFiles moves the coverage files a process wrote into the directory this binary merges.
// Their names are unique to the process, but for the metadata file, which names the build and so is
// the same for every process of this binary.
func moveCoverFiles(from, to string) error {
	entries, err := os.ReadDir(from)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		src, dst := filepath.Join(from, entry.Name()), filepath.Join(to, entry.Name())
		if os.Rename(src, dst) == nil {
			continue
		}
		// Across filesystems a rename fails; copy it instead.
		data, err := os.ReadFile(src)
		if err != nil {
			return err
		}
		if err := os.WriteFile(dst, data, 0o600); err != nil {
			return err
		}
	}
	return nil
}

// shareCoverDir gives a coverage run that was given no coverage directory one, so that runsIsolated
// has one to move the counters of the processes it starts into. go test always passes one; a binary
// built with -cover and run with only -test.coverprofile is given none, and would merge its counters
// through a directory of its own runsIsolated does not know, leaving out what only they covered.
//
// Called from TestMain before m.Run; the function it returns removes the directory, and is called
// once m.Run has returned, by which time the profile has been written.
func shareCoverDir() (remove func()) {
	flag.Parse()
	dir := flag.Lookup("test.gocoverdir")
	if testing.CoverMode() == "" || dir == nil || dir.Value.String() != "" {
		return func() {}
	}
	shared, err := os.MkdirTemp("", "smf-producer-cover")
	if err != nil {
		fmt.Fprintf(os.Stderr, "creating a coverage directory to share with isolated tests: %v\n", err)
		return func() {}
	}
	if err := dir.Value.Set(shared); err != nil {
		fmt.Fprintf(os.Stderr, "setting the coverage directory to share with isolated tests: %v\n", err)
	}
	return func() { _ = os.RemoveAll(shared) }
}

func TestIsolatedBudgetFitsTheTimeLeft(t *testing.T) {
	for _, tc := range []struct {
		name              string
		left              time.Duration
		bounded           bool
		deadline, timeout time.Duration
	}{
		{"no deadline of its own", 0, false, 20 * time.Second, 15 * time.Second},
		{"plenty of time left", 10 * time.Minute, true, 20 * time.Second, 15 * time.Second},
		{"just enough for the fixed margins", 23 * time.Second, true, 20 * time.Second, 15 * time.Second},
		{"a short -test.timeout", 5 * time.Second, true, 3750 * time.Millisecond, 3750*time.Millisecond - 3750*time.Millisecond/4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deadline, timeout := isolatedBudget(tc.left, tc.bounded)
			if deadline != tc.deadline || timeout != tc.timeout {
				t.Errorf("isolatedBudget(%v, %v) = %v, %v; want %v, %v", tc.left, tc.bounded, deadline, timeout, tc.deadline, tc.timeout)
			}
			if tc.bounded && deadline >= tc.left {
				t.Errorf("the process's deadline %v leaves nothing of the %v left to collect it", deadline, tc.left)
			}
			if timeout >= deadline {
				t.Errorf("the process's own timeout %v is not before its deadline %v", timeout, deadline)
			}
		})
	}

	// With the binary's own deadline passed, there is no time to give a process: runsIsolated fails
	// the test rather than start one with a timeout that is none.
	if _, timeout := isolatedBudget(-time.Second, true); timeout > 0 {
		t.Errorf("a process would be given %v after the binary's own deadline had passed", timeout)
	}
}

// pfcpHandlingSource is the source the timeout branch TestAnIsolatedTestsCoverageReachesTheProfile
// looks for is in. Built into the binary, so that it is found wherever the binary is run from.
//
//go:embed sm_pfcp_handling.go
var pfcpHandlingSource string

// What only an isolated test runs is in the profile of the run that started it: the timeout branch of
// awaitPfcpReleaseVerdict is run by TestTheRollbacksBoundWakesAWaitNoVerdictComesTo alone, and only in
// the process it starts. Checked both as go test runs a binary, given a coverage directory, and as a
// binary run by hand with only -test.coverprofile, for which shareCoverDir makes one. A binary built
// without -cover records nothing to check, and one whose -coverpkg leaves this package out records
// nothing of the branch; both skip.
func TestAnIsolatedTestsCoverageReachesTheProfile(t *testing.T) {
	if testing.CoverMode() == "" {
		t.Skip("not built with -cover")
	}
	if os.Getenv(isolatedTestEnv) != "" {
		t.Skip("run within an isolated test's own process")
	}
	branch := 0
	for i, line := range strings.Split(pfcpHandlingSource, "\n") {
		if strings.Contains(line, `"no verdict on the pfcp session release"`) {
			branch = i + 1
		}
	}
	if branch == 0 {
		t.Fatal("the timeout branch of awaitPfcpReleaseVerdict was not found in sm_pfcp_handling.go")
	}

	for _, tc := range []struct {
		name     string
		coverDir bool
	}{
		{"as go test runs the binary", true},
		{"as the binary run by hand", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			profile := filepath.Join(t.TempDir(), "cover.out")
			args := []string{
				"-test.run=^TestTheRollbacksBoundWakesAWaitNoVerdictComesTo$", "-test.count=1",
				"-test.coverprofile=" + profile,
			}
			if tc.coverDir {
				args = append(args, "-test.gocoverdir="+t.TempDir())
			}
			out, deadline, killed, err := runThisBinary(t, args)
			switch {
			case killed:
				t.Fatalf("the run of the isolated test was killed after %v:\n%s", deadline, out)
			case err != nil:
				t.Fatalf("running the isolated test: %v\n%s", err, out)
			}
			switch instrumented, covered := coveredIn(t, profile, "producer/sm_pfcp_handling.go", branch); {
			case !instrumented:
				t.Skipf("the profile records no block of sm_pfcp_handling.go:%d; -coverpkg leaves it out", branch)
			case !covered:
				t.Errorf("the profile does not cover sm_pfcp_handling.go:%d, which only the isolated test's own process runs", branch)
			}
		})
	}
}

// coveredIn reports whether a coverage profile has a block spanning the given line of the file,
// named by the end of its path, and whether that block was run. A profile with no block at all is
// not one that left the file out, but one that recorded nothing; that fails the test.
func coveredIn(t *testing.T, profile, file string, line int) (instrumented, covered bool) {
	t.Helper()
	data, err := os.ReadFile(profile)
	if err != nil {
		t.Fatalf("reading the profile: %v", err)
	}
	blocks := 0
	// After a "mode:" line, blocks read: <path>:<startLine>.<col>,<endLine>.<col> <statements> <count>
	for entry := range strings.SplitSeq(string(data), "\n") {
		block, counts, ok := strings.Cut(entry, " ")
		if !ok || strings.HasPrefix(entry, "mode:") {
			continue
		}
		path, span, ok := strings.Cut(block, ":")
		if !ok {
			continue
		}
		var start, startCol, end, endCol, statements, runs int
		if _, err := fmt.Sscanf(span+" "+counts, "%d.%d,%d.%d %d %d", &start, &startCol, &end, &endCol, &statements, &runs); err != nil {
			continue
		}
		blocks++
		if strings.HasSuffix(path, "/"+file) && start <= line && line <= end {
			instrumented = true
			covered = covered || runs > 0
		}
	}
	if blocks == 0 {
		t.Fatalf("the profile records no block of any package:\n%s", data)
	}
	return instrumented, covered
}

// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"context"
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
	// isolatedStackMargin is how much sooner than that its own -test.timeout fires, so that it fails
	// with every goroutine's stack before it is killed without one.
	isolatedStackMargin = 5 * time.Second
	// isolatedReapMargin is what is kept back from this binary's own deadline, to kill the process,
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
// Both are brought forward when this binary's own deadline is nearer, so it is never this binary that
// times out with the process left running.
func runsIsolated(t *testing.T) bool {
	t.Helper()
	if os.Getenv(isolatedTestEnv) == t.Name() {
		return true
	}
	deadline := isolatedProcessDeadline
	if end, ok := t.Deadline(); ok {
		if left := time.Until(end) - isolatedReapMargin; left < deadline {
			deadline = left
		}
	}
	timeout := deadline - isolatedStackMargin
	if timeout <= 0 {
		t.Fatalf("too little of the test binary's -test.timeout is left to run the test in a process of its own: %v", deadline+isolatedReapMargin)
	}
	// The binary itself, not os.Args[0]: started by a bare name, that is not a path exec resolves.
	self, err := os.Executable()
	if err != nil {
		t.Fatalf("finding the test binary to run the test in: %v", err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), deadline)
	defer cancel()
	args := []string{
		"-test.run=^" + regexp.QuoteMeta(t.Name()) + "$", "-test.count=1", "-test.v",
		"-test.timeout=" + timeout.String(),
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
	cmd := exec.CommandContext(ctx, self, args...)
	// Under -race the process would otherwise sleep a second on exit, for late reports; the cleanups
	// have drained the test's goroutines by then, and the second is most of what the process costs.
	cmd.Env = append(os.Environ(), isolatedTestEnv+"="+t.Name(),
		"GORACE="+strings.TrimSpace(os.Getenv("GORACE")+" atexit_sleep_ms=0"))
	cmd.WaitDelay = time.Second
	out, err := cmd.CombinedOutput()
	if ownCoverDir != "" {
		if moveErr := moveCoverFiles(ownCoverDir, coverDir); moveErr != nil {
			t.Errorf("collecting the coverage of the test's process: %v", moveErr)
		}
	}
	switch {
	case ctx.Err() != nil:
		t.Fatalf("the test's process was killed after %v, so the test is taken to be stuck:\n%s", deadline, out)
	case err != nil:
		t.Fatalf("the test failed in its own process: %v\n%s", err, out)
	case !strings.Contains(string(out), "--- PASS: "+t.Name()+" "):
		// A process that ran no test exits as cleanly as one that passed it.
		t.Fatalf("the test's process did not run it:\n%s", out)
	}
	return false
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

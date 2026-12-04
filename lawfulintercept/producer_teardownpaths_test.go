// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package lawfulintercept_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

// TestEveryTeardownPathReportsAndUntasks pins the call sites, which is what the existing coverage
// cannot do.
//
// `reportAndUntask` exists so that a session ending is reported to the agency and its content
// trigger withdrawn from the UPF, on *every* path that ends one. The only test of it calls it
// directly — so it passes whether the function is reached from five paths, from one, or from none,
// which is exactly how a missing call site survives. Two of the five had a behavioural test; the
// other three had nothing at all.
//
// A path that tears a session down while leaving the interception state that session created is
// the shape `li-content-interception` forbids outright: the trigger stays installed at a UPF for a
// session that no longer exists, and the agency is never told the session ended.
//
// This is a source-level assertion because the alternative is an integration fixture per path for a
// property that is really about placement. It fails when a call site is removed, and it fails when
// a teardown path is renamed — at which point the person renaming it decides whether the
// obligation moved with it.
func TestEveryTeardownPathReportsAndUntasks(t *testing.T) {
	const pduSession = "pdu_session.go"

	for _, tt := range []struct {
		file string
		fn   string
		why  string
	}{
		{
			pduSession, "HandlePduSessionContextReplacement",
			"a session replaced by a new one for the same subscriber ends without ever being released",
		},
		{
			pduSession, "ReleaseRestoredSession",
			"a session read back from the datastore ends when its PDU session ID is established again",
		},
		{
			"restoration.go", "markReleasedAndBuild",
			"a restoration releases the sessions a restarted UPF would not take back, and those read back from the datastore",
		},
		{
			pduSession, "HandlePDUSessionSMContextUpdate",
			"an update that deletes the session is a teardown the release handler never sees",
		},
		{
			pduSession, "HandlePDUSessionSMContextRelease",
			"the ordinary release, over the service-based interface",
		},
		{
			pduSession, "HandlePFCPResponse",
			"the N4-timeout release, where the user plane never answered",
		},
		{
			"status_5gsm.go", "releaseSessionLocallyLocked",
			"every local release: a 5GSM STATUS saying the UE has no such session, T3592's last expiry, and the " +
				"UE's Release Complete after a Release Command that answered a failed modification, which no release reported",
		},
		{
			"t3592.go", "abortReleaseIfCurrent",
			"T3592's last expiry for a session replaced meanwhile, which is dropped without a local release",
		},
		{
			"n1n2_data_handler.go", "HandleUpdateN2Msg",
			"a duplicate PDU session identifier tears the earlier session down",
		},
	} {
		t.Run(tt.fn, func(t *testing.T) {
			fset := token.NewFileSet()

			parsed, err := parser.ParseFile(fset, "../producer/"+tt.file, nil, parser.ParseComments)
			if err != nil {
				t.Fatalf("parsing %s: %v", tt.file, err)
			}

			var target *ast.FuncDecl

			for _, decl := range parsed.Decls {
				if fd, isFunc := decl.(*ast.FuncDecl); isFunc && fd.Name != nil && fd.Name.Name == tt.fn {
					target = fd
					break
				}
			}

			if target == nil {
				t.Fatalf("no %s in %s. If this teardown path was renamed, move this guard with it "+
					"rather than deleting it: the obligation is that every path ending a session "+
					"reports it and withdraws its content trigger (%s)", tt.fn, tt.file, tt.why)
			}

			var found bool

			ast.Inspect(target, func(n ast.Node) bool {
				call, isCall := n.(*ast.CallExpr)
				if !isCall {
					return true
				}

				if ident, isIdent := call.Fun.(*ast.Ident); isIdent && ident.Name == "reportAndUntask" {
					found = true
				}

				return true
			})

			if !found {
				t.Errorf("%s does not call reportAndUntask — %s. The session ends with its content "+
					"trigger still installed at the UPF and the agency never told it ended, and "+
					"nothing in this element can notice: from here the teardown looks complete.",
					tt.fn, tt.why)
			}
		})
	}
}

// TestEveryEstablishmentRejectIsReported: a PDU session establishment reject built anywhere
// but rejectEstablishment reaches the UE without the unsuccessful-procedure record a tasked
// subscriber's refused establishment owes the agency, and nothing else would notice.
func TestEveryEstablishmentRejectIsReported(t *testing.T) {
	fset := token.NewFileSet()

	entries, err := os.ReadDir("../producer")
	if err != nil {
		t.Fatalf("reading the producer package: %v", err)
	}

	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}

		file, parseErr := parser.ParseFile(fset, "../producer/"+entry.Name(), nil, 0)
		if parseErr != nil {
			t.Fatalf("parsing %s: %v", entry.Name(), parseErr)
		}

		for _, decl := range file.Decls {
			fd, isFunc := decl.(*ast.FuncDecl)
			if !isFunc || fd.Body == nil || fd.Name.Name == "rejectEstablishment" {
				continue
			}

			ast.Inspect(fd.Body, func(n ast.Node) bool {
				call, isCall := n.(*ast.CallExpr)
				if !isCall {
					return true
				}
				if sel, isSel := call.Fun.(*ast.SelectorExpr); isSel &&
					sel.Sel.Name == "GeneratePDUSessionEstablishmentReject" {
					t.Errorf("%s: %s builds an establishment reject directly; use "+
						"rejectEstablishment, which also reports it", fset.Position(call.Pos()), fd.Name.Name)
				}

				return true
			})
		}
	}
}

// TestNoUnlistedPathEndsASessionWithoutWithdrawing finds the teardown paths rather than listing them:
// every function in the producer package that removes a session's context or releases its user plane
// must withdraw what interception the session holds, directly (reportAndUntask, liUntriggerCC) or
// through releaseSessionLocallyLocked, which does both. TestEveryTeardownPathReportsAndUntasks pins
// the paths known when it was written; this catches the one an upstream change adds later, which
// that list cannot name.
func TestNoUnlistedPathEndsASessionWithoutWithdrawing(t *testing.T) {
	ends := map[string]bool{
		"RemoveSMContext": true, "RemoveSMContextLocked": true, "releaseTunnel": true, "releaseTunnelBounded": true,
	}
	withdraws := map[string]bool{"reportAndUntask": true, "liUntriggerCC": true, "releaseSessionLocallyLocked": true}
	// Helpers that release the user plane on behalf of a caller, which withdraws before calling them.
	helpers := map[string]string{
		"releaseTunnelBounded":      "releases the tunnel for callers that have withdrawn already",
		"SendPfcpSessionReleaseReq": "releases the tunnel for callers that have withdrawn already",
	}

	entries, err := os.ReadDir("../producer")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), "../producer/"+name, nil, 0)
		if err != nil {
			t.Fatalf("parsing %s: %v", name, err)
		}
		for _, decl := range parsed.Decls {
			fd, isFunc := decl.(*ast.FuncDecl)
			if !isFunc || fd.Body == nil {
				continue
			}
			ending, withdrawn := "", false
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				call, isCall := n.(*ast.CallExpr)
				if !isCall {
					return true
				}
				var callee string
				switch fn := call.Fun.(type) {
				case *ast.Ident:
					callee = fn.Name
				case *ast.SelectorExpr:
					callee = fn.Sel.Name
				}
				if ends[callee] && ending == "" {
					ending = callee
				}
				withdrawn = withdrawn || withdraws[callee]
				return true
			})
			if ending == "" || withdrawn {
				continue
			}
			if _, isHelper := helpers[fd.Name.Name]; isHelper {
				continue
			}
			t.Errorf("%s in %s calls %s without withdrawing the session's interception (reportAndUntask, "+
				"liUntriggerCC or releaseSessionLocallyLocked): its content trigger would stay installed at the UPF",
				fd.Name.Name, name, ending)
		}
	}
}

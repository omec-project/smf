// SPDX-FileCopyrightText: 2021 Open Networking Foundation <info@opennetworking.org>
// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"fmt"
	"strings"
	"time"
)

type PFCPSessionResponseStatus int

const (
	SessionUpdateSuccess PFCPSessionResponseStatus = iota
	SessionUpdateFailed
	SessionReleaseSuccess
	SessionReleaseFailed
	SessionUpdateTimeout
	SessionReleaseTimeout
	SessionEstablishSuccess
	SessionEstablishFailed
	SessionEstablishTimeout
	// SessionUpdateNotSent is a modification whose request never reached the user plane: its first
	// datagram could not be written.
	SessionUpdateNotSent
)

type PFCPSessionContext struct {
	PDRs      map[uint16]*PDR
	NodeID    NodeID
	LocalSEID uint64
	// RemoteSEID is zero until the node acknowledges the session, and is set back to zero by
	// restoration to make the next send an establishment rather than a modification. Those two
	// cases look identical here, so ClearedByRestoration tells them apart.
	RemoteSEID uint64
	// ClearedByRestoration records that the zero above was written deliberately, by a restoration
	// of a session this node once held -- not that the node has never acknowledged the session.
	ClearedByRestoration bool
	// AcknowledgedAtRecovery is the node's recovery timestamp as this element held it when the
	// node acknowledged the session, which identifies the incarnation that holds it. A node
	// refuses an establishment until it is associated, and association is where the held
	// timestamp is replaced, so a session a restarted node accepted carries the new one. Zero when
	// unknown -- a session restored from a document stored before it was kept -- which restoration
	// treats as lost.
	AcknowledgedAtRecovery time.Time
	// Reissued counts the restorations that may have sent this node a request built from the session's
	// rules: an establishment if it is the node restored, a modification carrying the rules not yet
	// sent to it if it is another node of an activated data path (countRulesSentAgain). A modification
	// or revert the user plane did not take is undone on a node -- the rules it added taken back, the
	// ones it changed put back -- only if this has not moved since the build: a restoration's request
	// in the window, while the lock was released for the exchange, may have carried them. Read and
	// written under SMLock.
	Reissued uint64
}

func (pfcpSessionContext *PFCPSessionContext) String() string {
	var str strings.Builder
	for pdrID, pdr := range pfcpSessionContext.PDRs {
		fmt.Fprintln(&str, "PDR ID:", pdrID)
		fmt.Fprintf(&str, "%+v\n", pdr)
	}

	fmt.Fprintln(&str, "Node ID:", pfcpSessionContext.NodeID.ResolveNodeIdToIp().String())
	fmt.Fprintln(&str, "LocalSEID:", pfcpSessionContext.LocalSEID)
	fmt.Fprintln(&str, "RemoteSEID:", pfcpSessionContext.RemoteSEID)

	return str.String()
}

func (pfcpSessionResponseStatus PFCPSessionResponseStatus) String() string {
	switch pfcpSessionResponseStatus {
	case SessionUpdateSuccess:
		return "SessionUpdateSuccess"
	case SessionUpdateFailed:
		return "SessionUpdateFailed"
	case SessionReleaseSuccess:
		return "SessionReleaseSuccess"
	case SessionReleaseFailed:
		return "SessionReleaseFailed"
	case SessionUpdateTimeout:
		return "SessionUpdateTimeout"
	case SessionReleaseTimeout:
		return "SessionReleaseTimeout"
	case SessionUpdateNotSent:
		return "SessionUpdateNotSent"
	default:
		return "Unknown PFCP Session Response Status"
	}
}

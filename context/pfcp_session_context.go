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
}

// PendingWithdrawal is rules that UPF was sent and is to remove. Their identifiers stay allocated until it
// has: given to another rule of the session, they would name both.
//
// It is stored with the session: a UPF that retains its sessions when a restarted SMF associates with it
// again still holds the rules (TS 29.244 clause 6.2.6.2.2).
type PendingWithdrawal struct {
	// UPF is nil in a record read back from the datastore until HeldBy finds it by NodeID.
	UPF    *UPF   `json:"-"`
	NodeID NodeID `json:"nodeID"`
	PDRs   []*PDR `json:"pdrs"`
	FARs   []*FAR `json:"fars"`
	QERs   []*QER `json:"qers"`

	// Unasked is true until the UPF has first been asked, or found unreachable. No modification of the
	// session starts before then. Attempts is how many requests have been sent, and RetryWaiting is true
	// while a timer is to queue the next. None is stored: no timer survives a restart, which starts the
	// attempts afresh, and GetSMContext sets Unasked again as it has the withdrawal resumed.
	Unasked      bool `json:"-"`
	Attempts     int  `json:"-"`
	RetryWaiting bool `json:"-"`
}

// HeldBy returns the UPF that holds the rules, or nil if this SMF does not know it.
func (withdrawal *PendingWithdrawal) HeldBy() *UPF {
	if withdrawal.UPF == nil {
		withdrawal.UPF = RetrieveUPFNodeByNodeID(withdrawal.NodeID)
	}
	return withdrawal.UPF
}

// ReturnIdentifiers returns the identifiers of the withdrawn rules to their UPF's pools, once the UPF no
// longer holds them. Those of a record read back from the datastore are not in the pools of this process,
// which leave them alone.
func (withdrawal *PendingWithdrawal) ReturnIdentifiers() {
	if withdrawal.UPF == nil {
		return
	}
	for _, pdr := range withdrawal.PDRs {
		withdrawal.UPF.RemovePDR(pdr)
	}
	for _, far := range withdrawal.FARs {
		withdrawal.UPF.RemoveFAR(far)
	}
	for _, qer := range withdrawal.QERs {
		withdrawal.UPF.RemoveQER(qer)
	}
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

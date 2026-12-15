// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0

// ProtocolConfigurationOptions
package context

type ProtocolConfigurationOptions struct {
	DNSIPv4Request     bool
	DNSIPv6Request     bool
	IPv4LinkMTURequest bool
	PCSCFIPv4Request   bool
	// PCSCFReSelectionSupport records that the UE indicated "P-CSCF Re-selection support"
	// (container 0012H, TS 24.008 clause 10.5.6.3), so that on P-CSCF restoration the SMF can
	// send it new P-CSCF addresses in a PDU SESSION MODIFICATION COMMAND rather than release the
	// PDU session (TS 24.501 clause 6.3.2.2).
	PCSCFReSelectionSupport bool
}

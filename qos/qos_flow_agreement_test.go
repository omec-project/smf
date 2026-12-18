// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package qos

import (
	"bytes"
	"testing"

	"github.com/omec-project/openapi/v2/models"
)

// The two halves of one modification have to name the same flow. The NGAP release list resolves a
// withdrawn flow from committed QoS data; the NAS descriptions read the map key and parsed it as a
// number, so with this core's own names -- "QosData7" for the flow whose id is 7 -- the UE was
// told nothing while the radio was asked to release the bearer. The UE then keeps a flow
// description for a bearer that is gone.
func TestAWithdrawnFlowNamedByAReferenceIsAlsoWithdrawnFromTheUe(t *testing.T) {
	committed := map[string]*models.QosData{"QosData7": {QosId: "7"}}

	// A decision withdraws it: an entry with nothing in it, under the same key.
	update := GetQosFlowDescUpdate(map[string]*models.QosData{"QosData7": {}}, committed)
	if update == nil {
		t.Fatal("no update produced for a decision that withdraws a flow")
	}

	descriptions := BuildAuthorizedQosFlowDescriptions(&PolicyUpdate{QosFlowUpdate: update})
	if len(descriptions.Content) == 0 {
		t.Fatal("the UE is told nothing about a flow the radio is asked to release")
	}

	if qfi := descriptions.Content[0]; qfi != 7 {
		t.Errorf("the UE is told to drop QFI %d, want 7", qfi)
	}
}

// And an identifier that cannot be one reaches neither end. Narrowing to uint8 before the range
// check made 257 into flow 1, so the UE was told to create a flow belonging to nothing.
func TestAnIdentifierThatCannotBeAFlowReachesTheUeAsNothing(t *testing.T) {
	update := GetQosFlowDescUpdate(
		map[string]*models.QosData{"QosData257": {QosId: "257"}},
		map[string]*models.QosData{},
	)
	if update == nil {
		t.Fatal("no update produced")
	}

	descriptions := BuildAuthorizedQosFlowDescriptions(&PolicyUpdate{QosFlowUpdate: update})
	if len(descriptions.Content) != 0 {
		t.Errorf("the UE was given QFI %d for an identifier that cannot be one", descriptions.Content[0])
	}
}

// The operation codes are the ones of TS 24.501 table 9.11.4.12.1. Delete and modify were swapped, so
// the UE was told to modify, with no parameters, each flow that ended, and to delete each one whose
// rates changed.
func TestQosFlowDescriptionOperationCodes(t *testing.T) {
	committed := map[string]*models.QosData{"3": {QosId: "3"}}
	committed["3"].SetVar5qi(1)
	changed := &models.QosData{QosId: "3"}
	changed.SetVar5qi(2)

	for name, tc := range map[string]struct {
		decided, committed map[string]*models.QosData
		want               []byte
	}{
		"create": {committed, nil, []byte{0x03, 0x20, 0x41, 0x01, 0x01, 0x01}},
		"delete": {map[string]*models.QosData{"3": nil}, committed, []byte{0x03, 0x40, 0x00}},
		"modify": {map[string]*models.QosData{"3": changed}, committed, []byte{0x03, 0x60, 0x01, 0x01, 0x01, 0x02}},
	} {
		t.Run(name, func(t *testing.T) {
			update := GetQosFlowDescUpdate(tc.decided, tc.committed)
			got := BuildAuthorizedQosFlowDescriptions(&PolicyUpdate{QosFlowUpdate: update}).Content
			if !bytes.Equal(got, tc.want) {
				t.Errorf("QoS flow description %x, want %x", got, tc.want)
			}
		})
	}
}

// A deleted QoS rule is sent without the default QoS rule indication (TS 24.501 table 9.11.4.13.1):
// deleting the default QoS rule is an error the UE answers by releasing the PDU session.
func TestADeletedQosRuleIsNotMarkedAsTheDefaultOne(t *testing.T) {
	rule := BuildDeleteQosRuleFromPccRule("3")
	if rule == nil {
		t.Fatal("no QoS rule built for the deletion")
	}
	got, err := rule.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if want := []byte{0x03, 0x00, 0x01, 0x40}; !bytes.Equal(got, want) {
		t.Errorf("QoS rule %x, want %x", got, want)
	}
}

// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package qos

import (
	"reflect"

	"github.com/omec-project/openapi/v2/models"
)

// A PCF that modifies a PCC rule, a session rule or a policy decision data instance (QoS data,
// traffic control data, charging data) need only send the attributes it changes: "Previously
// supplied attribute(s) not supplied in the modified PCC rule instance shall remain valid" (TS 29.512
// clause 4.2.6.2.1, and NOTE 3 there for the policy decision data; TS 29.512 clause 4.2.6.3.1 for
// session rules). Within an attribute that is itself an object the same holds: the PCF modifies
// the authorized default QoS by sending the attributes of it that change (TS 29.512 clause
// 4.2.6.3.3), and a redirection left out of a RedirectInformation keeps its previous value (TS
// 29.512 clause 5.6.2.13). An attribute that may be removed is nullable, and null removes it (TS
// 29.501 clause 5.3.8.2).
//
// So an entry of a decision is not what the session will have; it is a change to what it has. Read
// as the whole entry, a modification of one rate compared as a change to every attribute it left
// out, and committed in place of the entry it modified dropped them all -- a QoS flow that lost its
// 5QI and ARP, a session rule that lost its authorized default QoS.

// completeDecision is decision with every entry that modifies one the session has completed by it
// (mergeAttributes): the entry the session will have. Entries the session does not have and
// deletions are as they are. The decision is not modified, and the entries of committed are not
// written through. With no decision it is none, and the update changes nothing: TS 29.512 clause
// 5.6.2.5 makes smPolicyDecision mandatory in an SmPolicyNotification, but the OpenAPI definition
// does not require it, so a notification without one is decoded.
func completeDecision(decision *models.SmPolicyDecision, committed *SmCtxtPolicyData) *models.SmPolicyDecision {
	if decision == nil {
		return nil
	}

	completed := *decision
	if decision.HasPccRules() {
		completed.SetPccRules(completeEntries(decision.GetPccRules(), committed.SmCtxtPccRules.PccRules,
			(*models.PccRule).GetPccRuleId))
	}
	if decision.HasQosDecs() {
		completed.SetQosDecs(completeEntries(decision.GetQosDecs(), committed.SmCtxtQosData.QosData,
			(*models.QosData).GetQosId))
	}
	if decision.HasTraffContDecs() {
		completed.SetTraffContDecs(completeEntries(decision.GetTraffContDecs(),
			committed.SmCtxtTCData.TrafficControlData, (*models.TrafficControlData).GetTcId))
	}
	if decision.HasSessRules() {
		completed.SetSessRules(completeEntries(decision.GetSessRules(),
			committed.SmCtxtSessionRules.SessionRules, (*models.SessionRule).GetSessRuleId))
	}
	if decision.HasChgDecs() {
		completed.SetChgDecs(completeEntries(decision.GetChgDecs(),
			committed.SmCtxtChargingData.ChargingData, (*models.ChargingData).GetChgId))
	}
	// Condition data is left as it is: the session keeps none yet (GetConditionDataUpdate).
	// TODO: complete it too once the session keeps it. A modification of a condition data instance
	// can supply only the attributes it changes (TS 29.512 clause 4.2.6.2.1, NOTE 3).

	return &completed
}

// completeEntries is decided with each entry completed by the committed entry of the same name.
func completeEntries[T any](decided, committed map[string]*T, id func(*T) string) map[string]*T {
	out := make(map[string]*T, len(decided))
	for name, entry := range decided {
		out[name] = completeEntry(entry, committed[name], id)
	}

	return out
}

// completeEntry is entry, a decision's entry, as it modifies base, the entry it replaces. A
// deletion (no entry, or one with no identifier) and an entry with nothing to modify are returned
// as they are.
func completeEntry[T any](entry, base *T, id func(*T) string) *T {
	if entry == nil || base == nil || id(entry) == "" {
		return entry
	}

	return mergeAttributes(base, entry)
}

// mergeAttributes returns base with the attributes modification supplies in place of its own, as
// a new entry. An attribute modification leaves out keeps the value in base:
//   - a pointer, slice or map that is nil is left out;
//   - a nullable wrapper that is not set is left out, and one set to null removes the attribute;
//   - a mandatory scalar at its zero value is left out (a mandatory attribute is never sent empty);
//   - an object is merged the same way, attribute by attribute;
//   - an array, like any other value, is replaced whole.
//
// Neither base nor modification is modified, and the result shares only what neither is written
// through: values the merge takes unchanged from one or the other.
func mergeAttributes[T any](base, modification *T) *T {
	merged := new(T)
	*merged = *base
	mergeInto(reflect.ValueOf(merged).Elem(), reflect.ValueOf(modification).Elem())

	return merged
}

// nullable is the generated wrapper of an attribute that may be null.
type nullable interface{ IsSet() bool }

var (
	nullableType = reflect.TypeFor[nullable]()
	// modelsPath is the package of the generated models: only their objects are merged attribute by
	// attribute. Any other struct, such as time.Time, is one value.
	modelsPath = reflect.TypeFor[models.QosData]().PkgPath()
)

func isModel(t reflect.Type) bool {
	return t.Kind() == reflect.Struct && t.PkgPath() == modelsPath
}

// mergeInto writes the attributes src supplies into dst, a struct of the same type that the caller
// owns. Nested objects in dst are replaced by merged copies, never written through.
func mergeInto(dst, src reflect.Value) {
	for i := range dst.NumField() {
		d, s := dst.Field(i), src.Field(i)
		if !d.CanSet() {
			continue
		}

		if s.Type().Implements(nullableType) {
			if s.Interface().(nullable).IsSet() {
				d.Set(s)
			}
			continue
		}

		switch s.Kind() {
		case reflect.Pointer:
			if s.IsNil() {
				continue
			}
			if isModel(s.Elem().Type()) && !d.IsNil() {
				merged := reflect.New(s.Elem().Type())
				merged.Elem().Set(d.Elem())
				mergeInto(merged.Elem(), s.Elem())
				d.Set(merged)
				continue
			}
			d.Set(s)
		case reflect.Slice, reflect.Map, reflect.Interface:
			if !s.IsNil() {
				d.Set(s)
			}
		case reflect.Struct:
			if isModel(s.Type()) {
				mergeInto(d, s)
				continue
			}
			if !s.IsZero() {
				d.Set(s)
			}
		default:
			if !s.IsZero() {
				d.Set(s)
			}
		}
	}
}

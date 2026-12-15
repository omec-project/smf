// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	gojson "github.com/goccy/go-json"
	"github.com/omec-project/smf/logger"
	"github.com/omec-project/util/mongoapi"
	"go.mongodb.org/mongo-driver/v2/bson"
)

// A session can outlive the allocator its UE address came from: every configuration update builds
// new allocators, and with the datastore enabled sessions survive a restart of the SMF. The
// addresses in use are therefore kept here, per S-NSSAI and DNN, and not in the allocator, so that
// a new allocator does not give one of them to a second UE.

// storedCheckInterval is the least time between two checks of the reservations of one S-NSSAI and DNN
// against the datastore. A check lists the stored sessions, and a pool that stays full would
// otherwise list them for every session refused.
var storedCheckInterval = 10 * time.Second

// addressesInUse is the set of UE addresses in use on one S-NSSAI and DNN. Every allocator built
// for the two shares it, whatever the subnet each was built with. An address can be in use in more
// than one way, so each is recorded apart: a stored session can have an address that has been
// configured as another subscriber's static one since.
type addressesInUse struct {
	lastCheck time.Time // guarded by checkMu
	allocated map[netip.Addr]struct{}
	static    map[netip.Addr]struct{}
	stored    map[netip.Addr][]storedHolder
	registry  *ueAddressRegistry // nil for an allocator that belongs to no configured DNN
	dnn       string
	mu        sync.Mutex
	checkMu   sync.Mutex // held for a check of the datastore, and taken before mu
}

// storedHolder is a stored session an address is reserved for.
type storedHolder struct {
	ref  string
	supi string
}

func newAddressesInUse() *addressesInUse {
	return &addressesInUse{
		allocated: make(map[netip.Addr]struct{}),
		static:    make(map[netip.Addr]struct{}),
		stored:    make(map[netip.Addr][]storedHolder),
	}
}

// ueAddr is ip as a key of addressesInUse: a 4-byte and a 16-byte net.IP of one IPv4 address are
// the same key. It is the zero Addr, which no allocator hands out, if ip is not an address.
func ueAddr(ip net.IP) netip.Addr {
	addr, _ := netip.AddrFromSlice(ip)
	return addr.Unmap()
}

// inUseLocked reports whether addr is in use in any way. The caller holds mu.
func (u *addressesInUse) inUseLocked(addr netip.Addr) bool {
	_, allocated := u.allocated[addr]
	_, static := u.static[addr]
	return allocated || static || len(u.stored[addr]) > 0
}

// block keeps a configured static address out of dynamic allocation.
func (u *addressesInUse) block(ip net.IP) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.static[ueAddr(ip)] = struct{}{}
}

// release ends the use of an address this process allocated.
func (u *addressesInUse) release(ip net.IP) {
	u.mu.Lock()
	defer u.mu.Unlock()
	delete(u.allocated, ueAddr(ip))
}

// reserve marks addr in use by a stored session.
func (u *addressesInUse) reserve(addr netip.Addr, holder storedHolder) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.stored[addr] = append(u.stored[addr], holder)
}

// endReservation ends the reservation of addr for the stored session ref. Another stored session
// with the same address keeps its own.
func (u *addressesInUse) endReservation(addr netip.Addr, ref string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	holders := slices.DeleteFunc(u.stored[addr], func(h storedHolder) bool { return h.ref == ref })
	if len(holders) == 0 {
		delete(u.stored, addr)
		return
	}
	u.stored[addr] = holders
}

// storedForAnother returns the ref of a stored session that has ip and is not supi's, or "".
func (u *addressesInUse) storedForAnother(ip net.IP, supi string) string {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, h := range u.stored[ueAddr(ip)] {
		if h.supi != supi {
			return h.ref
		}
	}
	return ""
}

// endStaleReservations ends the reservations of stored sessions that no longer have their address in
// the datastore. This process ends a reservation when it releases the session, but another SMF
// instance can be the one that releases it. Called when a reservation may be what an allocation is
// refused for.
func (u *addressesInUse) endStaleReservations() {
	u.mu.Lock()
	reservations := len(u.stored)
	u.mu.Unlock()
	if u.registry == nil || reservations == 0 {
		return
	}

	u.checkMu.Lock()
	defer u.checkMu.Unlock()
	if time.Since(u.lastCheck) < storedCheckInterval {
		return
	}
	u.registry.endStaleReservations(u.dnn)
	u.lastCheck = time.Now()
}

const dnnFilterKey = "dnn"

type ueAddressKey struct {
	dnn    string
	snssai SNssai
}

// storedUeAddress is the UE address of a session found in the datastore at startup.
type storedUeAddress struct {
	addr netip.Addr
	supi string
	key  ueAddressKey
}

// on reports whether the session may hold its address on key. A session with no SD can have been
// given an S-NSSAI that has one, see RetrieveDnnInformation.
func (s storedUeAddress) on(key ueAddressKey) bool {
	return s.key.dnn == key.dnn && s.key.snssai.Sst == key.snssai.Sst &&
		(s.key.snssai.Sd == key.snssai.Sd || s.key.snssai.Sd == "")
}

// ueAddressRegistry holds the addresses in use on every S-NSSAI and DNN configured since the SMF
// started, and the addresses of the stored sessions not released yet. The latter are kept because
// the configuration is polled: an S-NSSAI and DNN may be configured only after the datastore is read.
type ueAddressRegistry struct {
	inUse  map[ueAddressKey]*addressesInUse
	stored map[string]storedUeAddress // by session ref
	mu     sync.Mutex
}

func newUeAddressRegistry() *ueAddressRegistry {
	return &ueAddressRegistry{
		inUse:  make(map[ueAddressKey]*addressesInUse),
		stored: make(map[string]storedUeAddress),
	}
}

var ueAddresses = newUeAddressRegistry()

// forDnn returns the addresses in use on an S-NSSAI and DNN. An entry is kept when the two leave
// the configuration, since their sessions can outlast it and the two can be configured again.
func (r *ueAddressRegistry) forDnn(snssai SNssai, dnn string) *addressesInUse {
	key := ueAddressKey{snssai: snssai, dnn: dnn}

	r.mu.Lock()
	defer r.mu.Unlock()
	if inUse, ok := r.inUse[key]; ok {
		return inUse
	}
	inUse := newAddressesInUse()
	inUse.registry = r
	inUse.dnn = dnn
	for ref, s := range r.stored {
		if s.on(key) {
			inUse.reserve(s.addr, storedHolder{ref: ref, supi: s.supi})
		}
	}
	r.inUse[key] = inUse
	return inUse
}

// reserveStored reserves the address of the stored session ref until releaseStored.
func (r *ueAddressRegistry) reserveStored(ref string, s storedUeAddress) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stored[ref] = s
	for key, inUse := range r.inUse {
		if s.on(key) {
			inUse.reserve(s.addr, storedHolder{ref: ref, supi: s.supi})
		}
	}
}

// releaseStored ends the reservation made for the stored session ref, and reports whether there was
// one.
func (r *ueAddressRegistry) releaseStored(ref string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	released, ok := r.stored[ref]
	if !ok {
		return false
	}
	delete(r.stored, ref)

	for key, inUse := range r.inUse {
		if released.on(key) {
			inUse.endReservation(released.addr, ref)
		}
	}
	return true
}

// endStaleReservations ends the reservations on dnn of the sessions the datastore no longer has with
// their address. Sessions are only added to r.stored at startup, from the datastore, so one that is
// missing from it now has been released.
func (r *ueAddressRegistry) endStaleReservations(dnn string) {
	docs, err := mongoapi.CommonDBClient.RestfulAPIGetMany(SmContextDataColl, bson.M{dnnFilterKey: dnn})
	if err != nil {
		logger.DataRepoLog.Warnf("stored sessions on DNN %s could not be listed; keeping their UE addresses reserved: %v", dnn, err)
		return
	}
	current := make(map[string]netip.Addr, len(docs))
	unread := make(map[string]bool)
	for _, doc := range docs {
		ref, s, err := storedUeAddressOf(doc)
		if err != nil {
			// What cannot be read cannot be said to be released.
			if unreadRef, ok := doc[refFilterKey].(string); ok {
				unread[unreadRef] = true
			}
			continue
		}
		current[ref] = s.addr
	}

	var stale []string
	r.mu.Lock()
	for ref, s := range r.stored {
		if s.key.dnn == dnn && !unread[ref] && current[ref] != s.addr {
			stale = append(stale, ref)
		}
	}
	r.mu.Unlock()
	for _, ref := range stale {
		r.releaseStored(ref)
	}
	if len(stale) > 0 {
		logger.DataRepoLog.Infof("ended the UE address reservations of %d stored session(s) on DNN %s released since startup", len(stale), dnn)
	}
}

// storedSessionAddress is the part of a stored session document that tells which UE address it has.
type storedSessionAddress struct {
	PDUAddress *UeIpAddr `json:"pduAddress"`
	Ref        string    `json:"ref"`
	Supi       string    `json:"supi"`
	Dnn        string    `json:"dnn"`
	Snssai     struct {
		Sd  string `json:"sd"`
		Sst int32  `json:"sst"`
	} `json:"snssai"`
}

// storedUeAddressOf returns the ref and the UE address of a stored session. The address is the zero
// Addr if the session has none the SMF allocated: one the UPF allocated is not for the SMF's
// allocator to reserve.
func storedUeAddressOf(doc map[string]any) (ref string, address storedUeAddress, err error) {
	var s storedSessionAddress
	if err = gojson.Unmarshal(mapToByte(doc), &s); err != nil {
		return "", storedUeAddress{}, err
	}
	if s.Ref == "" {
		return "", storedUeAddress{}, errors.New("the document has no ref")
	}
	address = storedUeAddress{
		supi: s.Supi,
		key:  ueAddressKey{dnn: s.Dnn, snssai: SNssai{Sst: s.Snssai.Sst, Sd: s.Snssai.Sd}},
	}
	if s.PDUAddress != nil && !s.PDUAddress.UpfProvided {
		if addr := ueAddr(s.PDUAddress.Ip); addr.IsValid() && !addr.IsUnspecified() {
			address.addr = addr
		}
	}
	return s.Ref, address, nil
}

// reserveStoredUeAddresses reserves the UE address of every session in the datastore. It must run
// before the SMF serves requests: an address allocated earlier could be one a stored session has.
func reserveStoredUeAddresses() {
	docs, err := mongoapi.CommonDBClient.RestfulAPIGetMany(SmContextDataColl, bson.M{})
	if err != nil {
		logger.DataRepoLog.Errorf("stored sessions could not be listed; their UE addresses are not reserved "+
			"and may be allocated to other UEs: %v", err)
		return
	}

	reserved := 0
	for _, doc := range docs {
		ref, s, err := storedUeAddressOf(doc)
		if err != nil {
			logger.DataRepoLog.Warnf("a stored session could not be read; its UE address is not reserved: %v", err)
			continue
		}
		if !s.addr.IsValid() {
			continue
		}
		ueAddresses.reserveStored(ref, s)
		reserved++
	}
	logger.DataRepoLog.Infof("reserved the UE addresses of %d of %d stored session(s)", reserved, len(docs))
}

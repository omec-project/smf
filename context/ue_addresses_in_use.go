// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"net"
	"net/netip"
	"sync"

	gojson "github.com/goccy/go-json"
	"github.com/omec-project/smf/logger"
	"github.com/omec-project/util/mongoapi"
	"go.mongodb.org/mongo-driver/v2/bson"
)

// A session can outlive the allocator its UE address came from: every configuration update builds
// new allocators, and with the datastore enabled sessions survive a restart of the SMF. The
// addresses in use are therefore kept here, per S-NSSAI and DNN, and not in the allocator, so that
// a new allocator does not give one of them to a second UE.

// addressesInUse is the set of UE addresses in use on one S-NSSAI and DNN. Every allocator built
// for the two shares it, whatever the subnet each was built with.
type addressesInUse struct {
	// holders maps an address to the ref of the stored session it is reserved for, or to "" when it
	// was allocated by this process or is a configured static address.
	holders map[netip.Addr]string
	mu      sync.Mutex
}

func newAddressesInUse() *addressesInUse {
	return &addressesInUse{holders: make(map[netip.Addr]string)}
}

// ueAddr is ip as a key of addressesInUse: a 4-byte and a 16-byte net.IP of one IPv4 address are
// the same key. It is the zero Addr, which no allocator hands out, if ip is not an address.
func ueAddr(ip net.IP) netip.Addr {
	addr, _ := netip.AddrFromSlice(ip)
	return addr.Unmap()
}

func (u *addressesInUse) block(ip net.IP) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.holders[ueAddr(ip)] = ""
}

func (u *addressesInUse) release(ip net.IP) {
	u.mu.Lock()
	defer u.mu.Unlock()
	delete(u.holders, ueAddr(ip))
}

// reserve marks addr in use by the stored session ref, unless it is in use already.
func (u *addressesInUse) reserve(addr netip.Addr, ref string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if _, inUse := u.holders[addr]; !inUse {
		u.holders[addr] = ref
	}
}

// endReservation ends the reservation of addr for the stored session ref, and passes it to the
// stored session next if there is one. An address held by anything else is left alone.
func (u *addressesInUse) endReservation(addr netip.Addr, ref, next string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if holder, inUse := u.holders[addr]; !inUse || holder != ref {
		return
	}
	if next == "" {
		delete(u.holders, addr)
		return
	}
	u.holders[addr] = next
}

type ueAddressKey struct {
	dnn    string
	snssai SNssai
}

// storedUeAddress is the UE address of a session found in the datastore at startup.
type storedUeAddress struct {
	addr netip.Addr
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
	for ref, s := range r.stored {
		if s.on(key) {
			inUse.reserve(s.addr, ref)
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
			inUse.reserve(s.addr, ref)
		}
	}
}

// releaseStored ends the reservation made for the stored session ref, and reports whether there was
// one. Should another stored session have the same address, it stays reserved for that one.
func (r *ueAddressRegistry) releaseStored(ref string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	released, ok := r.stored[ref]
	if !ok {
		return false
	}
	delete(r.stored, ref)

	for key, inUse := range r.inUse {
		if !released.on(key) {
			continue
		}
		next := ""
		for otherRef, other := range r.stored {
			if other.addr == released.addr && other.on(key) {
				next = otherRef
				break
			}
		}
		inUse.endReservation(released.addr, ref, next)
	}
	return true
}

// storedSessionAddress is the part of a stored session document that tells which UE address it has.
type storedSessionAddress struct {
	PDUAddress *UeIpAddr `json:"pduAddress"`
	Ref        string    `json:"ref"`
	Dnn        string    `json:"dnn"`
	Snssai     struct {
		Sd  string `json:"sd"`
		Sst int32  `json:"sst"`
	} `json:"snssai"`
}

// reserveStoredUeAddresses reserves the UE address of every session in the datastore. It must run
// before the SMF serves requests: an address allocated earlier could be one a stored session has.
//
// An address the UPF allocated is not reserved, the SMF's allocator having no say over it.
func reserveStoredUeAddresses() {
	docs, err := mongoapi.CommonDBClient.RestfulAPIGetMany(SmContextDataColl, bson.M{})
	if err != nil {
		logger.DataRepoLog.Errorf("stored sessions could not be listed; their UE addresses are not reserved "+
			"and may be allocated to other UEs: %v", err)
		return
	}

	reserved := 0
	for _, doc := range docs {
		var s storedSessionAddress
		if err := gojson.Unmarshal(mapToByte(doc), &s); err != nil || s.Ref == "" {
			logger.DataRepoLog.Warnf("a stored session could not be read; its UE address is not reserved: %v", err)
			continue
		}
		if s.PDUAddress == nil || s.PDUAddress.UpfProvided {
			continue
		}
		addr := ueAddr(s.PDUAddress.Ip)
		if !addr.IsValid() || addr.IsUnspecified() {
			continue
		}
		ueAddresses.reserveStored(s.Ref, storedUeAddress{
			addr: addr,
			key:  ueAddressKey{dnn: s.Dnn, snssai: SNssai{Sst: s.Snssai.Sst, Sd: s.Snssai.Sd}},
		})
		reserved++
	}
	logger.DataRepoLog.Infof("reserved the UE addresses of %d of %d stored session(s)", reserved, len(docs))
}

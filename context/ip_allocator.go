// SPDX-FileCopyrightText: 2022-present Intel Corporation
// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"errors"
	"fmt"
	"net"

	"github.com/omec-project/smf/logger"
)

// IPAllocator hands out the UE addresses of one DNN's pool.
//
// A method can be reached on an allocator that has no pool: buildSnssaiSmfInfo stores a DNN whose
// ipDomain carries no usable ueSubnet with UeIPAllocator nil, and an SMContext read back from
// MongoDB carries an allocator that marshalled as {}, the type having only unexported fields.
// Each method answers such a receiver instead of dereferencing it.
type IPAllocator struct {
	ipNetwork *net.IPNet
	g         *_IDPool
}

// NewIPAllocator returns an allocator for the subnet cidr with no address in use.
func NewIPAllocator(cidr string) (*IPAllocator, error) {
	return newIPAllocator(cidr, newAddressesInUse())
}

// newIPAllocator returns an allocator for the subnet cidr that shares inUse with the others of its
// S-NSSAI and DNN.
func newIPAllocator(cidr string, inUse *addressesInUse) (*IPAllocator, error) {
	allocator := &IPAllocator{}

	if _, ipnet, err := net.ParseCIDR(cidr); err != nil {
		return nil, err
	} else {
		allocator.ipNetwork = ipnet
	}
	allocator.g = newIDPool(allocator.ipNetwork.IP, 1, 1<<int64(32-maskBits(allocator.ipNetwork.Mask))-2, inUse)

	return allocator, nil
}

func maskBits(mask net.IPMask) int {
	var cnt int
	for _, b := range mask {
		for b != 0 {
			cnt += int(b & 1)
			b >>= 1
		}
	}
	return cnt
}

// IPAddrWithOffset add offset on base ip
func IPAddrWithOffset(ip net.IP, offset int) net.IP {
	retIP := make(net.IP, len(ip))
	copy(retIP, ip)

	var carry int
	for i := len(retIP) - 1; i >= 0; i-- {
		if offset == 0 {
			break
		}

		val := int(retIP[i]) + carry + offset%256
		retIP[i] = byte(val % 256)
		carry = val / 256

		offset /= 256
	}

	return retIP
}

// StaticIpForImsi returns the address configured for imsi in staticIpInfo, or nil for none.
func (a *IPAllocator) StaticIpForImsi(imsi string) net.IP {
	if a.g.staticIps == nil {
		return nil
	}
	ipStr := (*a.g.staticIps)[imsi]
	if ipStr == "" {
		return nil
	}
	return net.ParseIP(ipStr).To4()
}

// Allocate will allocate the IP address and returns it
func (a *IPAllocator) Allocate(imsi string) (net.IP, error) {
	// No pool, no addresses; the caller answers this error with IpAllocError.
	if a == nil || a.g == nil || a.ipNetwork == nil {
		return nil, errors.New("ip allocation failed: this DNN has no usable UE subnet")
	}

	// check if static IP already reserved for this IMSI
	if ip := a.StaticIpForImsi(imsi); ip != nil {
		// The address may have been made this IMSI's while a session of another subscriber that is
		// still stored had it; two UEs cannot have it at once.
		if a.g.inUse.storedForAnother(ip, imsi) != "" {
			a.g.inUse.endStaleReservations()
		}
		if ref := a.g.inUse.storedForAnother(ip, imsi); ref != "" {
			return nil, fmt.Errorf("ip allocation failed: static address %v of %s is in use by stored session %s of another subscriber", ip, imsi, ref)
		}
		return ip, nil
	}

	// The offset is the address's place in the pool; nothing is added to it. The old
	// (SMF_COUNT-1)*5000 shift meant a range per instance, but SMF_COUNT counts starts and not
	// instances (see SetupSmfCollection), so it did not survive a restart; nothing bounded it by
	// the pool either, and Release and BlockIp never applied it. Addresses that sessions from before
	// a restart still have are skipped because they are reserved (see reserveStoredUeAddresses).
	offset, err := a.g.allocate()
	if err != nil {
		a.g.inUse.endStaleReservations()
		offset, err = a.g.allocate()
	}
	if err != nil {
		return nil, fmt.Errorf("ip allocation failed: %w", err)
	}

	ip := IPAddrWithOffset(a.ipNetwork.IP, int(offset))
	logger.CtxLog.Infof("allocated UE address %v, offset %v in pool %v", ip, offset, a.ipNetwork)

	return ip, nil
}

func (a *IPAllocator) ReserveStaticIps(ips *map[string]string) {
	if a == nil || a.g == nil || a.ipNetwork == nil {
		return
	}

	a.g.staticIps = ips
	for _, ipStr := range *ips {
		if ip := net.ParseIP(ipStr).To4(); ip != nil {
			// block static IPs in pool to avoid dynamic allocation
			a.BlockIp(ip)
		}
	}
}

func (a *IPAllocator) BlockIp(ip net.IP) {
	if a == nil || a.g == nil || a.ipNetwork == nil {
		return
	}

	a.g.inUse.block(ip)
}

func (a *IPAllocator) Release(imsi string, ip net.IP) {
	// There is no pool to return the address to, so the release is skipped and logged rather
	// than passed over. The address of a restored session is normally reserved by its ref, and
	// ReleaseUeIpAddr ends that reservation without coming here.
	if a == nil || a.g == nil || a.ipNetwork == nil {
		logger.CtxLog.Warnf("cannot release UE address %v for %s: this allocator has no pool, "+
			"so the release is skipped", ip, imsi)

		return
	}

	// Don't release static IPs
	if a.StaticIpForImsi(imsi) != nil {
		return
	}

	a.g.inUse.release(ip)
}

// _IDPool picks the addresses of one subnet in turn, by their offset in it. Which of them are in use
// is not its own to say: see addressesInUse.
type _IDPool struct {
	staticIps *map[string]string // map of [imsi]ip
	inUse     *addressesInUse    // its lock also guards index
	base      net.IP
	minValue  int64
	maxValue  int64
	index     int64
}

func newIDPool(base net.IP, minValue int64, maxValue int64, inUse *addressesInUse) (idPool *_IDPool) {
	idPool = new(_IDPool)
	idPool.base = base
	idPool.minValue = minValue
	idPool.maxValue = maxValue
	idPool.inUse = inUse
	idPool.index = 1
	return
}

func (i *_IDPool) allocate() (id int64, err error) {
	i.inUse.mu.Lock()
	defer i.inUse.mu.Unlock()

	for id = i.index; id <= i.maxValue; id++ {
		if i.takeLocked(id) {
			i.index = (id % i.maxValue) + 1
			return id, nil
		}
	}

	for id = 1; id < i.index; id++ {
		if i.takeLocked(id) {
			i.index = id + 1
			return id, nil
		}
	}

	return 0, errors.New("no available value range to allocate id")
}

// takeLocked marks the address at offset id in use, and reports false if it already was. The caller
// holds the lock of inUse.
func (i *_IDPool) takeLocked(id int64) bool {
	addr := ueAddr(IPAddrWithOffset(i.base, int(id)))
	if i.inUse.inUseLocked(addr) {
		return false
	}
	i.inUse.allocated[addr] = struct{}{}
	return true
}

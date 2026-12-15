// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package context_test

import (
	"net"
	"testing"

	"github.com/omec-project/openapi/v2/nfConfigApi"
	"github.com/omec-project/smf/context"
	"github.com/omec-project/smf/factory"
)

const firstAddress, secondAddress = "10.60.0.1", "10.60.0.2"

// poolFromConfig is the allocator a configuration update builds for dnn on the stored sessions'
// slice.
func poolFromConfig(t *testing.T, subnet string, static ...factory.StaticIpInfo) *context.IPAllocator {
	t.Helper()
	return poolOnSlice(t, nfConfigApi.Snssai{Sst: 1}, subnet, static...)
}

func poolOnSlice(t *testing.T, snssai nfConfigApi.Snssai, subnet string, static ...factory.StaticIpInfo) *context.IPAllocator {
	t.Helper()
	info := context.BuildSnssaiSmfInfo(&nfConfigApi.SessionManagement{
		Snssai:   snssai,
		IpDomain: []nfConfigApi.IpDomain{{DnnName: dnn, UeSubnet: subnet, Mtu: 1400}},
	}, static)
	pool := info.DnnInfos[dnn].UeIPAllocator
	if pool == nil {
		t.Fatalf("no allocator was built for %s", subnet)
	}
	return pool
}

func wantAllocated(t *testing.T, pool *context.IPAllocator, want string) net.IP {
	t.Helper()
	ip, err := pool.Allocate(otherSupi)
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	if ip.String() != want {
		t.Errorf("allocated %v, want %s", ip, want)
	}
	return ip
}

// A configuration update builds a new allocator while sessions hold addresses of the one before. It
// must not give them to other UEs, and must have them back when those sessions end, which release
// them through the allocator they were given.
func TestAConfigUpdateKeepsTheAddressesInUse(t *testing.T) {
	for name, subnet := range map[string]string{
		"same subnet":    ueSubnet,
		"smaller subnet": "10.60.0.0/25",
		"larger subnet":  "10.60.0.0/16",
	} {
		t.Run(name, func(t *testing.T) {
			t.Cleanup(context.ForgetUeAddresses())
			before := poolFromConfig(t, ueSubnet)
			held := wantAllocated(t, before, firstAddress)

			after := poolFromConfig(t, subnet)
			wantAllocated(t, after, secondAddress)

			before.Release(otherSupi, held)
			if context.AllocatorHolds(after, held) {
				t.Errorf("%v is still in use after its session released it", held)
			}
		})
	}
}

// Slices do not share addresses: the same subnet on another one is another pool.
func TestAddressesInUseAreKeptPerSlice(t *testing.T) {
	t.Cleanup(context.ForgetUeAddresses())
	wantAllocated(t, poolFromConfig(t, ueSubnet), firstAddress)
	wantAllocated(t, poolOnSlice(t, nfConfigApi.Snssai{Sst: 2}, ueSubnet), firstAddress)
}

// The address of a session that survived a restart in the datastore is not given to another UE until
// that session is released, whichever of the configuration and the datastore is read first.
func TestARestartKeepsTheAddressesOfStoredSessions(t *testing.T) {
	sd := "010203"
	for name, snssai := range map[string]nfConfigApi.Snssai{
		"slice of the session":                    {Sst: 1},
		"slice with an SD the session is without": {Sst: 1, Sd: &sd},
	} {
		for order, configFirst := range map[string]bool{"config first": true, "datastore first": false} {
			t.Run(name+", "+order, func(t *testing.T) {
				db := withStore(t)
				t.Cleanup(context.ForgetUeAddresses())
				supi := freshSupi()
				session := stored(t, db, supi, storedOpts{ip: firstAddress})

				if configFirst {
					poolOnSlice(t, snssai, ueSubnet)
				}
				context.ReserveStoredUeAddresses()
				pool := poolOnSlice(t, snssai, ueSubnet)
				wantAllocated(t, pool, secondAddress)

				context.ReleaseStoredSessions(supi, 1)
				if storedRef(db, session.Ref) {
					t.Fatal("precondition: the stored session was not released")
				}
				if context.AllocatorHolds(pool, net.ParseIP(firstAddress)) {
					t.Errorf("%s is still in use after the stored session was released", firstAddress)
				}
				if !context.AllocatorHolds(pool, net.ParseIP(secondAddress)) {
					t.Errorf("releasing the stored session freed %s, which another UE has", secondAddress)
				}
			})
		}
	}
}

// A stored session released before its slice is configured leaves nothing reserved on it.
func TestAStoredSessionReleasedBeforeItsSliceIsConfiguredReservesNothing(t *testing.T) {
	db := withStore(t)
	t.Cleanup(context.ForgetUeAddresses())
	supi := freshSupi()
	stored(t, db, supi, storedOpts{ip: firstAddress})
	context.ReserveStoredUeAddresses()

	context.ReleaseStoredSessions(supi, 1)

	wantAllocated(t, poolFromConfig(t, ueSubnet), firstAddress)
}

// Two sessions can be stored with one address, given out twice before addresses were reserved. It is
// in use until both are released.
func TestAnAddressTwoStoredSessionsHaveIsFreedWithTheLast(t *testing.T) {
	db := withStore(t)
	t.Cleanup(context.ForgetUeAddresses())
	address := net.ParseIP(firstAddress)
	supis := []string{freshSupi(), freshSupi()}
	for _, supi := range supis {
		stored(t, db, supi, storedOpts{ip: firstAddress})
	}
	context.ReserveStoredUeAddresses()
	pool := poolFromConfig(t, ueSubnet)

	context.ReleaseStoredSessions(supis[0], 1)
	if !context.AllocatorHolds(pool, address) {
		t.Errorf("%v was freed while a stored session still has it", address)
	}
	context.ReleaseStoredSessions(supis[1], 1)
	if context.AllocatorHolds(pool, address) {
		t.Errorf("%v is still in use after both sessions were released", address)
	}
}

// A static address stays out of dynamic allocation after the stored session that had it is released.
func TestReleasingAStoredSessionKeepsItsStaticAddressBlocked(t *testing.T) {
	db := withStore(t)
	t.Cleanup(context.ForgetUeAddresses())
	supi := freshSupi()
	stored(t, db, supi, storedOpts{ip: firstAddress})
	context.ReserveStoredUeAddresses()
	pool := poolFromConfig(t, ueSubnet, factory.StaticIpInfo{Dnn: dnn, ImsiIpInfo: map[string]string{supi: firstAddress}})

	context.ReleaseStoredSessions(supi, 1)

	wantAllocated(t, pool, secondAddress)
}

// An address the UPF chose is not the SMF's to reserve.
func TestAnAddressTheUpfAllocatedIsNotReserved(t *testing.T) {
	db := withStore(t)
	t.Cleanup(context.ForgetUeAddresses())
	stored(t, db, freshSupi(), storedOpts{ip: firstAddress})
	db.colls[context.SmContextDataColl][0]["pduAddress"].(map[string]any)["UpfProvided"] = true

	context.ReserveStoredUeAddresses()

	wantAllocated(t, poolFromConfig(t, ueSubnet), firstAddress)
}

// A datastore that cannot be listed does not stop the SMF from allocating.
func TestAFailedListingReservesNothing(t *testing.T) {
	db := withStore(t)
	t.Cleanup(context.ForgetUeAddresses())
	stored(t, db, freshSupi(), storedOpts{ip: firstAddress})
	db.listingFails = true

	context.ReserveStoredUeAddresses()

	wantAllocated(t, poolFromConfig(t, ueSubnet), firstAddress)
}

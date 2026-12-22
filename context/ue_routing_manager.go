// SPDX-FileCopyrightText: 2025 Canonical Ltd
// SPDX-License-Identifier: Apache-2.0
//

package context

import (
	"sync"
)

// UERoutingManager manages per-UE preconfigured data paths
type UERoutingManager struct {
	pathPool map[string]*UEPreConfigPaths
	mu       sync.RWMutex
}

func NewUERoutingManager() *UERoutingManager {
	return &UERoutingManager{
		pathPool: make(map[string]*UEPreConfigPaths),
	}
}

func (m *UERoutingManager) AddPath(supi string, paths *UEPreConfigPaths) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pathPool[supi] = paths
}

// replace swaps the whole path pool for pathPool in one step, so a reader sees either the paths
// built against the previous user plane topology or those built against the new one, never a mix.
func (m *UERoutingManager) replace(pathPool map[string]*UEPreConfigPaths) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pathPool = pathPool
}

// GetPath returns a copy of the pre-configured paths of supi for one PDU session to own, or nil
// if it has none. The paths the manager holds are templates that are never activated: each call
// returns new data path nodes and tunnels, sharing only the UPF records. A caller that goes on to
// use the paths should test this result rather than call HasPath first: the pool can be rebuilt
// between the two calls.
func (m *UERoutingManager) GetPath(supi string) *UEPreConfigPaths {
	m.mu.RLock()
	defer m.mu.RUnlock()
	p := m.pathPool[supi]
	if p == nil {
		return nil
	}
	return p.newSessionPaths()
}

func (m *UERoutingManager) HasPath(supi string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	_, ok := m.pathPool[supi]
	return ok
}

// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"maps"
	"reflect"
	"slices"

	gojson "github.com/goccy/go-json"
)

type BPManager struct {
	// Need these variable conducting Add additional PSA (TS23.502 4.3.5.4)
	// There value will change from time to time
	ULCL                  *UPF
	ActivatingPath        *DataPath
	UpdatedBranchingPoint map[*UPF]int
	PendingUPF            PendingUPF
	ActivatedPaths        []*DataPath

	BPStatus       BPStatus
	AddingPSAState AddingPSAState
}
type BPStatus int

const (
	UnInitialized BPStatus = iota
	AddingPSA
	AddPSASuccess
	InitializedSuccess
	InitializedFail
)

type AddingPSAState int

const (
	ActivatingDataPath AddingPSAState = iota
	EstablishingNewPSA
	EstablishingULCL
	UpdatingPSA2DownLink
	UpdatingRANAndIUPFUpLink
	Finished
)

type PendingUPF map[string]bool

func NewBPManager(supi string) (bpManager *BPManager) {
	bpManager = &BPManager{
		BPStatus:              UnInitialized,
		AddingPSAState:        ActivatingDataPath,
		ActivatedPaths:        make([]*DataPath, 0),
		UpdatedBranchingPoint: make(map[*UPF]int),
		PendingUPF:            make(PendingUPF),
	}

	return
}

func (bpMGR *BPManager) SelectPSA2(smContext *SMContext) {
	hasSelectPSA2 := false
	bpMGR.ActivatedPaths = []*DataPath{}
	bpMGR.ActivatingPath = nil
	// In path ID order, so the path added is the same on every run: the configured order.
	pool := smContext.Tunnel.DataPathPool
	for _, id := range slices.Sorted(maps.Keys(pool)) {
		dataPath := pool[id]
		if dataPath.Activated {
			bpMGR.ActivatedPaths = append(bpMGR.ActivatedPaths, dataPath)
		} else {
			if !hasSelectPSA2 {
				bpMGR.ActivatingPath = dataPath
				hasSelectPSA2 = true
			}
		}
	}
}

func (bpMGR *BPManager) FindULCL(smContext *SMContext) error {
	bpMGR.UpdatedBranchingPoint = make(map[*UPF]int)
	activatingPath := bpMGR.ActivatingPath
	for _, psa1Path := range bpMGR.ActivatedPaths {
		depth := 0
		psa1CurDPNode := psa1Path.FirstDPNode
		for psa2CurDPNode := activatingPath.FirstDPNode; psa2CurDPNode != nil; psa2CurDPNode = psa2CurDPNode.Next() {
			// The active path can end first: a new path extending it shares all of it.
			if psa1CurDPNode == nil {
				break
			}
			if reflect.DeepEqual(psa2CurDPNode.UPF.NodeID, psa1CurDPNode.UPF.NodeID) {
				psa1CurDPNode = psa1CurDPNode.Next()
				depth++

				if _, exist := bpMGR.UpdatedBranchingPoint[psa2CurDPNode.UPF]; !exist {
					bpMGR.UpdatedBranchingPoint[psa2CurDPNode.UPF] = depth
				}
			} else {
				break
			}
		}
	}

	maxDepth := 0
	for upf, depth := range bpMGR.UpdatedBranchingPoint {
		if depth > maxDepth {
			bpMGR.ULCL = upf
			maxDepth = depth
		}
	}
	return nil
}

func (p PendingUPF) IsEmpty() bool {
	return len(p) == 0
}

func (bpMGR *BPManager) MarshalJSON() ([]byte, error) {
	type SimpleBPManager struct {
		ULCL                  *UPF           `json:"ulcl,omitempty"`
		ActivatingPath        *DataPath      `json:"activatingPath,omitempty"`
		UpdatedBranchingPoint map[string]int `json:"updatedBranchingPoint,omitempty"`
		PendingUPF            PendingUPF     `json:"pendingUpf,omitempty"`
		ActivatedPaths        []*DataPath    `json:"activatedPaths,omitempty"`
		BPStatus              BPStatus       `json:"bpStatus"`
		AddingPSAState        AddingPSAState `json:"addingPsaState"`
	}

	converted := make(map[string]int)
	for upf, val := range bpMGR.UpdatedBranchingPoint {
		if upf != nil {
			converted[string(upf.NodeID.NodeIdValue)] = val
		}
	}

	return gojson.Marshal(&SimpleBPManager{
		ULCL:                  bpMGR.ULCL,
		ActivatingPath:        bpMGR.ActivatingPath,
		UpdatedBranchingPoint: converted,
		PendingUPF:            bpMGR.PendingUPF,
		ActivatedPaths:        bpMGR.ActivatedPaths,
		BPStatus:              bpMGR.BPStatus,
		AddingPSAState:        bpMGR.AddingPSAState,
	})
}

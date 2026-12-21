// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"fmt"
	"math"

	"github.com/omec-project/smf/factory"
	"github.com/omec-project/smf/logger"
	"github.com/omec-project/util/idgenerator"
)

type UEPreConfigPaths struct {
	DataPathPool    DataPathPool
	PathIDGenerator *idgenerator.IDGenerator
}

// NewUEDataPathNode makes a data path node for the UPF that upi knows by name. Only a UPF is
// accepted: a gNB is a user plane node too, but it has no UPF record for the node to carry.
// UPNodes is read rather than UPFs because it is the map a configuration update prunes of the
// UPFs it no longer has.
func NewUEDataPathNode(upi *UserPlaneInformation, name string) (node *DataPathNode, err error) {
	if upi == nil {
		return nil, fmt.Errorf("no user plane information")
	}
	upNode, exist := upi.UPNodes[name]
	if !exist || upNode == nil || upNode.Type != UPNODE_UPF || upNode.UPF == nil {
		return nil, fmt.Errorf("UPF %s is in the UE routing configuration but not in the user plane configuration", name)
	}

	node = &DataPathNode{
		UPF:            upNode.UPF,
		UpLinkTunnel:   &GTPTunnel{},
		DownLinkTunnel: &GTPTunnel{},
	}
	return
}

// NewUEPreConfigPaths builds the pre-configured paths of supi against the user plane upi.
func NewUEPreConfigPaths(upi *UserPlaneInformation, supi string, paths []factory.Path) (*UEPreConfigPaths, error) {
	if len(paths) == 0 {
		return nil, fmt.Errorf("no paths provided for SUPI: %s", supi)
	}

	logger.PduSessLog.Debugf("initializing UEPreConfigPaths for SUPI: %s", supi)

	// create a new path ID generator
	pathIDGenerator := idgenerator.NewGenerator(1, math.MaxInt32)

	dataPathPool := NewDataPathPool()

	for idx, pathCfg := range paths {
		dataPath := NewDataPath()

		if idx == 0 {
			dataPath.IsDefaultPath = true
		}
		// allocate a unique path ID
		pathID, err := pathIDGenerator.Allocate()
		if err != nil {
			return nil, fmt.Errorf("failed to allocate path ID for SUPI %s: %w", supi, err)
		}
		dataPath.Destination.DestinationIP = pathCfg.DestinationIP
		dataPath.Destination.DestinationPort = pathCfg.DestinationPort
		var parentNode *DataPathNode
		for upfIdx, nodeName := range pathCfg.UPF {
			newUeNode, err := NewUEDataPathNode(upi, nodeName)
			if err != nil {
				return nil, fmt.Errorf("failed to create DataPathNode %s for SUPI %s: %w", nodeName, supi, err)
			}

			if upfIdx == 0 {
				dataPath.FirstDPNode = newUeNode
			}
			if parentNode != nil {
				newUeNode.AddPrev(parentNode)
				parentNode.AddNext(newUeNode)
			}
			parentNode = newUeNode
		}

		logger.CtxLog.Debugf("added preconfig data path (pathID=%d) for SUPI %s: %s", pathID, supi, dataPath.String())
		dataPathPool[pathID] = dataPath
	}

	return &UEPreConfigPaths{
		DataPathPool:    dataPathPool,
		PathIDGenerator: pathIDGenerator,
	}, nil
}

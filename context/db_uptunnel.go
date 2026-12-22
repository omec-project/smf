// SPDX-FileCopyrightText: 2022-present Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"net"
	"time"

	gojson "github.com/goccy/go-json"
	"github.com/omec-project/smf/logger"
	"github.com/omec-project/util/idgenerator"
	"github.com/omec-project/util/mongoapi"
	"go.mongodb.org/mongo-driver/v2/bson"
)

// DataPathPoolInDB type DataPathPoolInDB map[int64]DataPathInDB
type DataPathPoolInDB map[int64]*DataPathInDB

// UPTunnelInDB UPTunnel
type UPTunnelInDB struct {
	PathIDGenerator *idgenerator.IDGenerator
	DataPathPool    DataPathPoolInDB
	ANInformation   struct {
		IPAddress net.IP
		TEID      uint32
	}
}

type DataPathInDB struct {
	// Data Path Double Link List
	FirstDPNode *DataPathNodeInDB
	// meta data
	Destination       Destination
	Activated         bool
	IsDefaultPath     bool
	HasBranchingPoint bool
}

type DataPathNodeInDB struct {
	// UPF *UPF

	ULTunnelInfo *TunnelInfo
	DLTunnelInfo *TunnelInfo

	DataPathNodeUPFNodeID NodeIDInDB
	IsBranchingPoint      bool
}
type TunnelInfo struct {
	PDR                   map[string]*PDR
	DataPathNodeUPFNodeID NodeIDInDB
	TEID                  uint32
	IPv4Address           net.IP
}

type NodeIDInDB struct {
	NodeIdValue []byte
	NodeIdType  uint8 // 0x00001111
}

type PFCPSessionContextInDB struct {
	PDRs       map[uint16]*PDR
	LocalSEID  string
	RemoteSEID string
	NodeID     NodeID
	// AcknowledgedAtRecovery is kept so that a later start of the SMF can tell whether the node
	// that acknowledged the session is still the incarnation running. Zero in a document stored
	// before it was kept.
	AcknowledgedAtRecovery time.Time
}

type PFCPContextInDB map[string]PFCPSessionContextInDB

func GetNodeIDInDB(nodeID NodeID) NodeIDInDB {
	return NodeIDInDB(nodeID)
}

func GetNodeID(nodeIDInDB NodeIDInDB) NodeID {
	return NodeID(nodeIDInDB)
}

func testEq(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	if (len(a) == len(b)) && (len(a) == 0) {
		return true
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func RecoverTunnel(tunnelInfo *TunnelInfo) (tunnel *GTPTunnel) {
	if tunnelInfo != nil {
		tunnel = &GTPTunnel{
			TEID:        tunnelInfo.TEID,
			IPv4Address: tunnelInfo.IPv4Address,
			PDR:         tunnelInfo.PDR,
		}
		var nilValNode *DataPathNode = nil
		empty_nodeID := &NodeIDInDB{}

		if (tunnelInfo.DataPathNodeUPFNodeID.NodeIdType == empty_nodeID.NodeIdType) && testEq(tunnelInfo.DataPathNodeUPFNodeID.NodeIdValue, empty_nodeID.NodeIdValue) {
			endPoint := nilValNode
			tunnel.SrcEndPoint = endPoint
		} else {
			endPoint := RecoverFirstDPNode(tunnelInfo.DataPathNodeUPFNodeID)
			tunnel.SrcEndPoint = endPoint
		}
	}
	// TBA: recover dst endPoint
	return tunnel
}

func RecoverFirstDPNode(nodeIDInDB NodeIDInDB) (dataPathNode *DataPathNode) {
	logger.CtxLog.Infoln("in RecoverFirstDPNode")
	nodeInDB := GetNodeInDBFromDB(nodeIDInDB)
	dataPathNode = &DataPathNode{
		IsBranchingPoint: nodeInDB.IsBranchingPoint,
		UPF:              RetrieveUPFNodeByNodeID(GetNodeID(nodeInDB.DataPathNodeUPFNodeID)),
		// UPF: RetrieveUPFNodeByNodeID(GetNodeID(nodeIDInDB)),
	}
	var nilVal *TunnelInfo = nil
	if nodeInDB.ULTunnelInfo != nilVal {
		dataPathNode.UpLinkTunnel = RecoverTunnel(nodeInDB.ULTunnelInfo)
	}
	if nodeInDB.DLTunnelInfo != nilVal {
		dataPathNode.DownLinkTunnel = RecoverTunnel(nodeInDB.DLTunnelInfo)
	}
	logger.CtxLog.Infoln("RecoverFirstDPNode - dataPathNode", dataPathNode)
	if nodeInDB.ULTunnelInfo != nilVal {
		logger.CtxLog.Infoln("nodeInDB.ULTunnelInfo != nilVal")
		dataPathNode.UpLinkTunnel.DestEndPoint = dataPathNode
	}
	if nodeInDB.DLTunnelInfo != nilVal {
		logger.CtxLog.Infoln("nodeInDB.DLTunnelInfo != nilVal")
		dataPathNode.DownLinkTunnel.DestEndPoint = dataPathNode
	}
	return dataPathNode
}

func ToBsonMNodeInDB(data *DataPathNodeInDB) (ret bson.M) {
	tmp, err := gojson.Marshal(data)
	if err != nil {
		logger.DataRepoLog.Errorf("ToBsonMNodeInDB marshal error: %v", err)
		return
	}
	if err = gojson.Unmarshal(tmp, &ret); err != nil {
		logger.DataRepoLog.Errorf("ToBsonMNodeInDB unmarshal error: %v", err)
	}
	return
}

func StoreNodeInDB(nodeInDB *DataPathNodeInDB) {
	itemBsonA := ToBsonMNodeInDB(nodeInDB)
	filter := bson.M{"nodeIDInDB": nodeInDB.DataPathNodeUPFNodeID}
	logger.DataRepoLog.Infof("filter: %+v", filter)

	_, postErr := mongoapi.CommonDBClient.RestfulAPIPost(NodeInDBCol, filter, itemBsonA)
	if postErr != nil {
		logger.DataRepoLog.Warnln(postErr)
	}
}

func GetNodeInDBFromDB(nodeIDInDB NodeIDInDB) (dataPathNodeInDB *DataPathNodeInDB) {
	filter := bson.M{}
	filter["nodeIDInDB"] = nodeIDInDB

	result, getOneErr := mongoapi.CommonDBClient.RestfulAPIGetOne(NodeInDBCol, filter)
	if getOneErr != nil {
		logger.DataRepoLog.Warnln(getOneErr)
	}

	dataPathNodeInDB = new(DataPathNodeInDB)
	logger.CtxLog.Infoln("GetNodeInDBFromDB, smf state json:", result)
	logger.CtxLog.Infoln("GetNodeInDBFromDB, smf dataPathNodeInDB:", dataPathNodeInDB)

	err := gojson.Unmarshal(mapToByte(result), dataPathNodeInDB)
	if err != nil {
		logger.DataRepoLog.Errorf("GetNodeInDBFromDB unmarshal error: %v", err)
		return nil
	}
	return dataPathNodeInDB
}

func RecoverDataPathNode(dataPathNodeInDB *DataPathNodeInDB) (dataPathNode *DataPathNode) {
	var nilValDpn *DataPathNodeInDB = nil
	var nilVarTunnelInfo *TunnelInfo = nil
	if dataPathNodeInDB != nilValDpn {
		dataPathNode := &DataPathNode{
			UPF:              RetrieveUPFNodeByNodeID(GetNodeID(dataPathNodeInDB.DataPathNodeUPFNodeID)),
			IsBranchingPoint: dataPathNodeInDB.IsBranchingPoint,
		}

		upLinkTunnel := new(GTPTunnel)
		downLinkTunnel := new(GTPTunnel)

		uLTunnelInfo := dataPathNodeInDB.ULTunnelInfo
		dLTunnelInfo := dataPathNodeInDB.DLTunnelInfo

		if uLTunnelInfo != nilVarTunnelInfo {
			upLinkTunnel = RecoverTunnel(dataPathNodeInDB.ULTunnelInfo)
			dataPathNode.UpLinkTunnel = upLinkTunnel
			dataPathNode.UpLinkTunnel.DestEndPoint = dataPathNode
		}

		if dLTunnelInfo != nilVarTunnelInfo {
			downLinkTunnel = RecoverTunnel(dataPathNodeInDB.DLTunnelInfo)
			dataPathNode.DownLinkTunnel = downLinkTunnel
			dataPathNode.DownLinkTunnel.DestEndPoint = dataPathNode
		}

		dataPathNode.UpLinkTunnel = upLinkTunnel
		dataPathNode.DownLinkTunnel = downLinkTunnel

		return dataPathNode
	}

	return nil
}

func StoreDataPathNode(dataPathNode *DataPathNode) (dataPathNodeInDB *DataPathNodeInDB) {
	var nilValDpn *DataPathNode = nil
	var nilValTunnel *GTPTunnel = nil
	if dataPathNode != nilValDpn {
		dataPathNodeInDB := &DataPathNodeInDB{
			DataPathNodeUPFNodeID: GetNodeIDInDB(dataPathNode.UPF.NodeID),
			IsBranchingPoint:      dataPathNode.IsBranchingPoint,
		}

		uLTunnelInfo := new(TunnelInfo)
		dLTunnelInfo := new(TunnelInfo)

		upLinkTunnel := dataPathNode.UpLinkTunnel
		downLinkTunnel := dataPathNode.DownLinkTunnel
		if upLinkTunnel != nilValTunnel {
			// store uLTunnelInfo
			uLTunnelInfo.TEID = upLinkTunnel.TEID
			uLTunnelInfo.IPv4Address = upLinkTunnel.IPv4Address
			uLTunnelInfo.PDR = upLinkTunnel.PDR

			// upLinkTunnelDEP := upLinkTunnel.DestEndPoint
			upLinkTunnelSEP := upLinkTunnel.SrcEndPoint
			if upLinkTunnelSEP != nilValDpn {
				uLTunnelInfo.DataPathNodeUPFNodeID = GetNodeIDInDB(upLinkTunnelSEP.UPF.NodeID)
			}
			dataPathNodeInDB.ULTunnelInfo = uLTunnelInfo
		}

		if downLinkTunnel != nilValTunnel {
			dLTunnelInfo.TEID = downLinkTunnel.TEID
			dLTunnelInfo.IPv4Address = downLinkTunnel.IPv4Address
			dLTunnelInfo.PDR = downLinkTunnel.PDR

			dlLinkTunnelSEP := downLinkTunnel.SrcEndPoint
			if dlLinkTunnelSEP != nilValDpn {
				dLTunnelInfo.DataPathNodeUPFNodeID = GetNodeIDInDB(dlLinkTunnelSEP.UPF.NodeID)
			}
			dataPathNodeInDB.DLTunnelInfo = dLTunnelInfo
		}
		StoreNodeInDB(dataPathNodeInDB)
		return dataPathNodeInDB
	}
	return nil
}

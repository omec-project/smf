// SPDX-FileCopyrightText: 2022-present Intel Corporation
// SPDX-FileCopyrightText: 2021 Open Networking Foundation <info@opennetworking.org>
// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"fmt"
	"net"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/omec-project/openapi/v2/Nnrf_NFDiscovery"
	"github.com/omec-project/openapi/v2/Nnrf_NFManagement"
	"github.com/omec-project/openapi/v2/Nudm_SDM"
	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/openapi/v2/nfConfigApi"
	"github.com/omec-project/smf/factory"
	"github.com/omec-project/smf/logger"
	"github.com/omec-project/util/drsm"
)

func init() {
	smfContext.NfInstanceID = uuid.New().String()
}

const (
	IPV4 = "IPv4"
)

var DefaultPfcpPort uint16 = factory.DEFAULT_PFCP_PORT

var smfContext SMFContext

type DrsmCtxts struct {
	SeidPool drsm.DrsmInterface
}

type SMFContext struct {
	Name         string
	NfInstanceID string

	URIScheme    models.UriScheme
	BindingIPv4  string
	RegisterIPv4 string

	UPNodeIDs []NodeID
	Key       string
	PEM       string
	KeyLog    string

	SnssaiInfos []SnssaiSmfInfo

	NrfUri                         string
	NFManagementClient             *Nnrf_NFManagement.APIClient
	NFDiscoveryClient              *Nnrf_NFDiscovery.APIClient
	SubscriberDataManagementClient *Nudm_SDM.APIClient

	UserPlaneInformation *UserPlaneInformation

	// Now only "IPv4" supported
	// TODO: support "IPv6", "IPv4v6", "Ethernet"
	SupportedPDUSessionType string
	// UeRoutingManager holds the pre-configured paths of the UE routing configuration, built
	// against the current user plane topology. It is set once, by InitSMFUERouting, and its
	// paths are rebuilt whenever the topology changes. They are templates: each PDU session is
	// given a copy of its own by GetPath.
	UeRoutingManager *UERoutingManager
	// ueRoutingConfig is the UE routing configuration the paths are rebuilt from.
	ueRoutingConfig *factory.RoutingConfig
	DrsmCtxts       DrsmCtxts
	EnterpriseList  *map[string]string // map to contain slice-name:enterprise-name

	NfStatusSubscriptions sync.Map // map[NfInstanceID]models.NrfSubscriptionData.SubscriptionId
	PodIp                 string

	StaticIpInfo             []factory.StaticIpInfo
	CPNodeID                 NodeID
	PFCPPort                 int
	UDMProfile               models.NFProfileDiscovery
	NrfCacheEvictionInterval time.Duration
	SBIPort                  int
	LocalSEIDCount           uint64
	EnableNrfCaching         bool

	// For ULCL
	ULCLSupport bool
	mu          sync.RWMutex

	// PCSCF Info
	PCSCFInfo PCSCFInfo
}

func (s *SMFContext) Lock()    { s.mu.Lock() }
func (s *SMFContext) Unlock()  { s.mu.Unlock() }
func (s *SMFContext) RLock()   { s.mu.RLock() }
func (s *SMFContext) RUnlock() { s.mu.RUnlock() }

// RetrieveDnnInformation gets the corresponding dnn info from S-NSSAI and DNN
func RetrieveDnnInformation(snssai models.Snssai, dnn string) *SnssaiSmfDnnInfo {
	smfContext.RLock()
	defer smfContext.RUnlock()
	lookup := SNssai{Sst: snssai.GetSst(), Sd: snssai.GetSd()}
	var fallback *SnssaiSmfDnnInfo
	for _, snssaiInfo := range SMF_Self().SnssaiInfos {
		if snssaiInfo.Snssai.Equal(&lookup) {
			if info, ok := snssaiInfo.DnnInfos[dnn]; ok {
				return info
			}
		}
		if lookup.Sd == "" && lookup.Sst == snssaiInfo.Snssai.Sst {
			if info, ok := snssaiInfo.DnnInfos[dnn]; ok {
				fallback = info
			}
		}
	}
	if fallback != nil {
		logger.CtxLog.Warnf("falling back to Sst-only DNN match for Snssai: %+v and DNN: %s", lookup, dnn)
		return fallback
	}
	logger.CtxLog.Warnf("no match found for Snssai: %+v and DNN: %s", lookup, dnn)
	return nil
}

func AllocateLocalSEID() (uint64, error) {
	if factory.SmfConfig.Configuration.EnableDbStore {
		if smfContext.DrsmCtxts.SeidPool == nil {
			return 0, fmt.Errorf("SEID pool is not initialized")
		}
		seid32, err := smfContext.DrsmCtxts.SeidPool.AllocateInt32ID()
		if err != nil {
			logger.CtxLog.Errorf("allocate SEID error: %+v", err)
			return 0, err
		}

		return uint64(seid32), nil
	} else {
		smfContext.Lock()
		defer smfContext.Unlock()
		atomic.AddUint64(&smfContext.LocalSEIDCount, 1)
		return smfContext.LocalSEIDCount, nil
	}
}

func InitSmfContext(config *factory.Config) *SMFContext {
	if config == nil {
		logger.CtxLog.Errorln("config is nil")
		return nil
	}
	// Acquire master SMF config lock, no one should update it in parallel
	// until SMF is done updating SMF context
	factory.SmfConfigSyncLock.Lock()
	defer factory.SmfConfigSyncLock.Unlock()
	smfContext.Lock()
	defer smfContext.Unlock()

	logger.CtxLog.Infof("smfconfig Info: Version[%s] Description[%s]", config.Info.Version, config.Info.Description)
	configuration := config.Configuration
	if configuration.SmfName != "" {
		smfContext.Name = configuration.SmfName
	}

	if env := os.Getenv("PFCP_PORT_UPF"); env != "" {
		if v, err := strconv.Atoi(env); err == nil && v >= 0 && v <= 65535 {
			DefaultPfcpPort = uint16(v)
			logger.CtxLog.Infof("using PFCP_PORT_UPF from environment variables: %d", DefaultPfcpPort)
		} else {
			logger.CtxLog.Warnf("invalid PFCP_PORT_UPF value %q: %v. Using default value: %d", env, err, DefaultPfcpPort)
		}
	}

	smfContext.StaticIpInfo = configuration.StaticIpInfo

	sbi := configuration.Sbi
	localIp := GetLocalIP()
	logger.CtxLog.Infof("sbi lb - localIp %v", localIp)
	if sbi == nil {
		logger.CtxLog.Errorln("configuration needs 'sbi' value")
		return nil
	} else {
		smfContext.URIScheme = models.UriScheme(sbi.Scheme)
		smfContext.RegisterIPv4 = factory.SMF_DEFAULT_IPV4 // default localhost
		smfContext.SBIPort = factory.SMF_DEFAULT_PORT_INT  // default port

		if sbi.RegisterIPv4 != "" {
			smfContext.RegisterIPv4 = sbi.RegisterIPv4
			if sbi.RegisterIPv4 == "POD_IP" {
				podIP := os.Getenv("POD_IP")
				if podIP != "" {
					smfContext.RegisterIPv4 = podIP
				} else if localIp != "" {
					smfContext.RegisterIPv4 = localIp
					logger.CtxLog.Warnln("POD_IP is not set; falling back to local IP for RegisterIPv4", localIp)
				} else {
					smfContext.RegisterIPv4 = factory.SMF_DEFAULT_IPV4
					logger.CtxLog.Warnln("POD_IP is not set and local IP is unavailable; falling back to default RegisterIPv4", factory.SMF_DEFAULT_IPV4)
				}
			}
			logger.CtxLog.Infoln("sbi lb - smf smfContext.RegisterIPv4", smfContext.RegisterIPv4)
		}
		if sbi.Port != 0 {
			smfContext.SBIPort = sbi.Port
		}

		if tls := sbi.TLS; tls != nil {
			if tls.Key != "" {
				smfContext.Key = tls.Key
			}
			if tls.PEM != "" {
				smfContext.PEM = tls.PEM
			}
		}

		smfContext.BindingIPv4 = os.Getenv(sbi.BindingIPv4)
		if smfContext.BindingIPv4 != "" {
			logger.CtxLog.Infoln("parsing ServerIPv4 address from ENV Variable")
		} else {
			smfContext.BindingIPv4 = sbi.BindingIPv4
			if smfContext.BindingIPv4 == "" {
				logger.CtxLog.Warnln("error parsing ServerIPv4 address as string. Using the 0.0.0.0 address as default")
				smfContext.BindingIPv4 = "0.0.0.0"
			}
		}
	}

	if configuration.NrfUri != "" {
		smfContext.NrfUri = configuration.NrfUri
	} else {
		logger.CtxLog.Warnln("NRF Uri is empty! Using localhost as NRF IPv4 address")
		smfContext.NrfUri = fmt.Sprintf("%s://%s:%d", smfContext.URIScheme, "127.0.0.1", 29510)
	}

	if pfcp := configuration.PFCP; pfcp != nil {
		if pfcp.Port == 0 {
			pfcp.Port = DefaultPfcpPort
		}
		pfcpAddrEnv := os.Getenv(pfcp.Addr)
		if pfcpAddrEnv != "" {
			logger.CtxLog.Infoln("parsing PFCP IPv4 address from ENV variable found")
			pfcp.Addr = pfcpAddrEnv
		}
		if pfcp.Addr == "" {
			logger.CtxLog.Warnln("error parsing PFCP IPv4 address as string. Using the 0.0.0.0 address as default")
			pfcp.Addr = "0.0.0.0"
		}
		addr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("%s:%d", pfcp.Addr, pfcp.Port))
		if err != nil {
			logger.CtxLog.Errorf("PFCP Parse Addr Fail: %v", err)
			return nil
		}

		smfContext.PFCPPort = int(pfcp.Port)

		smfContext.CPNodeID.NodeIdType = 0
		smfContext.CPNodeID.NodeIdValue = addr.IP.To4()
	}

	// Set client and set url
	ManagementConfig := Nnrf_NFManagement.NewConfiguration()
	serverConfig := &ManagementConfig.Servers[0]
	if apiRootVar, exists := serverConfig.Variables["apiRoot"]; exists {
		apiRootVar.DefaultValue = SMF_Self().NrfUri
		serverConfig.Variables["apiRoot"] = apiRootVar
	}
	smfContext.NFManagementClient = Nnrf_NFManagement.NewAPIClient(ManagementConfig)

	NFDiscovryConfig := Nnrf_NFDiscovery.NewConfiguration()
	serverConfig1 := &NFDiscovryConfig.Servers[0]
	if apiRootVar, exists := serverConfig1.Variables["apiRoot"]; exists {
		apiRootVar.DefaultValue = SMF_Self().NrfUri
		serverConfig1.Variables["apiRoot"] = apiRootVar
	}
	smfContext.NFDiscoveryClient = Nnrf_NFDiscovery.NewAPIClient(NFDiscovryConfig)

	smfContext.ULCLSupport = configuration.ULCL

	smfContext.SupportedPDUSessionType = IPV4

	smfContext.EnableNrfCaching = configuration.EnableNrfCaching

	if configuration.EnableNrfCaching {
		if configuration.NrfCacheEvictionInterval == 0 {
			smfContext.NrfCacheEvictionInterval = time.Duration(900) // 15 mins
		} else {
			smfContext.NrfCacheEvictionInterval = time.Duration(configuration.NrfCacheEvictionInterval)
		}
	}

	smfContext.PCSCFInfo = PCSCFInfo(configuration.PCSCFInfo)

	logger.CtxLog.Infof("SMF Context PCSCF Info: %v", smfContext.PCSCFInfo)

	smfContext.PodIp = os.Getenv("POD_IP")

	return &smfContext
}

func InitSMFUERouting(routingConfig *factory.RoutingConfig) {
	if !smfContext.ULCLSupport {
		logger.CtxLog.Warnln("ULCL is not enabled, skip initializing UERoutingManager")
		return
	}

	if routingConfig == nil {
		logger.CtxLog.Errorln("configuration needs the routing config")
		return
	}

	if info := routingConfig.Info; info != nil {
		logger.CtxLog.Infof("ue routing config Info: Version[%s] Description[%s]", info.Version, info.Description)
	}

	smfContext.Lock()
	defer smfContext.Unlock()
	smfContext.ueRoutingConfig = routingConfig
	smfContext.UeRoutingManager = NewUERoutingManager()
	// The topology normally arrives later, from the configuration service, and UpdateSmfContext
	// builds the paths then. Building here covers a topology that is already present.
	smfContext.rebuildUERoutingLocked()
}

// rebuildUERoutingLocked builds the pre-configured paths of the UE routing configuration against
// the current user plane topology and replaces those the routing manager holds. The topology is
// supplied, and can change, at runtime, so paths built against an earlier one may name a UPF
// that has since gone, or miss one that has since come. A session already established keeps the
// paths it was given; a new one gets the rebuilt paths. The caller holds the context write lock.
func (smfCtxt *SMFContext) rebuildUERoutingLocked() {
	if !smfCtxt.ULCLSupport || smfCtxt.ueRoutingConfig == nil || smfCtxt.UeRoutingManager == nil {
		return
	}
	routingInfos := smfCtxt.ueRoutingConfig.UERoutingInfo
	upi := smfCtxt.UserPlaneInformation
	pathPool := make(map[string]*UEPreConfigPaths)
	defer func() { smfCtxt.UeRoutingManager.replace(pathPool) }()

	if len(routingInfos) == 0 {
		logger.CtxLog.Warnln("ULCL is enabled but the UE routing configuration lists no subscriber: the uplink classifier is inactive")
		return
	}
	var configuredUPFs []string
	if upi != nil {
		for name, node := range upi.UPNodes {
			if node != nil && node.Type == UPNODE_UPF {
				configuredUPFs = append(configuredUPFs, name)
			}
		}
		slices.Sort(configuredUPFs)
	}
	if len(configuredUPFs) == 0 {
		logger.CtxLog.Infof("ULCL is enabled: the pre-configured paths of %d subscriber(s) are built once the user plane is configured", len(routingInfos))
		return
	}

	for _, routingInfo := range routingInfos {
		if routingInfo == nil {
			continue
		}
		supi := routingInfo.SUPI
		uePreConfigPaths, err := NewUEPreConfigPaths(upi, supi, routingInfo.PathList)
		if err != nil {
			logger.CtxLog.Warnf("failed to initialize pre-config paths for SUPI %s: %v", supi, err)
			continue
		}
		pathPool[supi] = uePreConfigPaths
	}

	switch built := len(pathPool); {
	case built == 0:
		logger.CtxLog.Errorf("ULCL is enabled but the pre-configured paths of none of the %d subscriber(s) "+
			"could be built against the configured UPFs %v: the uplink classifier is inactive",
			len(routingInfos), configuredUPFs)
	case built < len(routingInfos):
		logger.CtxLog.Warnf("ULCL is enabled: built the pre-configured paths of %d of %d subscriber(s); "+
			"the others are served without the uplink classifier", built, len(routingInfos))
	default:
		logger.CtxLog.Infof("ULCL is enabled: built the pre-configured paths of %d subscriber(s)", built)
	}
}

func SMF_Self() *SMFContext {
	return &smfContext
}

func GetUserPlaneInformation() *UserPlaneInformation {
	smfContext.RLock()
	defer smfContext.RUnlock()
	return smfContext.UserPlaneInformation
}

// Clear discards the slice and user plane configuration. The caller must not
// hold the context lock; a caller that does uses clearLocked.
func (smfCtxt *SMFContext) Clear() {
	smfCtxt.Lock()
	defer smfCtxt.Unlock()
	smfCtxt.clearLocked()
}

// clearLocked is Clear for a caller that already holds the context write lock.
func (smfCtxt *SMFContext) clearLocked() {
	smfCtxt.SnssaiInfos = nil
	if smfCtxt.UserPlaneInformation == nil {
		smfCtxt.UserPlaneInformation = &UserPlaneInformation{}
	}
	smfCtxt.UserPlaneInformation.Reset()
	smfCtxt.rebuildUERoutingLocked()
}

func buildSnssaiSmfInfo(sm *nfConfigApi.SessionManagement, staticIpInfo []factory.StaticIpInfo) SnssaiSmfInfo {
	apiPlmnId := sm.GetPlmnId()
	apiSnssai := sm.GetSnssai()
	info := SnssaiSmfInfo{
		PlmnId:   models.PlmnId{Mcc: apiPlmnId.GetMcc(), Mnc: apiPlmnId.GetMnc()},
		Snssai:   SNssai{Sst: apiSnssai.GetSst(), Sd: apiSnssai.GetSd()},
		DnnInfos: map[string]*SnssaiSmfDnnInfo{},
	}

	for _, ipdomain := range sm.GetIpDomain() {
		dnn := ipdomain.DnnName
		if _, exists := info.DnnInfos[dnn]; exists {
			logger.CtxLog.Warnf("duplicate DNN %s in IP domain config; overriding", dnn)
		}
		dnnInfo := &SnssaiSmfDnnInfo{MTU: uint16(ipdomain.GetMtu())}
		if ip := net.ParseIP(ipdomain.GetDnsIpv4()); ip != nil {
			dnnInfo.DNS.IPv4Addr = ip
		}
		if pcscf := ipdomain.GetPcscfIpv4(); pcscf != "" {
			if ip := net.ParseIP(pcscf).To4(); ip != nil {
				dnnInfo.PCSCFIPv4 = ip
			} else {
				logger.CtxLog.Warnf("invalid P-CSCF IPv4 address %s for DNN %s", pcscf, dnn)
			}
		}
		if subnet := ipdomain.GetUeSubnet(); subnet != "" {
			allocator, err := newIPAllocator(subnet, ueAddresses.forDnn(info.Snssai, dnn))
			if err != nil {
				logger.CtxLog.Warnf("invalid subnet %s for DNN %s: %v", subnet, dnn, err)
			} else {
				dnnInfo.UeIPAllocator = allocator
				reserveStaticIpsIfNeeded(allocator, staticIpInfo, dnn)
			}
		}
		info.DnnInfos[dnn] = dnnInfo
	}
	if len(info.DnnInfos) == 0 {
		logger.CtxLog.Warnf("no DNN info available for SNSSAI: %+v", info.Snssai)
	}

	return info
}

func reserveStaticIpsIfNeeded(allocator *IPAllocator, static []factory.StaticIpInfo, dnn string) {
	if static == nil {
		return
	}
	for _, s := range static {
		if s.Dnn == dnn {
			allocator.ReserveStaticIps(&s.ImsiIpInfo)
		}
	}
}

func UpdateSmfContext(smContext *SMFContext, newConfig []nfConfigApi.SessionManagement) error {
	smContext.Lock()
	defer smContext.Unlock()
	logger.CtxLog.Infoln("processing config update from polling service")
	if len(newConfig) == 0 {
		logger.CtxLog.Warnln("received empty session management config, clearing slice and user plane configuration")
		smContext.clearLocked()
		return nil
	}
	updatedUserPlaneInfo := BuildUserPlaneInformationFromSessionManagement(smContext.UserPlaneInformation, newConfig)
	if updatedUserPlaneInfo == nil {
		return fmt.Errorf("failed to build updated UserPlaneInformation from session management config")
	}
	smContext.UserPlaneInformation = updatedUserPlaneInfo
	smContext.rebuildUERoutingLocked()

	var snssaiInfos []SnssaiSmfInfo
	for _, sm := range newConfig {
		snssaiInfo := buildSnssaiSmfInfo(&sm, smContext.StaticIpInfo)
		if len(snssaiInfo.DnnInfos) == 0 {
			logger.CtxLog.Warnf("DnnInfos is empty for SnssaiSmfInfo config: %+v", sm)
			continue
		}
		snssaiInfos = append(snssaiInfos, snssaiInfo)
	}
	smContext.SnssaiInfos = snssaiInfos
	logger.CtxLog.Debugf("SMF context updated from dynamic session management config successfully")
	return nil
}

func (smfCtxt *SMFContext) InitDrsm() error {
	podname := os.Getenv("HOSTNAME")
	podip := os.Getenv("POD_IP")
	podId := drsm.PodId{PodName: podname, PodInstance: smfCtxt.NfInstanceID, PodIp: podip}
	dbName := "sdcore_smf"
	dbUrl := "mongodb://mongodb-headless:27017/?replicaSet=rs0"

	if factory.SmfConfig.Configuration.Mongodb.Url != "" {
		dbUrl = factory.SmfConfig.Configuration.Mongodb.Url
	}

	if factory.SmfConfig.Configuration.SmfDbName != "" {
		dbName = factory.SmfConfig.Configuration.SmfDbName
	}

	logger.CfgLog.Infof("initialising drsm name [%v]", dbName)

	opt := &drsm.Options{ResIdSize: 24, Mode: drsm.ResourceClient}
	db := drsm.DbInfo{Url: dbUrl, Name: dbName}

	// for local FSEID
	if drsmCtxt, err := drsm.InitDRSM("fseid", podId, db, opt); err == nil {
		smfCtxt.DrsmCtxts.SeidPool = drsmCtxt
	} else {
		return err
	}

	return nil
}

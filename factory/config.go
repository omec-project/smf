// SPDX-FileCopyrightText: 2022-present Intel Corporation
// SPDX-FileCopyrightText: 2021 Open Networking Foundation <info@opennetworking.org>
// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0

/*
 * SMF Configuration Factory
 */

package factory

import (
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/omec-project/openapi/v2/models"
	utilLogger "github.com/omec-project/util/logger"
)

const (
	SMF_EXPECTED_CONFIG_VERSION        = "1.0.0"
	UE_ROUTING_EXPECTED_CONFIG_VERSION = "1.0.0"
)

type Config struct {
	Info          *Info              `yaml:"info"`
	Configuration *Configuration     `yaml:"configuration"`
	Logger        *utilLogger.Logger `yaml:"logger"`
	CfgLocation   string
}

type Info struct {
	Version     string `yaml:"version,omitempty"`
	Description string `yaml:"description,omitempty"`
}

const (
	SMF_DEFAULT_IPV4     = "127.0.0.2"
	SMF_DEFAULT_PORT     = "8000"
	SMF_DEFAULT_PORT_INT = 8000
)

const DEFAULT_PFCP_PORT = 8805

type Mongodb struct {
	Name string `yaml:"name"`
	Url  string `yaml:"url"`
}

type KafkaInfo struct {
	EnableKafka *bool  `yaml:"enableKafka,omitempty"`
	BrokerUri   string `yaml:"brokerUri,omitempty"`
	Topic       string `yaml:"topicName,omitempty"`
	BrokerPort  int    `yaml:"brokerPort,omitempty"`
}

type Configuration struct {
	Mongodb                  *Mongodb          `yaml:"mongodb,omitempty"`
	PFCP                     *PFCP             `yaml:"pfcp,omitempty"`
	Sbi                      *Sbi              `yaml:"sbi,omitempty"`
	NrfUri                   string            `yaml:"nrfUri,omitempty"`
	WebuiUri                 string            `yaml:"webuiUri"`
	Charging                 *Charging         `yaml:"charging,omitempty"`
	SmfName                  string            `yaml:"smfName,omitempty"`
	SmfDbName                string            `yaml:"smfDBName,omitempty"`
	StaticIpInfo             []StaticIpInfo    `yaml:"staticIpInfo"`
	ServiceNameList          []string          `yaml:"serviceNameList,omitempty"`
	EnterpriseList           map[string]string `yaml:"enterpriseList,omitempty"`
	KafkaInfo                KafkaInfo         `yaml:"kafkaInfo,omitempty"`
	NrfCacheEvictionInterval int               `yaml:"nrfCacheEvictionInterval"`
	DebugProfilePort         int               `yaml:"debugProfilePort,omitempty"`
	EnableNrfCaching         bool              `yaml:"enableNrfCaching"`
	EnableDbStore            bool              `yaml:"enableDBStore,omitempty"`
	EnableUpfAdapter         bool              `yaml:"enableUPFAdapter,omitempty"`
	ULCL                     bool              `yaml:"ulcl,omitempty"`
	PCSCFInfo                PCSCFInfo         `yaml:"pcscfInfos,omitempty"`
	T3591                    *TimerValue       `yaml:"t3591,omitempty"`
	// T3592 supervises the PDU SESSION RELEASE COMMAND (TS 24.501 subclause 6.3.3). Same shape and
	// same defaulting as T3591.
	T3592 *TimerValue `yaml:"t3592,omitempty"`
}

// TimerValue configures a NAS retransmission timer. It follows the shape the AMF uses for
// its own NAS timers so that operators meet one convention rather than two.
//
// ExpireTime left unset means "resolve automatically": the extended NAS-SM timer indication
// from the AMF if it arrives, and the terrestrial value from 3GPP TS 24.501 otherwise. Setting
// it is a deliberate operator override of that resolution, for deployments whose RAN does not
// advertise the information the indication is derived from.
type TimerValue struct {
	// Enable is a pointer so that an absent key means "on" rather than "off". With a plain bool
	// a configuration that set only expireTime would silently disable the timer, which is the
	// opposite of what writing a value expresses. This follows EnableKafka above.
	Enable        *bool         `yaml:"enable,omitempty"`
	ExpireTime    time.Duration `yaml:"expireTime"`
	MaxRetryTimes int           `yaml:"maxRetryTimes,omitempty"`
}

type StaticIpInfo struct {
	ImsiIpInfo map[string]string `yaml:"imsiIpInfo"`
	Dnn        string            `yaml:"dnn"`
}

type Sbi struct {
	Scheme       string `yaml:"scheme"`
	TLS          *TLS   `yaml:"tls"`
	RegisterIPv4 string `yaml:"registerIPv4,omitempty"` // IP that is registered at NRF.
	// IPv6Addr string `yaml:"ipv6Addr,omitempty"`
	BindingIPv4 string `yaml:"bindingIPv4,omitempty"` // IP used to run the server in the node.
	Port        int    `yaml:"port,omitempty"`
}

// Charging configures converged charging over Nchf_ConvergedCharging (TS 32.291). The CHF is
// found through NRF discovery; there is no configured CHF endpoint.
type Charging struct {
	// URR sets the reporting triggers of the usage reporting rule the SMF provisions per rating
	// group.
	URR *ChargingURR `yaml:"urr,omitempty"`
	// OnlineCharging, when present, makes online the charging method of a rating group whose
	// charging data sets neither flag, and sizes the units the SMF requests.
	OnlineCharging *ChargingOnline `yaml:"onlineCharging,omitempty"`
	// SessionVolumeLimitBytes and SessionTimeLimitSeconds are the data volume and time limits per
	// PDU session, and MaxChargingConditionChanges the limit of charging condition changes, of TS
	// 32.255 Table 5.2.1.4.1: reaching one reports the session's waiting usage to the CHF. Zero sets
	// none.
	SessionVolumeLimitBytes     uint64 `yaml:"sessionVolumeLimitBytes,omitempty"`
	SessionTimeLimitSeconds     uint32 `yaml:"sessionTimeLimitSeconds,omitempty"`
	MaxChargingConditionChanges int    `yaml:"maxChargingConditionChanges,omitempty"`
	// RequestTimeoutSeconds bounds one attempt of a request to the CHF, and the attempts of the
	// create at establishment together, as usage reported meanwhile waits for it (5 when unset).
	// The establishment does not wait for the create.
	// Retransmissions is how many times a request whose outcome is unknown is retried (2 when
	// unset).
	RequestTimeoutSeconds int  `yaml:"requestTimeoutSeconds,omitempty"`
	Retransmissions       *int `yaml:"retransmissions,omitempty"`
	// DefaultRatingGroup, when set, charges the traffic of a PCC rule that references no charging
	// data, and of a session with no PCC rule, on this rating group. Unset, that traffic is not
	// charged, as TS 29.512 Table 5.6.2.6-1 NOTE 7 has it for a rule without refChgData; setting it
	// is a deliberate departure from that NOTE.
	DefaultRatingGroup uint32 `yaml:"defaultRatingGroup,omitempty"`
	Enable             bool   `yaml:"enable"`
}

// ChargingURR sets the reporting triggers of each rating group's usage reporting rule (TS 29.244
// clause 5.2.2.2.1): the UPF reports a rating group's usage once it reaches the volume threshold,
// and once it has had traffic for the time threshold. These are the locally configured data volume
// and data time limits per rating group of TS 32.255 Table 5.2.1.4.1. A threshold left unset sets
// no trigger; at least one must be set (see validateCharging).
type ChargingURR struct {
	VolumeThresholdBytes uint64 `yaml:"volumeThresholdBytes,omitempty"`
	TimeThresholdSeconds uint32 `yaml:"timeThresholdSeconds,omitempty"`
}

// ChargingOnline sizes the units requested for an online rating group: InitialQuotaBytes in the
// create, UpdateQuotaBytes in later requests. Zero leaves the size to the CHF.
type ChargingOnline struct {
	InitialQuotaBytes uint64 `yaml:"initialQuotaBytes,omitempty"`
	UpdateQuotaBytes  uint64 `yaml:"updateQuotaBytes,omitempty"`
}

// ChargingOnlineByDefault reports whether a rating group whose charging data sets neither the online
// nor the offline flag is charged online.
func (c *Configuration) ChargingOnlineByDefault() bool {
	return c != nil && c.Charging != nil && c.Charging.OnlineCharging != nil
}

// ChargingEnabled reports whether converged charging is configured on.
func (c *Configuration) ChargingEnabled() bool {
	return c != nil && c.Charging != nil && c.Charging.Enable
}

// DefaultRatingGroup is the rating group traffic that no charging data names is charged on, or 0
// when none is configured: that traffic is then not charged.
func (c *Configuration) DefaultRatingGroup() uint32 {
	if c == nil || c.Charging == nil {
		return 0
	}
	return c.Charging.DefaultRatingGroup
}

// validateCharging refuses a charging configuration that sets no reporting trigger. A URR must ask
// for at least one (TS 29.244 clause 8.2.19), and an offline rating group has no other: no quota
// is granted for it.
func (c *Configuration) validateCharging() error {
	if !c.ChargingEnabled() {
		return nil
	}
	if c.EnableUpfAdapter {
		return errors.New("charging is not supported with enableUPFAdapter: the adapter's datapath " +
			"handles no usage reporting rules")
	}
	if volume, seconds := c.ChargingThresholds(); volume == 0 && seconds == 0 {
		return errors.New("charging is enabled but sets neither charging.urr.volumeThresholdBytes nor " +
			"charging.urr.timeThresholdSeconds: a usage reporting rule needs a reporting trigger")
	}
	if rg := c.Charging.DefaultRatingGroup; rg > math.MaxInt32 {
		return fmt.Errorf("charging.defaultRatingGroup is %d; at most %d, the largest rating group the "+
			"openapi models carry (int32)", rg, math.MaxInt32)
	}
	if r := c.Charging.Retransmissions; r != nil && *r < 0 {
		return fmt.Errorf("charging.retransmissions is %d; it cannot be negative", *r)
	}
	if t := c.Charging.RequestTimeoutSeconds; t < 0 {
		return fmt.Errorf("charging.requestTimeoutSeconds is %d; it cannot be negative", t)
	}
	if n := c.Charging.MaxChargingConditionChanges; n < 0 {
		return fmt.Errorf("charging.maxChargingConditionChanges is %d; it cannot be negative", n)
	}
	return nil
}

// ChargingThresholds are the configured volume threshold, in octets, and time threshold, in
// seconds, of each rating group's usage reporting rule; zero sets none.
func (c *Configuration) ChargingThresholds() (volume uint64, seconds uint32) {
	if c == nil || c.Charging == nil || c.Charging.URR == nil {
		return 0, 0
	}
	return c.Charging.URR.VolumeThresholdBytes, c.Charging.URR.TimeThresholdSeconds
}

type TLS struct {
	PEM string `yaml:"pem,omitempty"`
	Key string `yaml:"key,omitempty"`
}

type PFCP struct {
	Addr string `yaml:"addr,omitempty"`
	Port uint16 `yaml:"port,omitempty"`
}

type Path struct {
	DestinationIP   string   `yaml:"DestinationIP,omitempty"`
	DestinationPort string   `yaml:"DestinationPort,omitempty"`
	UPF             []string `yaml:"UPF,omitempty"`
}

type UERoutingInfo struct {
	SUPI     string `yaml:"SUPI,omitempty"`
	AN       string `yaml:"AN,omitempty"`
	PathList []Path `yaml:"PathList,omitempty"`
}

// RouteProfID is string providing a Route Profile identifier.
type RouteProfID string

// RouteProfile maintains the mapping between RouteProfileID and ForwardingPolicyID of UPF
type RouteProfile struct {
	// Forwarding Policy ID of the route profile
	ForwardingPolicyID string `yaml:"forwardingPolicyID,omitempty"`
}

// PfdContent represents the flow of the application
type PfdContent struct {
	// Identifies a PFD of an application identifier.
	PfdID string `yaml:"pfdID,omitempty"`
	// Represents a 3-tuple with protocol, server ip and server port for
	// UL/DL application traffic.
	FlowDescriptions []string `yaml:"flowDescriptions,omitempty"`
	// Indicates a URL or a regular expression which is used to match the
	// significant parts of the URL.
	Urls []string `yaml:"urls,omitempty"`
	// Indicates an FQDN or a regular expression as a domain name matching
	// criteria.
	DomainNames []string `yaml:"domainNames,omitempty"`
}

// PfdDataForApp represents the PFDs for an application identifier
type PfdDataForApp struct {
	// Caching time for an application identifier.
	CachingTime *time.Time `yaml:"cachingTime,omitempty"`
	// Identifier of an application.
	AppID string `yaml:"applicationId"`
	// PFDs for the application identifier.
	Pfds []PfdContent `yaml:"pfds"`
}

type RoutingConfig struct {
	Info          *Info                        `yaml:"info"`
	UERoutingInfo []*UERoutingInfo             `yaml:"ueRoutingInfo"`
	RouteProf     map[RouteProfID]RouteProfile `yaml:"routeProfile,omitempty"`
	PfdDatas      []*PfdDataForApp             `yaml:"pfdDataForApp,omitempty"`
}

// UserPlaneInformation describe core network userplane information
type UserPlaneInformation struct {
	UPNodes map[string]UPNode `yaml:"up_nodes"`
	Links   []UPLink          `yaml:"links"`
}

// UPNode represent the user plane node
type UPNode struct {
	Type                 string                     `yaml:"type"`
	NodeID               string                     `yaml:"node_id"`
	ANIP                 string                     `yaml:"an_ip"`
	Dnn                  string                     `yaml:"dnn"`
	SNssaiInfos          []models.SnssaiUpfInfoItem `yaml:"sNssaiUpfInfos,omitempty"`
	InterfaceUpfInfoList []InterfaceUpfInfoItem     `yaml:"interfaces,omitempty"`
	Port                 uint16                     `yaml:"port"`
}

type InterfaceUpfInfoItem struct {
	NetworkInstance string                 `yaml:"networkInstance"`
	InterfaceType   models.UPInterfaceType `yaml:"interfaceType"`
	Endpoints       []string               `yaml:"endpoints"`
}

type UPLink struct {
	A string `yaml:"A"`
	B string `yaml:"B"`
}

type PCSCFInfo struct {
	IPv4Addr string `yaml:"ipv4,omitempty"`
	IPv6Addr string `yaml:"ipv6,omitempty"`
}

func (c *Config) GetVersion() string {
	if c.Info != nil && c.Info.Version != "" {
		return c.Info.Version
	}
	return ""
}

func (r *RoutingConfig) GetVersion() string {
	if r.Info != nil && r.Info.Version != "" {
		return r.Info.Version
	}
	return ""
}

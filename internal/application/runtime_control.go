package application

import (
	"luch/internal/domain"
	"time"
)

type RuntimeMode string

const (
	RuntimeModeNormal RuntimeMode = "normal"
	RuntimeModeTUN    RuntimeMode = "tun"
)

func (m RuntimeMode) Valid() bool {
	return m == RuntimeModeNormal || m == RuntimeModeTUN
}

type RuntimeHealth string

const (
	RuntimeHealthStarting        RuntimeHealth = "starting"
	RuntimeHealthReady           RuntimeHealth = "ready"
	RuntimeHealthDegraded        RuntimeHealth = "degraded"
	RuntimeHealthStopping        RuntimeHealth = "stopping"
	RuntimeHealthCleanupRequired RuntimeHealth = "cleanup-required"
)

type RoutingState string

const (
	RoutingInactive       RoutingState = "inactive"
	RoutingReady          RoutingState = "ready"
	RoutingUnavailable    RoutingState = "unavailable"
	RoutingDirectByPolicy RoutingState = "direct-by-policy"
	RoutingFailed         RoutingState = "failed"
)

type DNSPolicy string

const DNSPolicyUnchangedSystem DNSPolicy = "unchanged-system-dns"

type TUNResidueKind string

const (
	TUNResidueNone             TUNResidueKind = "none"
	TUNResidueStaleRecord      TUNResidueKind = "stale-record"
	TUNResidueOwned            TUNResidueKind = "owned"
	TUNResidueSuspicious       TUNResidueKind = "suspicious"
	TUNResidueInspectionFailed TUNResidueKind = "inspection-failed"
)

type StoppedTUNStatus struct {
	Kind             TUNResidueKind
	RecordPresent    bool
	InterfacePresent bool
	IPv4Routes       int
	IPv6Routes       int
}

// ActiveRuntime is the safe, credential-free snapshot exposed by the private
// local control protocol.
type ActiveRuntime struct {
	SSHState             string           `json:"ssh_state,omitempty"`
	SSHError             string           `json:"ssh_error,omitempty"`
	CredentialEndpointID string           `json:"credential_endpoint_id,omitempty"`
	Profile              string           `json:"profile,omitempty"`
	Route                domain.RouteMode `json:"route,omitempty"`
	LegacyRouting        bool             `json:"-"`
	LegacyVersion        int              `json:"-"`
	PolicyFingerprint    string           `json:"policy_fingerprint,omitempty"`
	RuleCount            int              `json:"rule_count,omitempty"`
	DefaultRoute         domain.RouteMode `json:"default_route,omitempty"`
	Source               string           `json:"source"`
	Server               string           `json:"server"`
	EndpointID           string           `json:"endpoint_id"`
	Port                 int              `json:"port"`
	XrayPath             string           `json:"xray_path"`
	StartedAt            time.Time        `json:"started_at"`
	Mode                 RuntimeMode      `json:"mode"`
	Health               RuntimeHealth    `json:"health"`
	TUNInterface         string           `json:"tun_interface,omitempty"`
	IPv4Routing          RoutingState     `json:"ipv4_routing,omitempty"`
	IPv6Routing          RoutingState     `json:"ipv6_routing,omitempty"`
	DNSPolicy            DNSPolicy        `json:"dns_policy,omitempty"`
}

type RuntimeControl interface {
	RunForeground() error
	Start(RuntimeMode) (ActiveRuntime, error)
	Stop() error
	Reload() (ActiveRuntime, error)
	ApplySelection(string) (*ActiveRuntime, error)
	Active() (*ActiveRuntime, error)
	StoppedTUNStatus() (StoppedTUNStatus, error)
	Logs() (string, error)
}

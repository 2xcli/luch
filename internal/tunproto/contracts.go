package tunproto

import (
	"errors"
	"net/netip"
)

const (
	HelperPath       = "/usr/libexec/luch/luch-tun-helper"
	HelperGroup      = "luch"
	InterfaceName    = "luch0"
	InterfaceMTU     = 1500
	RoutePriority    = 50
	ProtocolVersion  = 1
	MaxProtocolBytes = 1024
)

type AddressFamilies struct {
	IPv4 bool `json:"ipv4"`
	IPv6 bool `json:"ipv6"`
}

func (f AddressFamilies) Validate() error {
	if !f.IPv4 && !f.IPv6 {
		return errors.New("at least one address family is required")
	}
	return nil
}

type Plan struct {
	Families          AddressFamilies
	PhysicalInterface string
	PhysicalIndex     int
}

type Prepared struct {
	TransactionID  string
	InterfaceIndex int
}

type RouteIntent struct {
	Prefix   netip.Prefix
	Priority int
}

func Routes(families AddressFamilies) []RouteIntent {
	routes := make([]RouteIntent, 0, 4)
	if families.IPv4 {
		routes = append(routes,
			RouteIntent{Prefix: netip.MustParsePrefix("0.0.0.0/1"), Priority: RoutePriority},
			RouteIntent{Prefix: netip.MustParsePrefix("128.0.0.0/1"), Priority: RoutePriority},
		)
	}
	if families.IPv6 {
		routes = append(routes,
			RouteIntent{Prefix: netip.MustParsePrefix("::/1"), Priority: RoutePriority},
			RouteIntent{Prefix: netip.MustParsePrefix("8000::/1"), Priority: RoutePriority},
		)
	}
	return routes
}

type State struct {
	InterfacePresent bool
	Owned            bool
	IPv4Routes       int
	IPv6Routes       int
}

func (s State) Clean() bool {
	return !s.InterfacePresent && s.IPv4Routes == 0 && s.IPv6Routes == 0
}

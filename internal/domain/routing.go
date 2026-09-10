package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// RouteMode selects egress inside the local proxy, independently of capture.
type RouteMode string

const (
	RouteProxy  RouteMode = "proxy"
	RouteDirect RouteMode = "direct"
	RouteRules  RouteMode = "rules"
)

func (m RouteMode) Valid() bool { return m.ActionValid() || m == RouteRules }

func (m RouteMode) ActionValid() bool { return m == RouteProxy || m == RouteDirect }

// Effective preserves the proxy default for configurations without routing.
func (m RouteMode) Effective() RouteMode {
	if m == "" {
		return RouteProxy
	}
	return m
}

const (
	MaxRoutingRules  = 256
	MaxRuleValues    = 64
	MaxRoutingValues = 2048
)

// RoutingPolicy is user intent, independent of an engine's configuration.
// Normalize takes an owned snapshot before a policy crosses a runtime boundary.
type RoutingPolicy struct {
	Default RouteMode     `json:"default"`
	Rules   []RoutingRule `json:"rules"`
}

type RoutingRule struct {
	Name   string     `json:"name"`
	Match  RouteMatch `json:"match"`
	Action RouteMode  `json:"action"`
}

type RouteMatch struct {
	Domains        []string `json:"domains,omitempty"`
	DomainSuffixes []string `json:"domain_suffixes,omitempty"`
	IPs            []string `json:"ips,omitempty"`
	CIDRs          []string `json:"cidrs,omitempty"`
}

func (p *RoutingPolicy) Normalize() (*RoutingPolicy, error) {
	if p == nil {
		return nil, nil
	}
	if !p.Default.ActionValid() || p.Rules == nil {
		return nil, errors.New("routing policy requires default direct or proxy and a rules array")
	}
	if len(p.Rules) > MaxRoutingRules {
		return nil, fmt.Errorf("routing exceeds %d rules", MaxRoutingRules)
	}
	result := &RoutingPolicy{Default: p.Default, Rules: make([]RoutingRule, len(p.Rules))}
	names := make(map[string]bool, len(p.Rules))
	total := 0
	for i, rule := range p.Rules {
		if !ValidName(rule.Name) || names[rule.Name] {
			return nil, fmt.Errorf("routing rule %d requires a unique 1-32 character ASCII name", i+1)
		}
		names[rule.Name] = true
		if !rule.Action.ActionValid() {
			return nil, fmt.Errorf("routing rule %d requires action direct or proxy", i+1)
		}
		normalized := RoutingRule{Name: rule.Name, Action: rule.Action}
		kinds := 0
		for _, field := range []struct {
			name   string
			values []string
			dest   *[]string
		}{
			{"domains", rule.Match.Domains, &normalized.Match.Domains},
			{"domain_suffixes", rule.Match.DomainSuffixes, &normalized.Match.DomainSuffixes},
			{"ips", rule.Match.IPs, &normalized.Match.IPs},
			{"cidrs", rule.Match.CIDRs, &normalized.Match.CIDRs},
		} {
			if field.values == nil {
				continue
			}
			kinds++
			if len(field.values) == 0 || len(field.values) > MaxRuleValues {
				return nil, fmt.Errorf("routing rule %d %s requires 1-%d values", i+1, field.name, MaxRuleValues)
			}
			total += len(field.values)
			if total > MaxRoutingValues {
				return nil, fmt.Errorf("routing exceeds %d total values", MaxRoutingValues)
			}
			values := make([]string, len(field.values))
			seen := make(map[string]bool, len(values))
			for j, value := range field.values {
				value, err := normalizeRouteValue(field.name, value)
				if err != nil || seen[value] {
					return nil, fmt.Errorf("routing rule %d %s contains an invalid or duplicate value", i+1, field.name)
				}
				seen[value] = true
				values[j] = value
			}
			*field.dest = values
		}
		if kinds != 1 {
			return nil, fmt.Errorf("routing rule %d match requires exactly one matcher kind", i+1)
		}
		result.Rules[i] = normalized
	}
	return result, nil
}

func normalizeRouteValue(kind, value string) (string, error) {
	invalid := errors.New("invalid routing value")
	switch kind {
	case "ips":
		ip, err := netip.ParseAddr(value)
		if err != nil || ip.Zone() != "" || ip.Is4In6() {
			return "", invalid
		}
		return ip.String(), nil
	case "cidrs":
		prefix, err := netip.ParsePrefix(value)
		if err != nil || prefix.Addr().Is4In6() || prefix != prefix.Masked() {
			return "", invalid
		}
		return prefix.String(), nil
	default:
		for _, c := range []byte(value) {
			if c > 127 {
				return "", invalid
			}
		}
		value = strings.ToLower(strings.TrimSuffix(value, "."))
		if len(value) == 0 || len(value) > 253 {
			return "", invalid
		}
		if _, err := netip.ParseAddr(value); err == nil {
			return "", invalid
		}
		for _, label := range strings.Split(value, ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return "", invalid
			}
			for _, c := range []byte(label) {
				if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
					return "", invalid
				}
			}
		}
		return value, nil
	}
}

// UsesAction is conservative: even a shadowed rule requires its outbound.
func (p *RoutingPolicy) UsesAction(action RouteMode) bool {
	if p == nil {
		return false
	}
	if p.Default == action {
		return true
	}
	for _, rule := range p.Rules {
		if rule.Action == action {
			return true
		}
	}
	return false
}

// Fingerprint identifies normalized policy content without exposing rule lists.
func (p *RoutingPolicy) Fingerprint() string {
	if p == nil {
		return ""
	}
	data, _ := json.Marshal(p)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// SemanticFingerprint excludes labels while retaining rule order and actions.
func (p *RoutingPolicy) SemanticFingerprint() string {
	if p == nil {
		return ""
	}
	copy := *p
	copy.Rules = append([]RoutingRule{}, p.Rules...)
	for i := range copy.Rules {
		copy.Rules[i].Name = ""
	}
	return copy.Fingerprint()
}

package application

import (
	"testing"

	"luch/internal/domain"
)

func TestWholePolicyIdentityAndEffectiveEquality(t *testing.T) {
	p := &domain.RoutingPolicy{Default: domain.RouteDirect, Rules: []domain.RoutingRule{{Name: "one", Action: domain.RouteDirect, Match: domain.RouteMatch{Domains: []string{"a.test"}}}}}
	q, _ := p.Normalize()
	q.Rules[0].Match.Domains[0] = "b.test"
	a := RuntimeTarget{Settings: Settings{Port: 10808, Route: domain.RouteRules, Policy: p}}
	b := a
	b.Settings.Policy = q
	if a.Fingerprint() == b.Fingerprint() || a.EqualEffective(b) {
		t.Fatal("changed rule invisible")
	}
	for _, mode := range []domain.RouteMode{domain.RouteDirect, domain.RouteProxy} {
		a.Settings.Route = mode
		b.Settings.Route = mode
		if a.Fingerprint() == b.Fingerprint() || !a.EqualEffective(b) {
			t.Fatal("dormant rules affect runtime or disappear from consistency token")
		}
	}
	a.Settings.Route = domain.RouteRules
	b = a
	b.Selection.EndpointID = "different"
	b.Endpoint.Link = "different"
	if !a.EqualEffective(b) || a.Fingerprint() == b.Fingerprint() {
		t.Fatal("all-direct policy depends on unused selection")
	}
	q.Default = domain.RouteProxy
	a.Settings.Policy = q
	b.Settings.Policy = q
	if a.EqualEffective(b) || !a.Settings.NeedsProxy() {
		t.Fatal("proxy selection not required")
	}
	q.Default = domain.RouteDirect
	q.Rules[0].Action = domain.RouteProxy
	if !a.Settings.NeedsProxy() {
		t.Fatal("proxy rule not required")
	}
	if err := a.ValidateTUN(); err == nil {
		t.Fatal("TUN accepted rules")
	}
}

package domain

import (
	"fmt"
	"strings"
	"testing"
)

func TestRoutingNormalizationAndOwnedSnapshot(t *testing.T) {
	policy := &RoutingPolicy{Default: RouteProxy, Rules: []RoutingRule{
		{Name: "exception", Action: RouteProxy, Match: RouteMatch{Domains: []string{"LOGIN.Example.TEST."}}},
		{Name: "suffix", Action: RouteDirect, Match: RouteMatch{DomainSuffixes: []string{"Example.TEST", "localhost", "xn--bcher-kva.test"}}},
		{Name: "ip", Action: RouteDirect, Match: RouteMatch{IPs: []string{"2001:0db8::1", "192.0.2.1"}}},
		{Name: "subnet", Action: RouteDirect, Match: RouteMatch{CIDRs: []string{"2001:db8::/32", "192.0.2.0/24"}}},
	}}
	normalized, err := policy.Normalize()
	if err != nil {
		t.Fatal(err)
	}
	if normalized.Rules[0].Match.Domains[0] != "login.example.test" || normalized.Rules[2].Match.IPs[0] != "2001:db8::1" {
		t.Fatal("normalization failed")
	}
	again, err := normalized.Normalize()
	if err != nil || again.Fingerprint() != normalized.Fingerprint() {
		t.Fatal("identity is not stable")
	}
	policy.Rules[0].Match.Domains[0] = "changed.test"
	policy.Rules[1].Name = "changed"
	if normalized.Rules[0].Match.Domains[0] != "login.example.test" || normalized.Rules[1].Name != "suffix" {
		t.Fatal("snapshot aliases input")
	}
	if !normalized.UsesAction(RouteProxy) || !normalized.UsesAction(RouteDirect) {
		t.Fatal("missing required outbound")
	}
}

func TestRoutingRejectsInvalidAndDuplicateSelectorsWithoutEcho(t *testing.T) {
	for _, tc := range []struct{ kind, value string }{
		{"domains", ""}, {"domains", "*.secret.test"}, {"domains", "https://secret.test"}, {"domains", "secret.test:443"},
		{"domains", "192.0.2.1"}, {"domains", "::1"}, {"domains", "secret..test"}, {"domains", "-secret.test"},
		{"domains", "secret-.test"}, {"domains", "secret.test.."}, {"domains", "bücher.test"}, {"domains", "K.test"},
		{"domains", strings.Repeat("a", 64) + ".test"}, {"domains", strings.Repeat("a.", 127) + "a"},
		{"ips", "secret.test"}, {"ips", "fe80::1%eth0"}, {"ips", "::ffff:192.0.2.1"}, {"ips", "192.000.2.1"},
		{"cidrs", "192.0.2.1/24"}, {"cidrs", "2001:db8::1/32"}, {"cidrs", "::ffff:c000:200/120"}, {"cidrs", "secret.test/24"},
	} {
		t.Run(tc.kind+"/"+tc.value, func(t *testing.T) {
			match := RouteMatch{}
			switch tc.kind {
			case "domains":
				match.Domains = []string{tc.value}
			case "ips":
				match.IPs = []string{tc.value}
			case "cidrs":
				match.CIDRs = []string{tc.value}
			}
			_, err := (&RoutingPolicy{Default: RouteProxy, Rules: []RoutingRule{{Name: "test", Action: RouteDirect, Match: match}}}).Normalize()
			if err == nil {
				t.Fatal("accepted invalid selector")
			}
			if strings.Contains(err.Error(), "secret") {
				t.Fatal("echoed destination")
			}
		})
	}
	for _, match := range []RouteMatch{
		{}, {Domains: []string{}}, {Domains: []string{"a.test"}, IPs: []string{"192.0.2.1"}},
		{Domains: []string{"a.test", "A.TEST."}}, {IPs: []string{"2001:db8::1", "2001:0db8::1"}},
	} {
		if _, err := (&RoutingPolicy{Default: RouteProxy, Rules: []RoutingRule{{Name: "test", Action: RouteDirect, Match: match}}}).Normalize(); err == nil {
			t.Fatal("accepted invalid match")
		}
	}
}

func TestRoutingGrammarAndLimits(t *testing.T) {
	base := RoutingRule{Name: "one", Action: RouteDirect, Match: RouteMatch{Domains: []string{"a.test"}}}
	for _, p := range []*RoutingPolicy{
		{Default: RouteRules, Rules: []RoutingRule{}}, {Default: RouteDirect},
		{Default: RouteDirect, Rules: []RoutingRule{base, base}},
		{Default: RouteDirect, Rules: []RoutingRule{{Name: "bad name", Action: RouteDirect, Match: base.Match}}},
		{Default: RouteDirect, Rules: []RoutingRule{{Name: "one", Action: RouteRules, Match: base.Match}}},
	} {
		if _, err := p.Normalize(); err == nil {
			t.Fatal("accepted invalid grammar")
		}
	}
	for _, tc := range []struct {
		rules, values int
		valid         bool
	}{{0, 0, true}, {256, 1, true}, {257, 1, false}, {1, 64, true}, {1, 65, false}, {32, 64, true}, {33, 64, false}} {
		p := &RoutingPolicy{Default: RouteDirect, Rules: make([]RoutingRule, tc.rules)}
		for i := range p.Rules {
			r := base
			r.Name = fmt.Sprintf("r%d", i)
			r.Match.Domains = make([]string, tc.values)
			for j := range r.Match.Domains {
				r.Match.Domains[j] = fmt.Sprintf("d%d.test", j)
			}
			p.Rules[i] = r
		}
		_, err := p.Normalize()
		if (err == nil) != tc.valid {
			t.Fatalf("rules=%d values=%d: %v", tc.rules, tc.values, err)
		}
	}
}

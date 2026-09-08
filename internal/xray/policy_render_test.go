package xray

import (
	"bytes"
	"encoding/json"
	"testing"

	"luch/internal/application"
	"luch/internal/domain"
	"luch/internal/protocol/vless"
)

func TestPolicyRenderingOrderFinalActionAndRequiredOutbounds(t *testing.T) {
	ep, err := vless.Parse("one", "vless://123e4567-e89b-42d3-a456-426614174000@127.0.0.1:12345?security=none&type=tcp")
	if err != nil {
		t.Fatal(err)
	}
	p := &domain.RoutingPolicy{Default: domain.RouteProxy, Rules: []domain.RoutingRule{
		{Name: "exception", Action: domain.RouteProxy, Match: domain.RouteMatch{Domains: []string{"LOGIN.Example.TEST."}}},
		{Name: "suffix", Action: domain.RouteDirect, Match: domain.RouteMatch{DomainSuffixes: []string{"Example.TEST."}}},
		{Name: "ip", Action: domain.RouteDirect, Match: domain.RouteMatch{IPs: []string{"2001:db8::1", "192.0.2.1"}}},
		{Name: "cidr", Action: domain.RouteProxy, Match: domain.RouteMatch{CIDRs: []string{"192.0.2.0/24"}}},
	}}
	target := application.RuntimeTarget{Endpoint: ep, Settings: application.Settings{Port: 10808, Route: domain.RouteRules, Policy: p}}
	data, err := RenderTarget(target)
	if err != nil {
		t.Fatal(err)
	}
	var got routedDocument
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got.Routing.DomainStrategy != "AsIs" || len(got.Routing.Rules) != 5 || len(got.Outbounds) != 2 || got.Outbounds[0].Tag != "proxy" {
		t.Fatal("wrong routing shape")
	}
	for i, action := range []string{"proxy", "direct", "direct", "proxy", "proxy"} {
		if got.Routing.Rules[i].OutboundTag != action || len(got.Routing.Rules[i].InboundTags) != 1 || got.Routing.Rules[i].InboundTags[0] != "local" {
			t.Fatalf("rule %d changed order/action", i)
		}
	}
	if got.Routing.Rules[0].Domains[0] != "full:login.example.test" || got.Routing.Rules[1].Domains[0] != "domain:example.test" {
		t.Fatal("wrong domain translation")
	}
	if len(got.Routing.Rules[0].Domains) != 2 || got.Routing.Rules[0].Domains[1] != "full:login.example.test." ||
		len(got.Routing.Rules[1].Domains) != 2 || got.Routing.Rules[1].Domains[1] != "domain:example.test." {
		t.Fatal("missing client DNS-dot spelling")
	}
	if len(got.Routing.Rules[4].IPs)+len(got.Routing.Rules[4].Domains) != 0 {
		t.Fatal("final rule is conditional")
	}
	for _, forbidden := range []string{`"dns"`, `"sniffing"`, `geosite:`, `geoip:`, `"ruleTag"`} {
		if bytes.Contains(data, []byte(forbidden)) {
			t.Fatalf("unexpected %s", forbidden)
		}
	}
	baseline, _ := Render(ep, 10808)
	target.Settings.Route = domain.RouteProxy
	override, err := RenderTarget(target)
	if err != nil || !bytes.Equal(baseline, override) {
		t.Fatal("dormant rules changed proxy rendering")
	}
	for _, action := range []domain.RouteMode{domain.RouteDirect, domain.RouteProxy} {
		target.Settings.Route = domain.RouteRules
		target.Settings.Policy = &domain.RoutingPolicy{Default: action, Rules: []domain.RoutingRule{}}
		if action == domain.RouteDirect {
			target.Endpoint = domain.Endpoint{}
		} else {
			target.Endpoint = ep
		}
		data, err := RenderTarget(target)
		if err != nil {
			t.Fatal(err)
		}
		got = routedDocument{}
		if err := json.Unmarshal(data, &got); err != nil {
			t.Fatal(err)
		}
		if len(got.Outbounds) != 1 || got.Outbounds[0].Tag != string(action) || len(got.Routing.Rules) != 1 || got.Routing.Rules[0].OutboundTag != string(action) {
			t.Fatal("empty rules failed final action")
		}
	}
}

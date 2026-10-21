package background

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"luch/internal/application"
	"luch/internal/domain"
	"luch/internal/storage"
	"luch/internal/xray"
)

func fixturePolicy(destination string, action domain.RouteMode) *domain.RoutingPolicy {
	return &domain.RoutingPolicy{Default: domain.RouteDirect, Rules: []domain.RoutingRule{{Name: "first", Action: action, Match: domain.RouteMatch{Domains: []string{destination}}}}}
}

func writeFixturePolicy(t *testing.T, f *backgroundFixture, mode domain.RouteMode, policy *domain.RoutingPolicy) {
	t.Helper()
	config, err := f.settings.Read()
	if err != nil {
		t.Fatal(err)
	}
	config.Routing = &storage.RoutingConfig{Version: 2, Mode: mode, RoutingPolicy: policy}
	data, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.paths.ConfigFile, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestPolicyLifecycleOverridesStaleApplyAndExactRollback(t *testing.T) {
	f := newBackgroundFixture(t, "one.example", freePort(t))
	p := fixturePolicy("first.test", domain.RouteDirect)
	writeFixturePolicy(t, f, domain.RouteRules, p)
	ready, done := f.startManager(t)
	defer stopRouteFixture(t, f, done)
	control := NewController(f.paths, f.service, nil, nil)
	if ready.Active.Route != domain.RouteProxy || ready.Active.Profile != "rules" || ready.Active.RuleCount != 1 || ready.Active.EndpointID != "" || ready.Active.PolicyFingerprint != p.Fingerprint() {
		t.Fatal("incorrect active policy summary")
	}
	if _, err := f.service.AddManual("bad", testLink("fail.example", "bad")); err != nil {
		t.Fatal(err)
	}
	use, err := f.service.UseAndApply("manual", 2, control)
	if err != nil || !use.Active.StartedAt.Equal(ready.Active.StartedAt) {
		t.Fatalf("all-direct selection restarted: %v", err)
	}
	oldHash := fixtureFingerprint(t, f)
	q := fixturePolicy("second.test", domain.RouteDirect)
	writeFixturePolicy(t, f, domain.RouteRules, q)
	response, err := f.client.callRequest(controlRequest{Version: controlProtocolVersion, Command: "route", ExpectedTarget: oldHash})
	if err == nil || response.Active.PolicyFingerprint != p.Fingerprint() || !response.Active.StartedAt.Equal(ready.Active.StartedAt) {
		t.Fatal("stale rule apply changed runtime")
	}
	result, err := f.service.SetRoute(domain.RouteRules, control)
	if err != nil || result.Unchanged || result.Active.PolicyFingerprint != q.Fingerprint() {
		t.Fatalf("changed policy not applied: %v", err)
	}
	before, _ := os.ReadFile(f.paths.XrayConfig)
	// Candidate references a failing proxy; restoration must use the old whole policy.
	writeFixturePolicy(t, f, domain.RouteRules, fixturePolicy("new.test", domain.RouteProxy))
	result, err = f.service.SetRoute(domain.RouteRules, control)
	if err == nil || !strings.Contains(err.Error(), "previous runtime restored") || result.Active.PolicyFingerprint != q.Fingerprint() {
		t.Fatalf("rollback: %+v %v", result, err)
	}
	after, _ := os.ReadFile(f.paths.XrayConfig)
	if !bytes.Equal(before, after) {
		t.Fatal("rollback used saved policy instead of old policy")
	}
	settings, _ := f.service.Settings()
	if settings.MatchesActiveRoute(result.Active) {
		t.Fatal("failed policy reported applied")
	}
	// Override keeps even proxy-requiring dormant rules, then editing them is a no-op.
	result, err = f.service.SetRoute(domain.RouteDirect, control)
	if err != nil {
		t.Fatal(err)
	}
	started := result.Active.StartedAt
	writeFixturePolicy(t, f, domain.RouteDirect, fixturePolicy("dormant.test", domain.RouteProxy))
	result, err = f.service.SetRoute(domain.RouteDirect, control)
	if err != nil || !result.Unchanged || !result.Active.StartedAt.Equal(started) {
		t.Fatalf("dormant policy restarted: %v", err)
	}
	if _, err := f.service.UseAndApply("manual", 1, control); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []domain.RouteMode{domain.RouteProxy, domain.RouteRules} {
		result, err = f.service.SetRoute(mode, control)
		if err != nil {
			t.Fatal(err)
		}
		config, _ := f.settings.Read()
		if config.Routing.Rules[0].Match.Domains[0] != "dormant.test" {
			t.Fatal("override lost saved rules")
		}
	}
	if result.Active.PolicyFingerprint != fixturePolicy("dormant.test", domain.RouteProxy).Fingerprint() {
		t.Fatal("reactivation used wrong rules")
	}
	// Malformed external edit must leave the active child and policy untouched.
	started = result.Active.StartedAt
	if err := os.WriteFile(f.paths.ConfigFile, []byte(`{"routing":{"version":2,"mode":"rules","default":"direct","rules":null}}`), 0600); err != nil {
		t.Fatal(err)
	}
	response, err = f.client.call("reload")
	if err == nil || response.Active == nil || !response.Active.StartedAt.Equal(started) {
		t.Fatal("invalid policy disturbed active runtime")
	}
}

func TestPolicyEmptyCatalogPersistenceAndTUNRequiresServer(t *testing.T) {
	f := newBackgroundFixture(t, "one.example", freePort(t))
	if err := f.service.RemoveManual("one"); err != nil {
		t.Fatal(err)
	}
	p := fixturePolicy("direct.test", domain.RouteDirect)
	writeFixturePolicy(t, f, domain.RouteRules, p)
	for i := 0; i < 2; i++ {
		ready, done := f.startManager(t)
		if ready.Active.PolicyFingerprint != p.Fingerprint() {
			t.Fatal("policy not retained")
		}
		stopRouteFixture(t, f, done)
	}
	backend := &fakeTUNBackend{}
	m := &manager{service: f.service, runtime: xray.NewRuntime(f.paths.RuntimeDir, f.paths.XrayConfig, nil, nil), paths: f.paths, log: f.log, mode: application.RuntimeModeTUN, tunBackend: backend}
	if err := m.serve(nil); err == nil || !strings.Contains(err.Error(), "no endpoint selected") || backend.prepareCalls != 0 {
		t.Fatalf("TUN accepted missing server: %v", err)
	}
	writeFixturePolicy(t, f, domain.RouteDirect, fixturePolicy("proxy.test", domain.RouteProxy))
	before, _ := os.ReadFile(f.paths.ConfigFile)
	if _, err := f.service.SetRoute(domain.RouteRules, NewController(f.paths, f.service, nil, nil)); err == nil {
		t.Fatal("proxy rules accepted missing selection")
	}
	after, _ := os.ReadFile(f.paths.ConfigFile)
	if !bytes.Equal(before, after) {
		t.Fatal("missing selection changed mode")
	}
}

func TestPolicyTUNReloadIgnoresDormantRulesWithoutNewHelperWork(t *testing.T) {
	f := newBackgroundFixture(t, "one.example", freePort(t))
	backend := &fakeTUNBackend{}
	ready, done := startTUNManager(t, f, backend)
	defer stopRouteFixture(t, f, done)
	writeFixturePolicy(t, f, domain.RouteProxy, fixturePolicy("direct.test", domain.RouteDirect))
	before, _ := os.ReadFile(f.paths.ConfigFile)
	if _, err := f.service.SetRoute(domain.RouteRules, NewController(f.paths, f.service, nil, nil)); err == nil {
		t.Fatal("active TUN allowed rules mutation")
	}
	after, _ := os.ReadFile(f.paths.ConfigFile)
	if !bytes.Equal(before, after) {
		t.Fatal("TUN guard changed config")
	}
	writeFixturePolicy(t, f, domain.RouteRules, fixturePolicy("direct.test", domain.RouteDirect))
	response, err := f.client.call("reload")
	if err != nil || response.Active == nil || !response.Active.StartedAt.Equal(ready.Active.StartedAt) || backend.prepareCalls != 1 || response.Active.Profile != "" {
		t.Fatalf("TUN rules reload: %v", err)
	}
}

func TestPolicyControlSummaryBoundedAndValidated(t *testing.T) {
	p := fixturePolicy("private.test", domain.RouteProxy)
	active := activeRuntime(application.RuntimeTarget{Settings: application.Settings{Route: domain.RouteRules, Policy: p}}, application.RuntimeModeNormal)
	data, err := json.Marshal(controlResponse{Version: controlProtocolVersion, OK: true, Active: &active})
	if err != nil {
		t.Fatal(err)
	}
	if len(data) >= maxControlMessage || bytes.Contains(data, []byte("private.test")) || bytes.Contains(data, []byte("first")) {
		t.Fatal("policy leaked into control frame")
	}
	if err := validateActivePolicy(active); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*application.ActiveRuntime){
		func(a *application.ActiveRuntime) { a.RuleCount = 257 }, func(a *application.ActiveRuntime) { a.RuleCount = -1 },
		func(a *application.ActiveRuntime) { a.DefaultRoute = domain.RouteRules }, func(a *application.ActiveRuntime) { a.PolicyFingerprint = "bad" },
		func(a *application.ActiveRuntime) { a.Route = domain.RouteDirect }, func(a *application.ActiveRuntime) { a.Mode = application.RuntimeModeTUN },
	} {
		copy := active
		mutate(&copy)
		if err := validateActivePolicy(copy); err == nil {
			t.Fatal("accepted invalid active summary")
		}
	}
}

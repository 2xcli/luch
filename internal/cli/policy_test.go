package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"luch/internal/application"
	"luch/internal/domain"
	"luch/internal/storage"
)

func TestPolicyCLIActivationSummaryOverridesAndFailedApply(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "config.json")
	policy := &domain.RoutingPolicy{Default: domain.RouteDirect, Rules: []domain.RoutingRule{{Name: "private-rule", Action: domain.RouteDirect, Match: domain.RouteMatch{Domains: []string{"private.test"}}}}}
	config := storage.DefaultConfig()
	config.Routing = &storage.RoutingConfig{Version: 2, Mode: domain.RouteDirect, RoutingPolicy: policy}
	write := func() {
		t.Helper()
		data, err := json.Marshal(config)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write()
	store := storage.NewStore(storage.Paths{DataDir: filepath.Join(root, "data"), StateFile: filepath.Join(root, "data", "state.json")})
	service := application.NewService(store, nil, nil, nil, nil, storage.NewConfigStore(path))
	out := &bytes.Buffer{}
	a := New(service, strings.NewReader(""), out, &bytes.Buffer{}, "test", nil)
	control := &routeTestControl{}
	a.control = control
	if err := a.Run([]string{"route", "rules"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "remains stopped") {
		t.Fatal(out.String())
	}
	control.active = &application.ActiveRuntime{Route: domain.RouteProxy, Profile: "rules", Mode: application.RuntimeModeNormal, RuleCount: 1, DefaultRoute: domain.RouteDirect, PolicyFingerprint: policy.Fingerprint(), Port: 10808, XrayPath: "xray", StartedAt: time.Now()}
	for _, command := range []string{"route", "status"} {
		out.Reset()
		if err := a.Run([]string{command}); err != nil {
			t.Fatal(err)
		}
		wants := []string{"Configured mode: proxy", "Active mode: proxy", "Routing profile: rules", "Active profile: rules (1 rules", "default: direct"}
		if command == "status" {
			wants = []string{"Route: proxy", "Profile: rules (1 rule, default: direct)"}
		}
		for _, want := range wants {
			if !strings.Contains(out.String(), want) {
				t.Fatalf("missing %q: %s", want, out)
			}
		}
		if command == "status" {
			for _, unwanted := range []string{"Configured mode:", "Active mode:", "Routing profile:", "Active profile:", "Xray: xray"} {
				if strings.Contains(out.String(), unwanted) {
					t.Fatalf("redundant %q: %s", unwanted, out)
				}
			}
		}
		if strings.Contains(out.String(), "private") {
			t.Fatal("summary leaked policy")
		}
	}
	config.Routing.Mode = domain.RouteRules
	policy.Rules[0].Match.Domains[0] = "changed.test"
	write()
	out.Reset()
	if err := a.Run([]string{"route"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "pending apply") {
		t.Fatal("same-count policy change invisible")
	}
	control.apply = func(string) (*application.ActiveRuntime, error) { return control.active, os.ErrPermission }
	out.Reset()
	if err := a.Run([]string{"route", "rules"}); err == nil {
		t.Fatal("failed apply succeeded")
	}
	if !strings.Contains(out.String(), "apply did not complete") {
		t.Fatal(out.String())
	}
	control.active = nil
	out.Reset()
	if err := a.Run([]string{"route", "direct"}); err != nil {
		t.Fatal(err)
	}
	settings, err := service.Settings()
	if err != nil || settings.Policy.Rules[0].Match.Domains[0] != "changed.test" {
		t.Fatal("override lost policy")
	}
}

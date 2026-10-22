package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"luch/internal/application"
	"luch/internal/domain"
)

func TestTUNCLIUsesDormantProfileIndependently(t *testing.T) {
	a, _, out, errOut := newTestApp(t, "", cliTestLink)
	control := &fakeControl{}
	a.control = control
	for _, args := range [][]string{{"add", "home"}, {"use", "manual", "1"}, {"config", "migrate"}} {
		if err := a.Run(args); err != nil {
			t.Fatal(err)
		}
	}
	path, err := a.service.RoutingProfilePath("default")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("broken dormant profile"), 0600); err != nil {
		t.Fatal(err)
	}
	target, err := a.service.RuntimeTargetForMode(context.Background(), application.RuntimeModeTUN)
	if err != nil {
		t.Fatal(err)
	}
	active := application.ActiveRuntime{Mode: application.RuntimeModeTUN, Route: domain.RouteProxy,
		Health: application.RuntimeHealthDegraded, Source: target.Selection.Source, Server: target.Selection.Name,
		EndpointID: target.Selection.EndpointID, Port: target.Settings.Port, TUNInterface: "luch0",
		IPv4Routing: application.RoutingReady, IPv6Routing: application.RoutingUnavailable,
		DNSPolicy: application.DNSPolicyUnchangedSystem}
	control.startResult, control.reloadResult, control.active = active, active, &active
	for _, args := range [][]string{{"start", "--tun"}, {"reload"}, {"use", "manual", "1"}} {
		errOut.Reset()
		if err := a.Run(args); err != nil {
			t.Fatal(args, err)
		}
		if !strings.Contains(errOut.String(), "Startup HTTPS check timed out; TUN remains running") {
			t.Fatal("missing warning", args, errOut)
		}
	}
	out.Reset()
	if err := a.Run([]string{"status"}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Normal routing error:", "Route: proxy (all TUN traffic)", "Normal profile: default", "Startup HTTPS check: timed out"} {
		if !strings.Contains(out.String(), want) {
			t.Fatal("missing TUN status", want, out)
		}
	}
	if strings.Contains(out.String(), "Pending profile:") {
		t.Fatal("normal profile mislabeled pending for TUN", out)
	}
	out.Reset()
	if err := a.Run([]string{"route"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Normal profile: default") || strings.Contains(out.String(), "pending apply") {
		t.Fatal("route query contradicts TUN status", out)
	}
	if _, err := a.service.RuntimeTarget(); err == nil {
		t.Fatal("normal mode ignored invalid profile")
	}
}

func TestProfileFileCLIWorkflowAndValidity(t *testing.T) {
	a, _, out, _ := newTestApp(t, "", cliTestLink)
	control := &routeTestControl{}
	a.control = control
	run := func(args ...string) {
		t.Helper()
		out.Reset()
		if err := a.Run(args); err != nil {
			t.Fatal(args, err)
		}
	}
	run("add", "server")
	run("use", "manual", "1")
	run("config", "migrate")
	if out.Len() != 0 {
		t.Fatal("migration acknowledgement", out)
	}
	run("route", "add", "ru-direct")
	path, err := a.service.RoutingProfilePath("ru-direct")
	if err != nil {
		t.Fatal(err)
	}
	wantCreation := "Edit rules: " + path + "\nValidate: luch config validate\nSelect: luch route profile ru-direct\n"
	if out.String() != wantCreation {
		t.Fatal("incorrect creation instructions", out)
	}
	run("route", "path", "ru-direct")
	if out.String() != path+"\n" {
		t.Fatal("path output is not script-friendly", out)
	}
	content := `{"default":"proxy","rules":[{"name":"ru","match":{"domain_suffixes":["ru"]},"action":"direct"}]}`
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	run("route", "add", "broken")
	broken, _ := a.service.RoutingProfilePath("broken")
	if err := os.WriteFile(broken, []byte("not JSON"), 0600); err != nil {
		t.Fatal(err)
	}
	run("route", "profile")
	for _, want := range []string{"SELECTED", "VALIDITY", "broken", "invalid:", "ru-direct", "valid", path} {
		if !strings.Contains(out.String(), want) {
			t.Fatal(want, out)
		}
	}
	if err := a.Run([]string{"config", "validate"}); err == nil {
		t.Fatal("invalid file passed validation")
	}
	run("route", "profile", "ru-direct")
	if out.Len() != 0 {
		t.Fatal(out.String())
	}
	settings, err := a.service.Settings()
	if err != nil || settings.Profile != "ru-direct" {
		t.Fatal("profile selection did not persist", settings.Profile, err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, []byte(content)) {
		t.Fatal("selection rewrote user content")
	}
	if err := a.Run([]string{"route", "remove", "ru-direct"}); err == nil {
		t.Fatal("removed selected profile")
	}
	control.active = &application.ActiveRuntime{Mode: application.RuntimeModeNormal, Route: domain.RouteProxy, Profile: "default"}
	if err := a.Run([]string{"route", "remove", "default"}); err == nil {
		t.Fatal("removed still applied profile")
	}
	control.active = nil
	run("route", "remove", "broken")
	if out.Len() != 0 {
		t.Fatal("profile removal acknowledgement", out)
	}
	run("config", "validate")
	if out.Len() != 0 {
		t.Fatal("validation acknowledgement", out)
	}
	renamed := filepath.Join(filepath.Dir(path), "personal.json")
	if err := os.Rename(path, renamed); err != nil {
		t.Fatal(err)
	}
	run("route", "profile", "personal")
	run("route", "path")
	if out.String() != renamed+"\n" {
		t.Fatal(out.String())
	}
	run("route", "profile")
	if !strings.Contains(out.String(), "personal") || strings.Contains(out.String(), "ru-direct") {
		t.Fatal("filename rename was not discovered", out)
	}
}

func TestBrokenSelectedProfileStillShowsActiveStatusAndChecks(t *testing.T) {
	runner := &fakeRunner{}
	a, _, out, _ := newTestAppWith(t, "", cliTestLink, runner, nil)
	control := &routeTestControl{}
	a.control = control
	for _, args := range [][]string{{"add", "server"}, {"use", "manual", "1"}, {"config", "migrate"}} {
		if err := a.Run(args); err != nil {
			t.Fatal(err)
		}
	}
	settings, err := a.service.Settings()
	if err != nil {
		t.Fatal(err)
	}
	control.active = &application.ActiveRuntime{Mode: application.RuntimeModeNormal, Route: domain.RouteProxy, Profile: settings.Profile, DefaultRoute: domain.RouteProxy, PolicyFingerprint: settings.Policy.Fingerprint(), StartedAt: time.Now()}
	path, _ := a.service.RoutingProfilePath("")
	if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"status", "route"} {
		out.Reset()
		if err := a.Run([]string{command}); err == nil {
			t.Fatal("invalid selected profile reported success")
		}
		wants := []string{"Routing error:", "Active mode: proxy", "Active profile: default"}
		if command == "status" {
			wants = []string{"Routing error:", "Route: proxy", "Profile: default (0 rules, default: proxy)"}
		}
		for _, want := range wants {
			if !strings.Contains(out.String(), want) {
				t.Fatal("missing runtime diagnostics", want, out)
			}
		}
	}
	out.Reset()
	if err := a.Run([]string{"config", "show"}); err != nil {
		t.Fatal("base config inspection requires policy", err)
	}
	out.Reset()
	if err := a.Run([]string{"check"}); err != nil {
		t.Fatal("independent check requires main policy", err)
	}
	if runner.checks != 1 {
		t.Fatal("independent check did not run")
	}
	if _, err := a.service.RuntimeTarget(); err == nil {
		t.Fatal("broken profile became a runtime target")
	}
}

func TestRouteHelpNeedsNoConfigurationAndExplainsTemplates(t *testing.T) {
	for _, args := range [][]string{{"help", "route"}, {"route", "--help"}, {"route", "-h"}, {"route", "add", "--help"}} {
		out := &bytes.Buffer{}
		a := New(nil, strings.NewReader(""), out, &bytes.Buffer{}, "test", nil)
		if err := a.Run(args); err != nil {
			t.Fatal(args, err)
		}
		for _, want := range []string{"luch route add NAME", "luch route path [NAME]", "luch route remove NAME", "validity", "default", "domain_suffixes", `["ru"]`, "XDG_CONFIG_HOME"} {
			if !strings.Contains(out.String(), want) {
				t.Fatal("help lacks", want)
			}
		}
		// The complete JSON snippets are instructions users can paste into files.
		// Validate them as policies, beyond checking that help mentions matchers.
		remaining, examples := out.String(), 0
		for {
			start := strings.Index(remaining, "\n{\n")
			if start < 0 {
				break
			}
			remaining = remaining[start+1:]
			decoder := json.NewDecoder(strings.NewReader(remaining))
			decoder.DisallowUnknownFields()
			var policy domain.RoutingPolicy
			if err := decoder.Decode(&policy); err != nil {
				t.Fatalf("invalid help example: %v", err)
			}
			if _, err := policy.Normalize(); err != nil {
				t.Fatalf("invalid help policy: %v", err)
			}
			remaining = remaining[decoder.InputOffset():]
			examples++
		}
		if examples != 3 {
			t.Fatalf("help has %d complete policies; want .ru, all matchers and proxy-only", examples)
		}
	}
}

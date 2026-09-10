package background

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"luch/internal/application"
	"luch/internal/domain"
	"luch/internal/runtimeguard"
	"luch/internal/xray"
)

func stopRouteFixture(t *testing.T, f *backgroundFixture, done <-chan error) {
	t.Helper()
	if _, err := f.client.call("stop"); err != nil {
		t.Error(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(10 * time.Second):
		t.Error("manager did not stop")
	}
}

func TestRouteValidationFailureKeepsCurrentProcess(t *testing.T) {
	f := newBackgroundFixture(t, "one.example", freePort(t))
	control := NewController(f.paths, f.service, nil, nil)
	if _, err := f.service.SetRoute(domain.RouteDirect, control); err != nil {
		t.Fatal(err)
	}
	ready, done := f.startManager(t)
	defer stopRouteFixture(t, f, done)
	cfg, err := f.settings.Read()
	if err != nil {
		t.Fatal(err)
	}
	cfg.XrayPath = filepath.Join(t.TempDir(), "missing-xray")
	data, _ := json.Marshal(cfg)
	if err := os.WriteFile(f.paths.ConfigFile, data, 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := f.service.SetRoute(domain.RouteProxy, control)
	if err == nil || result.Active == nil || result.Active.Route != domain.RouteDirect || !result.Active.StartedAt.Equal(ready.Active.StartedAt) {
		t.Fatalf("validation failure: %+v %v", result, err)
	}
}

func TestRouteCandidateAndRestorationFailureStopsManager(t *testing.T) {
	f := newBackgroundFixture(t, "one.example", freePort(t))
	writeFixturePolicy(t, f, domain.RouteRules, fixturePolicy("old.test", domain.RouteDirect))
	control := NewController(f.paths, f.service, nil, nil)
	_, done := f.startManager(t)
	if err := os.WriteFile(filepath.Join(f.paths.RuntimeDir, "fail-start"), []byte("fail"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := f.service.SetRoute(domain.RouteProxy, control)
	if err == nil || result.Active != nil || !strings.Contains(err.Error(), "could not be restored") {
		t.Fatalf("fatal: %+v %v", result, err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("fatal manager returned success")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("fatal manager did not exit")
	}
	if active, err := control.Active(); err != nil || active != nil {
		t.Fatalf("fatal still active: %+v %v", active, err)
	}
	if _, err := os.Stat(f.paths.XrayConfig); !os.IsNotExist(err) {
		t.Fatal("fatal left generated config")
	}
}

func TestConcurrentRouteUseAndPortChangesRemainRecoverable(t *testing.T) {
	f := newBackgroundFixture(t, "one.example", freePort(t))
	writeFixturePolicy(t, f, domain.RouteProxy, fixturePolicy("one.test", domain.RouteProxy))
	control := NewController(f.paths, f.service, nil, nil)
	if _, err := f.service.AddManual("two", testLink("two.example", "two")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.SetRoute(domain.RouteDirect, control); err != nil {
		t.Fatal(err)
	}
	_, done := f.startManager(t)
	defer stopRouteFixture(t, f, done)
	newPort := freePort(t)
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, 5)
	for _, operation := range []func() error{
		func() error { _, err := f.service.SetRoute(domain.RouteProxy, control); return err },
		func() error { _, err := f.service.SetRoute(domain.RouteDirect, control); return err },
		func() error { _, err := f.service.SetRoute(domain.RouteRules, control); return err },
		func() error { _, err := f.service.UseAndApply("manual", 2, control); return err },
		func() error { return f.settings.SetPort(newPort) },
	} {
		wg.Add(1)
		go func() { defer wg.Done(); <-start; errs <- operation() }()
	}
	close(start)
	wait := make(chan struct{})
	go func() { wg.Wait(); close(wait) }()
	select {
	case <-wait:
	case <-time.After(10 * time.Second):
		t.Fatal("concurrent mutation deadlocked")
	}
	close(errs)
	for err := range errs {
		if err != nil && !strings.Contains(err.Error(), "changed before") {
			t.Errorf("unexpected concurrent error: %v", err)
		}
	}
	settings, err := f.service.Settings()
	if err != nil || settings.Port != newPort {
		t.Fatalf("lost port update: %+v %v", settings, err)
	}
	if _, err := control.Reload(); err != nil {
		t.Fatal(err)
	}
	active, err := control.Active()
	if err != nil || active.Port != newPort || active.Route != settings.Route {
		t.Fatalf("reload after race: %+v %v", active, err)
	}
	if _, err := f.service.SetRoute(domain.RouteProxy, control); err != nil {
		t.Fatal(err)
	}
	active, _ = control.Active()
	if active.Server != "two" {
		t.Fatal("lost concurrent selection")
	}
}

func TestRouteSwitchKeepsListenerAndDirectSelectionDoesNotRestart(t *testing.T) {
	f := newBackgroundFixture(t, "one.example", freePort(t))
	initial, done := f.startManager(t)
	defer stopRouteFixture(t, f, done)
	control := NewController(f.paths, f.service, nil, nil)
	result, err := f.service.SetRoute(domain.RouteDirect, control)
	if err != nil || !result.Saved || result.Active == nil || result.Active.Route != domain.RouteDirect || result.Active.Port != initial.Active.Port || result.Active.EndpointID != "" {
		t.Fatalf("direct: %+v %v", result, err)
	}
	started := result.Active.StartedAt
	if _, err := f.service.AddManual("two", testLink("two.example", "two")); err != nil {
		t.Fatal(err)
	}
	use, err := f.service.UseAndApply("manual", 2, control)
	if err != nil || use.Active == nil || use.Active.Route != domain.RouteDirect || use.Active.StartedAt != started {
		t.Fatalf("use in direct: %+v %v", use, err)
	}
	result, err = f.service.SetRoute(domain.RouteDirect, control)
	if err != nil || !result.Unchanged || result.Active.StartedAt != started {
		t.Fatalf("noop: %+v %v", result, err)
	}
	result, err = f.service.SetRoute(domain.RouteProxy, control)
	if err != nil || result.Active.Route != domain.RouteProxy || result.Active.Server != "two" || result.Active.Port != initial.Active.Port {
		t.Fatalf("proxy: %+v %v", result, err)
	}
	result, err = f.service.SetRoute(domain.RouteProxy, control)
	if err != nil || !result.Unchanged {
		t.Fatalf("proxy noop: %+v %v", result, err)
	}
}

func TestDirectStartsWithoutSelectionAndPersistsAcrossRestart(t *testing.T) {
	f := newBackgroundFixture(t, "one.example", freePort(t))
	if err := f.service.RemoveManual("one"); err != nil {
		t.Fatal(err)
	}
	control := NewController(f.paths, f.service, nil, nil)
	result, err := f.service.SetRoute(domain.RouteDirect, control)
	if err != nil || !result.Saved || result.Running {
		t.Fatalf("save: %+v %v", result, err)
	}
	before, _ := os.ReadFile(f.paths.ConfigFile)
	if _, err := f.service.SetRoute(domain.RouteProxy, control); err == nil {
		t.Fatal("proxy accepted empty selection")
	}
	after, _ := os.ReadFile(f.paths.ConfigFile)
	if !bytes.Equal(before, after) {
		t.Fatal("rejected proxy changed config")
	}
	for i := 0; i < 2; i++ {
		ready, done := f.startManager(t)
		if ready.Active.Route != domain.RouteDirect || ready.Active.EndpointID != "" {
			t.Fatalf("startup: %+v", ready)
		}
		stopRouteFixture(t, f, done)
	}
	if err := os.WriteFile(f.paths.StateFile, []byte("corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.RuntimeTarget(); err == nil {
		t.Fatal("direct ignored corrupt catalog")
	}
}

func TestRouteStartFailureRestoresExactDirectTargetAndKeepsDesiredProxy(t *testing.T) {
	f := newBackgroundFixture(t, "one.example", freePort(t))
	control := NewController(f.paths, f.service, nil, nil)
	if _, err := f.service.SetRoute(domain.RouteDirect, control); err != nil {
		t.Fatal(err)
	}
	_, done := f.startManager(t)
	defer stopRouteFixture(t, f, done)
	if _, err := f.service.AddManual("bad", testLink("fail.example", "bad")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.UseAndApply("manual", 2, control); err != nil {
		t.Fatal(err)
	}
	result, err := f.service.SetRoute(domain.RouteProxy, control)
	if err == nil || !strings.Contains(err.Error(), "previous runtime restored") || result.Active == nil || result.Active.Route != domain.RouteDirect || !result.Saved {
		t.Fatalf("rollback: %+v %v", result, err)
	}
	settings, _ := f.service.Settings()
	if settings.Route != domain.RouteProxy {
		t.Fatal("failed apply lost desired proxy")
	}
	data, _ := os.ReadFile(f.paths.XrayConfig)
	if !bytes.Contains(data, []byte(`"freedom"`)) || bytes.Contains(data, []byte("fail.example")) {
		t.Fatal("rollback rendered saved candidate instead of old direct")
	}
}

func TestRouteRejectsStaleSnapshotBeforeStoppingOldRuntime(t *testing.T) {
	f := newBackgroundFixture(t, "one.example", freePort(t))
	ready, done := f.startManager(t)
	defer stopRouteFixture(t, f, done)
	old := fixtureFingerprint(t, f)
	if err := f.settings.SetPort(freePort(t)); err != nil {
		t.Fatal(err)
	}
	response, err := f.client.callRequest(controlRequest{Version: controlProtocolVersion, Command: "route", ExpectedTarget: old})
	if err == nil || response.Active == nil || !response.Active.StartedAt.Equal(ready.Active.StartedAt) || !strings.Contains(err.Error(), "changed before apply") {
		t.Fatalf("stale apply: %+v %v", response, err)
	}
}

func TestRouteAndTUNExcludeEachOtherBeforeMutation(t *testing.T) {
	f := newBackgroundFixture(t, "one.example", freePort(t))
	control := NewController(f.paths, f.service, nil, nil)
	guard, err := control.AcquireRouteGuard()
	if err != nil {
		t.Fatal(err)
	}
	if tunGuard, err := runtimeguard.AcquireTUN(f.paths.RuntimeDir); err == nil {
		tunGuard.Close()
		t.Fatal("TUN acquired during route update")
	}
	guard.Close()
	tunGuard, err := runtimeguard.AcquireTUN(f.paths.RuntimeDir)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(f.paths.ConfigFile)
	if _, err := f.service.SetRoute(domain.RouteDirect, control); err == nil {
		t.Fatal("route mutated during starting TUN")
	}
	tunGuard.Close()
	after, _ := os.ReadFile(f.paths.ConfigFile)
	if !bytes.Equal(before, after) {
		t.Fatal("TUN rejection wrote config")
	}
	if _, err := f.service.SetRoute(domain.RouteDirect, control); err != nil {
		t.Fatal(err)
	}
	backend := &fakeTUNBackend{}
	m := &manager{service: f.service, runtime: xray.NewRuntime(f.paths.RuntimeDir, f.paths.XrayConfig, nil, nil), paths: f.paths, log: f.log, mode: application.RuntimeModeTUN, tunBackend: backend}
	if err := m.serve(nil); err == nil || !strings.Contains(err.Error(), "TUN requires proxy") || backend.prepareCalls != 0 {
		t.Fatalf("direct TUN: %v prepare=%d", err, backend.prepareCalls)
	}
}

func TestActiveTUNRejectsRouteAndManualDirectReloadBeforeHelperWork(t *testing.T) {
	f := newBackgroundFixture(t, "one.example", freePort(t))
	backend := &fakeTUNBackend{}
	ready, done := startTUNManager(t, f, backend)
	defer stopRouteFixture(t, f, done)
	control := NewController(f.paths, f.service, nil, nil)
	before, _ := os.ReadFile(f.paths.ConfigFile)
	if _, err := f.service.SetRoute(domain.RouteDirect, control); err == nil {
		t.Fatal("active TUN accepted route")
	}
	after, _ := os.ReadFile(f.paths.ConfigFile)
	if !bytes.Equal(before, after) {
		t.Fatal("active TUN route wrote config")
	}
	if _, err := f.settings.UpdateRouting(domain.RouteDirect, func(application.Settings) error { return nil }); err != nil {
		t.Fatal(err)
	}
	response, err := f.client.call("reload")
	if err == nil || response.Active == nil || !response.Active.StartedAt.Equal(ready.Active.StartedAt) || backend.prepareCalls != 1 {
		t.Fatalf("TUN direct reload: %+v %v prepares=%d", response, err, backend.prepareCalls)
	}
}

func TestLegacyManagerAllowsStatusAndExplicitStopButRejectsRouteBeforeSave(t *testing.T) {
	for _, version := range []int{3, 4, 5, 6} {
		t.Run(fmt.Sprint(version), func(t *testing.T) { testLegacyManager(t, version) })
	}
}

func testLegacyManager(t *testing.T, version int) {
	f := newBackgroundFixture(t, "one.example", freePort(t))
	if err := os.MkdirAll(f.paths.RuntimeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("unix", f.paths.ControlSocket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			var request controlRequest
			_ = json.NewDecoder(conn).Decode(&request)
			response := controlResponse{Version: version}
			if request.Version == version && request.Command == "status" {
				response.OK = true
				response.Active = &application.ActiveRuntime{Mode: application.RuntimeModeNormal, Port: 10808}
			}
			if request.Version == version && request.Command == "stop" {
				response.OK = true
			}
			if !response.OK {
				response.Error = "unsupported control protocol version"
			}
			_ = json.NewEncoder(conn).Encode(response)
			conn.Close()
			if request.Command == "stop" {
				return
			}
		}
	}()
	control := NewController(f.paths, f.service, nil, nil)
	active, err := control.Active()
	if err != nil || active == nil || !active.LegacyRouting {
		t.Fatalf("legacy status: %+v %v", active, err)
	}
	before, _ := os.ReadFile(f.paths.ConfigFile)
	if _, err := f.service.SetRoute(domain.RouteDirect, control); err == nil || !strings.Contains(err.Error(), "older control protocol") {
		t.Fatalf("legacy route: %v", err)
	}
	after, _ := os.ReadFile(f.paths.ConfigFile)
	if !bytes.Equal(before, after) {
		t.Fatal("legacy rejection wrote config")
	}
	if err := control.Stop(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("legacy stop did not finish")
	}
}

func TestOldMutationsRejectedByNewManager(t *testing.T) {
	f := newBackgroundFixture(t, "one.example", freePort(t))
	ready, done := f.startManager(t)
	defer stopRouteFixture(t, f, done)
	for _, version := range []int{3, 4, 5, 6, controlProtocolVersion + 1} {
		for _, command := range []string{"reload", "apply", "route", "stop"} {
			if _, err := f.client.callRequest(controlRequest{Version: version, Command: command}); err == nil {
				t.Fatalf("accepted old %s", command)
			}
		}
	}
	response, err := f.client.call("status")
	if err != nil || !response.Active.StartedAt.Equal(ready.Active.StartedAt) {
		t.Fatalf("old mutation changed runtime: %+v %v", response, err)
	}
}

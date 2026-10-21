package background

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"luch/internal/application"
	"luch/internal/diagnostic"
	"luch/internal/domain"
	"luch/internal/xray"
)

func TestTUNManagerPreservesDormantNormalRouting(t *testing.T) {
	for _, routing := range []string{
		`{"version":4,"mode":"proxy","profile":"missing"}`,
		`{"version":4,"mode":"direct","profile":"missing"}`,
		`{"version":3,"mode":"proxy","profile":"rudirect","profiles":{"rudirect":{"default":"proxy","rules":[{"name":"ru","match":{"domain_suffixes":["ru"]},"action":"direct"}]}}}`,
		`{"version":2,"mode":"rules","default":"direct","rules":[]}`,
	} {
		t.Run(routing, func(t *testing.T) {
			fixture := newBackgroundFixture(t, "one.example", freePort(t))
			config, err := os.ReadFile(fixture.paths.ConfigFile)
			if err != nil {
				t.Fatal(err)
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(config, &fields); err != nil {
				t.Fatal(err)
			}
			fields["routing"] = json.RawMessage(routing)
			saved, err := json.Marshal(fields)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(fixture.paths.ConfigFile, saved, 0600); err != nil {
				t.Fatal(err)
			}
			backend := &fakeTUNBackend{}
			response, done := startTUNManager(t, fixture, backend)
			t.Cleanup(func() {
				_, _ = fixture.client.call("stop")
				select {
				case <-done:
				case <-time.After(time.Second):
					t.Error("TUN manager did not stop")
				}
			})
			if response.Active.Route != domain.RouteProxy || response.Active.Profile != "" || response.Active.RuleCount != 0 {
				t.Fatalf("TUN applied dormant routing: %+v", response.Active)
			}
			if _, err := fixture.client.call("reload"); err != nil {
				t.Fatal(err)
			}
			if _, err := fixture.service.AddManual("two", testLink("two.example", "two")); err != nil {
				t.Fatal(err)
			}
			selected, err := fixture.service.Use("manual", 2)
			if err != nil {
				t.Fatal(err)
			}
			controller := NewController(fixture.paths, fixture.service, nil, nil)
			active, err := controller.ApplySelection(selected.EndpointID)
			if err != nil {
				t.Fatal(err)
			}
			if active.Server != "two" || active.Mode != application.RuntimeModeTUN || active.Profile != "" {
				t.Fatalf("applied target = %+v", active)
			}
			current, err := os.ReadFile(fixture.paths.ConfigFile)
			if err != nil || !bytes.Equal(saved, current) {
				t.Fatal("TUN changed saved normal routing", err)
			}
		})
	}
}

func TestTUNProbeTimeoutRetainsRuntimeAndDegradedStatus(t *testing.T) {
	fixture := newBackgroundFixture(t, "one.example", freePort(t))
	backend := &fakeTUNBackend{}
	var timedOut atomic.Bool
	timedOut.Store(true)
	response, done := startTUNManagerWithVerifier(t, fixture, backend, func(context.Context, string, string) error {
		if timedOut.Load() {
			return application.NewProbeError(application.ProbeFailureTimeout, nil)
		}
		return nil
	})
	t.Cleanup(func() {
		_, _ = fixture.client.call("stop")
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(time.Second):
			t.Error("TUN did not stop")
		}
	})
	if response.Active.Health != application.RuntimeHealthDegraded {
		t.Fatalf("startup health = %+v", response.Active)
	}
	for _, command := range []string{"status", "reload", "status"} {
		response, err := fixture.client.call(command)
		if err != nil {
			t.Fatal(err)
		}
		if response.Active.Health != application.RuntimeHealthDegraded || response.Active.IPv4Routing != application.RoutingReady {
			t.Fatalf("%s lost timeout state: %+v", command, response.Active)
		}
	}
	if backend.prepareCalls != 1 {
		t.Fatal("no-op reload restarted degraded TUN")
	}
	if _, err := fixture.service.AddManual("two", testLink("two.example", "two")); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.service.Use("manual", 2); err != nil {
		t.Fatal(err)
	}
	response, err := fixture.client.call("reload")
	if err != nil || response.Active.Health != application.RuntimeHealthDegraded || response.Active.Server != "two" {
		t.Fatalf("candidate timeout rolled back: %+v %v", response, err)
	}
	if backend.prepareCalls != 2 {
		t.Fatal("unexpected rollback after candidate timeout")
	}
	timedOut.Store(false)
	if _, err := fixture.service.Use("manual", 1); err != nil {
		t.Fatal(err)
	}
	response, err = fixture.client.call("reload")
	if err != nil || response.Active.Health != application.RuntimeHealthReady {
		t.Fatalf("successful replacement retained warning: %+v %v", response, err)
	}
}

func TestTUNProbeTimeoutDoesNotHideCancellationOrBrokenRoutes(t *testing.T) {
	for _, failure := range []string{"canceled", "routes", "core"} {
		t.Run(failure, func(t *testing.T) {
			fixture := newBackgroundFixture(t, "one.example", freePort(t))
			backend := &fakeTUNBackend{}
			runtime := xray.NewRuntime(fixture.paths.RuntimeDir, fixture.paths.XrayConfig, nil, nil)
			started := make(chan int, 1)
			recorder := diagnostic.NewRecorder(func(event diagnostic.Event) error {
				if event.Name != "xray_process" {
					return nil
				}
				var pid int
				var phase string
				for i := 0; i+1 < len(event.Fields); i += 2 {
					if event.Fields[i] == "xray_pid" {
						pid, _ = strconv.Atoi(event.Fields[i+1])
					}
					if event.Fields[i] == "phase" {
						phase = event.Fields[i+1]
					}
				}
				if phase == "start" {
					started <- pid
				}
				return nil
			})
			defer recorder.Close(time.Second)
			runtime.Observe(recorder)
			lease, err := runtime.Acquire()
			if err != nil {
				t.Fatal(err)
			}
			defer lease.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			m := &manager{service: fixture.service, runtime: runtime, paths: fixture.paths, log: fixture.log,
				mode: application.RuntimeModeTUN, tunBackend: backend, resolveTUNServer: resolveTestTUNServer,
				verifyTUNTraffic: func(context.Context, string, string) error {
					if failure == "core" {
						var pid int
						select {
						case pid = <-started:
						case <-time.After(time.Second):
							t.Error("missing fixture core PID")
							return context.DeadlineExceeded
						}
						if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
							t.Error(err)
						}
						deadline := time.Now().Add(time.Second)
						for syscall.Kill(pid, 0) == nil && time.Now().Before(deadline) {
							time.Sleep(time.Millisecond)
						}
					} else if failure == "canceled" {
						cancel()
					} else {
						backend.state.IPv4Routes = 1
					}
					return application.NewProbeError(application.ProbeFailureTimeout, nil)
				},
			}
			target, err := fixture.service.RuntimeTargetForMode(ctx, application.RuntimeModeTUN)
			if err != nil {
				t.Fatal(err)
			}
			_, _, err = m.startTUNTarget(ctx, lease, target, nil)
			if err == nil || !strings.Contains(err.Error(), "verify") || !backend.state.Clean() {
				t.Fatalf("%s accepted broken startup or left residue: %v %+v", failure, err, backend.state)
			}
		})
	}
}

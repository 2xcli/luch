package background

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"luch/internal/application"
	"luch/internal/domain"
	"luch/internal/protocol/vless"
	"luch/internal/storage"
	"luch/internal/tun"
	"luch/internal/xray"
)

func TestTUNManagerRejectsStartWhileCheckGuardIsHeld(t *testing.T) {
	fixture := newBackgroundFixture(t, "one.example", freePort(t))
	checkRuntime := xray.NewRuntime(fixture.paths.RuntimeDir, fixture.paths.XrayConfig, nil, nil)
	guard, err := checkRuntime.AcquireCheckGuard()
	if err != nil {
		t.Fatal(err)
	}
	defer guard.Close()
	backend := &fakeTUNBackend{}
	runtime := xray.NewRuntime(fixture.paths.RuntimeDir, fixture.paths.XrayConfig, nil, nil)
	manager := &manager{
		service: fixture.service, runtime: runtime, paths: fixture.paths, log: fixture.log,
		mode: application.RuntimeModeTUN, tunBackend: backend,
	}
	var response controlResponse
	err = manager.serve(func(value controlResponse) { response = value })
	if err == nil || !strings.Contains(err.Error(), "server checks are active") || backend.prepareCalls != 0 {
		t.Fatalf("TUN start error=%v prepare_calls=%d", err, backend.prepareCalls)
	}
	if response.OK || !strings.Contains(response.Error, "server checks are active") {
		t.Fatalf("readiness response = %+v", response)
	}
}

func TestTUNManagerReportsPreflightFailureBeforeRuntimeMutation(t *testing.T) {
	fixture := newBackgroundFixture(t, "one.example", freePort(t))
	runtime := xray.NewRuntime(fixture.paths.RuntimeDir, fixture.paths.XrayConfig, nil, nil)
	manager := &manager{
		service:    fixture.service,
		runtime:    runtime,
		paths:      fixture.paths,
		mode:       application.RuntimeModeTUN,
		tunBackend: &fakeTUNBackend{fail: "preflight"},
		log:        fixture.log,
	}
	var response controlResponse
	err := manager.serve(func(value controlResponse) { response = value })
	if err == nil || !strings.Contains(err.Error(), "preflight") {
		t.Fatalf("serve error = %v", err)
	}
	if response.OK || !strings.Contains(response.Error, "preflight") {
		t.Fatalf("readiness response = %+v", response)
	}
}

func TestTUNManagerRejectsOldXrayBeforeHelperPrepare(t *testing.T) {
	fixture := newBackgroundFixture(t, "one.example", freePort(t))
	oldXray := filepath.Join(t.TempDir(), "xray")
	if err := os.WriteFile(oldXray, []byte("#!/bin/sh\nprintf 'Xray 26.3.27 (synthetic)\\n'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	settings, err := fixture.settings.Read()
	if err != nil {
		t.Fatal(err)
	}
	config := fmt.Sprintf("{\"port\":%d,\"xray_path\":%q}\n", settings.Port, oldXray)
	if err := os.WriteFile(fixture.paths.ConfigFile, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	backend := &fakeTUNBackend{}
	runtime := xray.NewRuntime(fixture.paths.RuntimeDir, fixture.paths.XrayConfig, nil, nil)
	manager := &manager{
		service: fixture.service, runtime: runtime, paths: fixture.paths, log: fixture.log,
		mode: application.RuntimeModeTUN, tunBackend: backend,
		recovery:         storageTUNRecovery{store: storage.NewTUNRecoveryStore(fixture.paths.TUNRecoveryFile)},
		resolveTUNServer: resolveTestTUNServer,
	}
	var response controlResponse
	err = manager.serve(func(value controlResponse) { response = value })
	if err == nil || !strings.Contains(err.Error(), "26.6.22") || backend.prepareCalls != 0 {
		t.Fatalf("old-Xray result=%v prepare_calls=%d", err, backend.prepareCalls)
	}
	if response.OK || !strings.Contains(response.Error, "26.6.22") || !backend.state.Clean() {
		t.Fatalf("old-Xray readiness=%+v state=%+v", response, backend.state)
	}
}

func TestTUNManagerRejectsNameResolutionBeforeHelperPrepare(t *testing.T) {
	fixture := newBackgroundFixture(t, "private-upstream.example", freePort(t))
	backend := &fakeTUNBackend{}
	runtime := xray.NewRuntime(fixture.paths.RuntimeDir, fixture.paths.XrayConfig, nil, nil)
	manager := &manager{
		service: fixture.service, runtime: runtime, paths: fixture.paths, log: fixture.log,
		mode: application.RuntimeModeTUN, tunBackend: backend,
		resolveTUNServer: func(
			context.Context, domain.Endpoint, xray.TUNIPFamilies,
		) (*xray.TUNServerResolution, error) {
			return nil, errors.New("selected TUN server name lookup failed")
		},
	}
	var response controlResponse
	err := manager.serve(func(value controlResponse) { response = value })
	if err == nil || !strings.Contains(err.Error(), "before route activation") || backend.prepareCalls != 0 {
		t.Fatalf("resolution result=%v prepare_calls=%d", err, backend.prepareCalls)
	}
	if response.OK || !strings.Contains(response.Error, "name lookup failed") {
		t.Fatalf("resolution readiness = %+v", response)
	}
	logs, logErr := fixture.log.tail()
	if logErr != nil {
		t.Fatal(logErr)
	}
	if strings.Contains(err.Error(), "private-upstream.example") ||
		strings.Contains(response.Error, "private-upstream.example") ||
		strings.Contains(logs, "private-upstream.example") {
		t.Fatalf("resolution diagnostic exposed the selected server")
	}
}

const backgroundTestUUID = "123e4567-e89b-42d3-a456-426614174000"

func TestBackgroundXrayHelper(t *testing.T) {
	if os.Getenv("LUCH_BACKGROUND_XRAY_HELPER") != "1" {
		return
	}
	separator := 0
	for index, argument := range os.Args {
		if argument == "--" {
			separator = index + 1
			break
		}
	}
	arguments := os.Args[separator:]
	if len(arguments) > 0 && arguments[0] == "version" {
		fmt.Println("Xray 26.6.22 (synthetic)")
		os.Exit(0)
	}
	for _, argument := range arguments {
		if argument == "-test" {
			os.Exit(0)
		}
	}
	if len(arguments) > 0 && arguments[0] == "convert" {
		configPath := arguments[len(arguments)-1]
		data, err := os.ReadFile(configPath)
		if err != nil || !bytes.Contains(data, []byte(`"protocol": "tun"`)) {
			os.Exit(65)
		}
		outputPath := ""
		for index, argument := range arguments {
			if argument == "-outpbfile" && index+1 < len(arguments) {
				outputPath = arguments[index+1]
			}
		}
		if outputPath == "" || os.WriteFile(outputPath, []byte("validated"), 0o600) != nil {
			os.Exit(66)
		}
		os.Exit(0)
	}
	configPath := ""
	for index, argument := range arguments {
		if argument == "-c" && index+1 < len(arguments) {
			configPath = arguments[index+1]
		}
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		os.Exit(61)
	}
	var config struct {
		DNS struct {
			Hosts map[string][]string `json:"hosts"`
		} `json:"dns"`
		Inbounds []struct {
			Port     int    `json:"port"`
			Protocol string `json:"protocol"`
		} `json:"inbounds"`
		Outbounds []struct {
			Settings struct {
				Address string `json:"address"`
			} `json:"settings"`
			StreamSettings struct {
				SocketOptions struct {
					DomainStrategy string `json:"domainStrategy"`
				} `json:"sockopt"`
			} `json:"streamSettings"`
		} `json:"outbounds"`
	}
	if json.Unmarshal(data, &config) != nil || len(config.Inbounds) < 1 || len(config.Inbounds) > 2 || len(config.Outbounds) < 1 || len(config.Outbounds) > 2 {
		os.Exit(62)
	}
	if len(config.Inbounds) == 2 {
		if config.Inbounds[1].Protocol != "tun" || os.Getenv("XRAY_TUN_FD") != "3" {
			os.Exit(67)
		}
		if _, err := os.Stat("/proc/self/fd/3"); err != nil {
			os.Exit(68)
		}
		hosts := config.DNS.Hosts["full:"+config.Outbounds[0].Settings.Address]
		if len(hosts) == 0 || config.Outbounds[0].StreamSettings.SocketOptions.DomainStrategy == "" {
			os.Exit(69)
		}
	}
	if config.Outbounds[0].Settings.Address == "fail.example" {
		os.Exit(42)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(configPath), "fail-start")); err == nil {
		os.Exit(42)
	}
	if os.Getenv("LUCH_BACKGROUND_XRAY_DIAGNOSTICS") == "1" {
		fmt.Println("Xray 26.6.22 (synthetic)")
		for range 3 {
			fmt.Fprintf(os.Stderr, "[Warning] proxy/vless/outbound: dial tcp:private-site.example:443 > i/o timeout uuid=%s shortId=tiny\n", backgroundTestUUID)
		}
	}
	listener, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", config.Inbounds[0].Port))
	if err != nil {
		os.Exit(63)
	}
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			_ = connection.SetDeadline(time.Now().Add(time.Second))
			greeting := make([]byte, 3)
			if _, err := io.ReadFull(connection, greeting); err == nil &&
				greeting[0] == 0x05 && greeting[1] == 0x01 && greeting[2] == 0x00 {
				_, _ = connection.Write([]byte{0x05, 0x00})
			}
			_ = connection.Close()
		}
	}()
	if config.Outbounds[0].Settings.Address == "kill.example" {
		time.AfterFunc(100*time.Millisecond, func() {
			_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
		})
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	<-signals
	_ = listener.Close()
	os.Exit(0)
}

func TestSOCKSReadinessRequiresProtocolHandshake(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan struct{})
	go func() {
		connection, err := listener.Accept()
		if err == nil {
			_ = connection.Close()
		}
		close(done)
	}()
	connection, err := net.DialTimeout("tcp4", listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := negotiateSOCKS5(connection); err == nil {
		t.Fatal("plain TCP listener passed SOCKS5 readiness")
	}
	_ = connection.Close()
	<-done
}

func TestManagerReloadsSelectedServerAndPortAndStops(t *testing.T) {
	fixture := newBackgroundFixture(t, "one.example", freePort(t))
	ready, done := fixture.startManager(t)
	if !ready.OK || ready.Active == nil || ready.Active.Server != "one" {
		t.Fatalf("ready = %+v", ready)
	}
	info, err := os.Lstat(fixture.paths.ControlSocket)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0o600 {
		t.Fatalf("control socket mode = %v", info.Mode())
	}

	secondLink := testLink("two.example", "two")
	if _, err := fixture.service.AddManual("two", secondLink); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.service.Use("manual", 2); err != nil {
		t.Fatal(err)
	}
	newPort := freePort(t)
	if err := fixture.settings.SetPort(newPort); err != nil {
		t.Fatal(err)
	}
	response, err := fixture.client.call("reload")
	if err != nil {
		t.Fatal(err)
	}
	if response.Active == nil || response.Active.Server != "two" || response.Active.Port != newPort {
		t.Fatalf("reload response = %+v", response)
	}
	if !portAccepts(newPort) {
		t.Fatalf("reloaded port %d is not accepting", newPort)
	}
	if _, err := fixture.client.call("stop"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(fixture.paths.ControlSocket); !os.IsNotExist(err) {
		t.Fatalf("control socket remained: %v", err)
	}
	logs, err := fixture.log.tail()
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range []string{"manager_started", "reload_applied", "manager_stopped"} {
		if !strings.Contains(logs, "event=\""+event+"\"") {
			t.Fatalf("log does not contain %s: %q", event, logs)
		}
	}
	if strings.Contains(logs, backgroundTestUUID) || strings.Contains(logs, "vless://") {
		t.Fatalf("log contains a secret: %q", logs)
	}
}

func TestTUNManagerStartsReportsStateAndCleansStop(t *testing.T) {
	fixture := newBackgroundFixture(t, "one.example", freePort(t))
	backend := &fakeTUNBackend{}
	runtime := xray.NewRuntime(fixture.paths.RuntimeDir, fixture.paths.XrayConfig, nil, nil)
	settings, err := fixture.settings.Read()
	if err != nil {
		t.Fatal(err)
	}
	manager := &manager{
		service: fixture.service, runtime: runtime, paths: fixture.paths, log: fixture.log,
		mode: application.RuntimeModeTUN, tunBackend: backend,
		resolveTUNServer: resolveTestTUNServer,
		verifyTUNTraffic: func(_ context.Context, proxyAddress, targetURL string) error {
			if !backend.state.InterfacePresent || backend.state.IPv4Routes != 2 {
				return errors.New("traffic verification ran before TUN route activation")
			}
			if proxyAddress != fmt.Sprintf("127.0.0.1:%d", settings.Port) {
				return fmt.Errorf("traffic verification proxy = %q", proxyAddress)
			}
			if targetURL != storage.DefaultCheckURL {
				return fmt.Errorf("traffic verification target = %q", targetURL)
			}
			backend.calls = append(backend.calls, "verify-traffic")
			return nil
		},
	}
	ready := make(chan controlResponse, 1)
	done := make(chan error, 1)
	go func() { done <- manager.serve(func(response controlResponse) { ready <- response }) }()
	select {
	case response := <-ready:
		if !response.OK || response.Active == nil || response.Active.Mode != application.RuntimeModeTUN ||
			response.Active.TUNInterface != "luch0" || response.Active.IPv4Routing != application.RoutingReady ||
			response.Active.IPv6Routing != application.RoutingUnavailable ||
			response.Active.DNSPolicy != application.DNSPolicyUnchangedSystem {
			t.Fatalf("TUN readiness = %+v", response)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("TUN manager readiness timed out")
	}
	if response, err := fixture.client.call("reload"); err != nil || response.Active == nil || response.Active.Mode != application.RuntimeModeTUN {
		t.Fatalf("unchanged TUN reload response = %+v error = %v", response, err)
	}
	if _, err := fixture.client.call("stop"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !backend.state.Clean() {
		t.Fatalf("TUN backend state after stop = %+v", backend.state)
	}
	joinedCalls := "," + strings.Join(backend.calls, ",") + ","
	for _, call := range []string{"preflight", "prepare", "activate", "inspect", "verify-traffic", "cleanup"} {
		if !strings.Contains(joinedCalls, ","+call+",") {
			t.Fatalf("TUN lifecycle calls = %v; missing %q", backend.calls, call)
		}
	}
	if strings.Index(joinedCalls, ",verify-traffic,") < strings.Index(joinedCalls, ",inspect,") {
		t.Fatalf("traffic verification ran before route inspection: %v", backend.calls)
	}
}

func TestTUNManagerSendsOneReadinessResponse(t *testing.T) {
	fixture := newBackgroundFixture(t, "one.example", freePort(t))
	backend := &fakeTUNBackend{}
	runtime := xray.NewRuntime(fixture.paths.RuntimeDir, fixture.paths.XrayConfig, nil, nil)
	manager := &manager{
		service: fixture.service, runtime: runtime, paths: fixture.paths, log: fixture.log,
		mode: application.RuntimeModeTUN, tunBackend: backend,
		resolveTUNServer: resolveTestTUNServer,
		verifyTUNTraffic: allowTUNTraffic,
	}
	var notifications atomic.Int32
	ready := make(chan struct{}, 1)
	done := make(chan error, 1)
	go func() {
		done <- manager.serve(func(controlResponse) {
			notifications.Add(1)
			select {
			case ready <- struct{}{}:
			default:
			}
		})
	}()
	select {
	case <-ready:
	case <-time.After(10 * time.Second):
		t.Fatal("TUN readiness timed out")
	}
	if _, err := fixture.client.call("stop"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := notifications.Load(); got != 1 {
		t.Fatalf("readiness notifications = %d", got)
	}
}

func TestManagerApplyRejectsMismatchedExpectedSelectionAndThenAppliesMatch(t *testing.T) {
	fixture := newBackgroundFixture(t, "one.example", freePort(t))
	_, done := fixture.startManager(t)
	t.Cleanup(func() {
		_, _ = fixture.client.call("stop")
		select {
		case <-done:
		case <-time.After(time.Second):
		}
	})
	if _, err := fixture.service.AddManual("two", testLink("two.example", "two")); err != nil {
		t.Fatal(err)
	}
	selected, err := fixture.service.Use("manual", 2)
	if err != nil {
		t.Fatal(err)
	}
	response, err := fixture.client.applySelection("00112233445566778899aabbccddeeff", fixtureFingerprint(t, fixture))
	if err == nil || !strings.Contains(err.Error(), "selected server changed") ||
		response.Active == nil || response.Active.Server != "one" {
		t.Fatalf("mismatched apply response=%+v error=%v", response, err)
	}
	response, err = fixture.client.applySelection(selected.EndpointID, fixtureFingerprint(t, fixture))
	if err != nil {
		t.Fatal(err)
	}
	if response.Active == nil || response.Active.Server != "two" || !portAccepts(response.Active.Port) {
		t.Fatalf("matched apply response=%+v", response)
	}
}

func TestTUNManagerReloadsSelectedServerAndPort(t *testing.T) {
	fixture := newBackgroundFixture(t, "one.example", freePort(t))
	backend := &fakeTUNBackend{}
	_, done := startTUNManager(t, fixture, backend)
	secondLink := testLink("two.example", "two")
	if _, err := fixture.service.AddManual("two", secondLink); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.service.Use("manual", 2); err != nil {
		t.Fatal(err)
	}
	newPort := freePort(t)
	if err := fixture.settings.SetPort(newPort); err != nil {
		t.Fatal(err)
	}
	response, err := fixture.client.call("reload")
	if err != nil {
		t.Fatal(err)
	}
	if response.Active == nil || response.Active.Server != "two" || response.Active.Port != newPort ||
		response.Active.Mode != application.RuntimeModeTUN {
		t.Fatalf("TUN reload response = %+v", response)
	}
	if _, err := fixture.client.call("stop"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !backend.state.Clean() {
		t.Fatalf("TUN backend state after reload stop = %+v", backend.state)
	}
}

func TestTUNManagerApplyPreservesMode(t *testing.T) {
	fixture := newBackgroundFixture(t, "one.example", freePort(t))
	backend := &fakeTUNBackend{}
	_, done := startTUNManager(t, fixture, backend)
	t.Cleanup(func() {
		_, _ = fixture.client.call("stop")
		select {
		case <-done:
		case <-time.After(time.Second):
		}
	})
	if _, err := fixture.service.AddManual("two", testLink("two.example", "two")); err != nil {
		t.Fatal(err)
	}
	selected, err := fixture.service.Use("manual", 2)
	if err != nil {
		t.Fatal(err)
	}
	target, err := fixture.service.RuntimeTargetForMode(context.Background(), application.RuntimeModeTUN)
	if err != nil {
		t.Fatal(err)
	}
	response, err := fixture.client.applySelection(selected.EndpointID, target.Fingerprint())
	if err != nil {
		t.Fatal(err)
	}
	if response.Active == nil || response.Active.Server != "two" ||
		response.Active.Mode != application.RuntimeModeTUN {
		t.Fatalf("TUN apply response = %+v", response)
	}
}

func TestTUNManagerRestoresPreviousRuntimeAfterCandidateFailure(t *testing.T) {
	port := freePort(t)
	fixture := newBackgroundFixture(t, "one.example", port)
	backend := &fakeTUNBackend{}
	_, done := startTUNManager(t, fixture, backend)
	t.Cleanup(func() {
		_, _ = fixture.client.call("stop")
		select {
		case <-done:
		case <-time.After(time.Second):
		}
	})
	if _, err := fixture.service.AddManual("fail", testLink("fail.example", "fail")); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.service.Use("manual", 2); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.client.call("reload"); err == nil || !strings.Contains(err.Error(), "previous TUN runtime restored") {
		t.Fatalf("TUN reload error = %v", err)
	}
	response, err := fixture.client.call("status")
	if err != nil {
		t.Fatal(err)
	}
	if response.Active == nil || response.Active.Server != "one" || response.Active.Port != port ||
		response.Active.Health != application.RuntimeHealthReady {
		t.Fatalf("active TUN after rollback = %+v", response.Active)
	}
}

func TestTUNManagerRestoresPreviousRuntimeAfterTrafficReadinessFailure(t *testing.T) {
	port := freePort(t)
	fixture := newBackgroundFixture(t, "one.example", port)
	backend := &fakeTUNBackend{}
	var rejectedPort atomic.Int64
	var verificationCalls atomic.Int32
	var resolutionCalls atomic.Int32
	verifier := func(_ context.Context, proxyAddress, _ string) error {
		verificationCalls.Add(1)
		if proxyAddress == fmt.Sprintf("127.0.0.1:%d", rejectedPort.Load()) {
			return errors.New("TUN HTTPS readiness failed: network")
		}
		return nil
	}
	resolver := func(
		ctx context.Context, endpoint domain.Endpoint, families xray.TUNIPFamilies,
	) (*xray.TUNServerResolution, error) {
		resolutionCalls.Add(1)
		return resolveTestTUNServer(ctx, endpoint, families)
	}
	_, done := startTUNManagerWithDependencies(t, fixture, backend, verifier, resolver)
	t.Cleanup(func() {
		_, _ = fixture.client.call("stop")
		select {
		case <-done:
		case <-time.After(time.Second):
		}
	})
	if _, err := fixture.service.AddManual("two", testLink("two.example", "two")); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.service.Use("manual", 2); err != nil {
		t.Fatal(err)
	}
	newPort := freePort(t)
	rejectedPort.Store(int64(newPort))
	if err := fixture.settings.SetPort(newPort); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.client.call("reload"); err == nil ||
		!strings.Contains(err.Error(), "previous TUN runtime restored") ||
		!strings.Contains(err.Error(), "TUN HTTPS readiness failed: network") {
		t.Fatalf("TUN traffic-readiness reload error = %v", err)
	}
	response, err := fixture.client.call("status")
	if err != nil {
		t.Fatal(err)
	}
	if response.Active == nil || response.Active.Server != "one" || response.Active.Port != port ||
		response.Active.Health != application.RuntimeHealthReady {
		t.Fatalf("active TUN after traffic-readiness rollback = %+v", response.Active)
	}
	if got := verificationCalls.Load(); got != 3 {
		t.Fatalf("traffic verification calls = %d; want initial, candidate, and restoration", got)
	}
	if got := resolutionCalls.Load(); got != 4 {
		t.Fatalf("server resolution calls = %d; want initial, preflight, candidate, and restoration", got)
	}
}

func TestTUNManagerRollsBackInitialTrafficReadinessFailure(t *testing.T) {
	fixture := newBackgroundFixture(t, "one.example", freePort(t))
	backend := &fakeTUNBackend{}
	runtime := xray.NewRuntime(fixture.paths.RuntimeDir, fixture.paths.XrayConfig, nil, nil)
	manager := &manager{
		service: fixture.service, runtime: runtime, paths: fixture.paths, log: fixture.log,
		mode: application.RuntimeModeTUN, tunBackend: backend,
		recovery:         storageTUNRecovery{store: storage.NewTUNRecoveryStore(fixture.paths.TUNRecoveryFile)},
		resolveTUNServer: resolveTestTUNServer,
		verifyTUNTraffic: func(context.Context, string, string) error {
			return errors.New("TUN HTTPS readiness failed: network")
		},
	}
	var response controlResponse
	err := manager.serve(func(value controlResponse) { response = value })
	if err == nil || !strings.Contains(err.Error(), "verify active TUN traffic") ||
		!strings.Contains(err.Error(), "TUN HTTPS readiness failed: network") {
		t.Fatalf("TUN initial readiness error = %v", err)
	}
	if response.OK || !strings.Contains(response.Error, "TUN HTTPS readiness failed: network") {
		t.Fatalf("TUN initial readiness response = %+v", response)
	}
	if !backend.state.Clean() {
		t.Fatalf("TUN backend state after readiness rollback = %+v", backend.state)
	}
	if _, statErr := os.Lstat(fixture.paths.TUNRecoveryFile); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("TUN recovery record remained after readiness rollback: %v", statErr)
	}
	if _, statErr := os.Lstat(fixture.paths.ControlSocket); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("control socket remained after readiness rollback: %v", statErr)
	}
}

func TestTUNManagerTerminatesAfterCandidateAndRollbackFailure(t *testing.T) {
	fixture := newBackgroundFixture(t, "one.example", freePort(t))
	backend := &fakeTUNBackend{}
	_, done := startTUNManager(t, fixture, backend)
	if _, err := fixture.service.AddManual("two", testLink("two.example", "two")); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.service.Use("manual", 2); err != nil {
		t.Fatal(err)
	}
	backend.failPrepareFrom = 2
	response, err := fixture.client.call("reload")
	if err == nil || !strings.Contains(err.Error(), "could not be restored") || response.Active != nil {
		t.Fatalf("fatal TUN reload response=%+v error=%v", response, err)
	}
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "could not be restored") {
			t.Fatalf("manager fatal result = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("manager remained alive after fatal TUN rollback failure")
	}
	if !backend.state.Clean() {
		t.Fatalf("TUN backend state after fatal rollback = %+v", backend.state)
	}
	if _, err := os.Lstat(fixture.paths.ControlSocket); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("control socket remained after fatal rollback: %v", err)
	}
}

func TestTUNStatusReportsFamilyAndPhysicalChangesWithoutMutation(t *testing.T) {
	fixture := newBackgroundFixture(t, "one.example", freePort(t))
	backend := &fakeTUNBackend{}
	_, done := startTUNManager(t, fixture, backend)
	t.Cleanup(func() {
		_, _ = fixture.client.call("stop")
		select {
		case <-done:
		case <-time.After(time.Second):
		}
	})
	backend.plan = tun.Plan{
		Families:          tun.AddressFamilies{IPv4: true, IPv6: true},
		PhysicalInterface: "eth0", PhysicalIndex: 2,
	}
	response, err := fixture.client.call("status")
	if err != nil {
		t.Fatal(err)
	}
	if response.Active == nil || response.Active.Health != application.RuntimeHealthDegraded ||
		response.Active.IPv4Routing != application.RoutingReady ||
		response.Active.IPv6Routing != application.RoutingFailed {
		t.Fatalf("status after IPv6 appearance = %+v", response.Active)
	}
	backend.plan = tun.Plan{
		Families:          tun.AddressFamilies{IPv4: true},
		PhysicalInterface: "wlan0", PhysicalIndex: 3,
	}
	response, err = fixture.client.call("status")
	if err != nil {
		t.Fatal(err)
	}
	if response.Active == nil || response.Active.Health != application.RuntimeHealthDegraded ||
		response.Active.IPv4Routing != application.RoutingFailed {
		t.Fatalf("status after physical-interface change = %+v", response.Active)
	}
}

func TestTUNStatusReportsCleanupRequiredForIncompleteOwnedState(t *testing.T) {
	fixture := newBackgroundFixture(t, "one.example", freePort(t))
	backend := &fakeTUNBackend{}
	_, done := startTUNManager(t, fixture, backend)
	t.Cleanup(func() {
		_, _ = fixture.client.call("stop")
		select {
		case <-done:
		case <-time.After(time.Second):
		}
	})
	backend.state.IPv4Routes = 1
	response, err := fixture.client.call("status")
	if err != nil {
		t.Fatal(err)
	}
	if response.Active == nil || response.Active.Health != application.RuntimeHealthCleanupRequired ||
		response.Active.IPv4Routing != application.RoutingFailed {
		t.Fatalf("status for incomplete TUN state = %+v", response.Active)
	}
}

func TestTUNManagerCleansAfterXraySIGKILL(t *testing.T) {
	fixture := newBackgroundFixture(t, "kill.example", freePort(t))
	backend := &fakeTUNBackend{}
	runtime := xray.NewRuntime(fixture.paths.RuntimeDir, fixture.paths.XrayConfig, nil, nil)
	manager := &manager{
		service: fixture.service, runtime: runtime, paths: fixture.paths, log: fixture.log,
		mode: application.RuntimeModeTUN, tunBackend: backend,
		resolveTUNServer: resolveTestTUNServer,
		verifyTUNTraffic: allowTUNTraffic,
	}
	ready := make(chan controlResponse, 1)
	done := make(chan error, 1)
	go func() { done <- manager.serve(func(response controlResponse) { ready <- response }) }()
	select {
	case response := <-ready:
		if !response.OK {
			t.Fatalf("TUN readiness = %+v", response)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("TUN manager readiness timed out")
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Xray SIGKILL returned success")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("manager did not observe Xray SIGKILL")
	}
	if !backend.state.Clean() {
		t.Fatalf("TUN backend state after Xray SIGKILL = %+v", backend.state)
	}
	if _, err := os.Lstat(fixture.paths.ControlSocket); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("control socket remained after Xray SIGKILL: %v", err)
	}
}

func TestManagerRestoresPreviousRuntimeAfterCandidateStartFailure(t *testing.T) {
	port := freePort(t)
	fixture := newBackgroundFixture(t, "one.example", port)
	_, done := fixture.startManager(t)
	t.Cleanup(func() {
		_, _ = fixture.client.call("stop")
		select {
		case <-done:
		case <-time.After(time.Second):
		}
	})
	if _, err := fixture.service.AddManual("fail", testLink("fail.example", "fail")); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.service.Use("manual", 2); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.client.call("reload"); err == nil || !strings.Contains(err.Error(), "previous runtime restored") {
		t.Fatalf("reload error = %v", err)
	}
	response, err := fixture.client.call("status")
	if err != nil {
		t.Fatal(err)
	}
	if response.Active == nil || response.Active.Server != "one" || response.Active.Port != port {
		t.Fatalf("active after rollback = %+v", response.Active)
	}
	if !portAccepts(port) {
		t.Fatal("previous proxy was not restored")
	}
}

func TestManagerReplacesStaleSocketAfterTakingRuntimeLease(t *testing.T) {
	fixture := newBackgroundFixture(t, "one.example", freePort(t))
	if err := os.MkdirAll(filepath.Dir(fixture.paths.ControlSocket), 0o700); err != nil {
		t.Fatal(err)
	}
	address, err := net.ResolveUnixAddr("unix", fixture.paths.ControlSocket)
	if err != nil {
		t.Fatal(err)
	}
	stale, err := net.ListenUnix("unix", address)
	if err != nil {
		t.Fatal(err)
	}
	stale.SetUnlinkOnClose(false)
	if err := stale.Close(); err != nil {
		t.Fatal(err)
	}
	_, done := fixture.startManager(t)
	if _, err := fixture.client.call("stop"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestManagerRefusesToReplaceNonSocketControlPath(t *testing.T) {
	fixture := newBackgroundFixture(t, "one.example", freePort(t))
	if err := os.MkdirAll(filepath.Dir(fixture.paths.ControlSocket), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fixture.paths.ControlSocket, []byte("owned data"), 0o600); err != nil {
		t.Fatal(err)
	}
	runtime := xray.NewRuntime(fixture.paths.RuntimeDir, fixture.paths.XrayConfig, nil, nil)
	manager := &manager{service: fixture.service, runtime: runtime, paths: fixture.paths, log: fixture.log}
	err := manager.serve(nil)
	if err == nil || !strings.Contains(err.Error(), "not a socket") {
		t.Fatalf("manager error = %v", err)
	}
	data, readErr := os.ReadFile(fixture.paths.ControlSocket)
	if readErr != nil || string(data) != "owned data" {
		t.Fatalf("control path was changed: data=%q err=%v", data, readErr)
	}
}

type backgroundFixture struct {
	paths    storage.Paths
	service  *application.Service
	settings *storage.ConfigStore
	client   client
	log      *logFile
}

func newBackgroundFixture(t *testing.T, address string, port int) *backgroundFixture {
	t.Helper()
	root := t.TempDir()
	paths := storage.Paths{
		ConfigFile:      filepath.Join(root, "config", "config.json"),
		DataDir:         filepath.Join(root, "data"),
		StateFile:       filepath.Join(root, "data", "state.json"),
		PersistentState: filepath.Join(root, "state"),
		RuntimeDir:      filepath.Join(root, "run"),
		XrayConfig:      filepath.Join(root, "run", "xray.json"),
		ControlSocket:   filepath.Join(root, "run", "control.sock"),
		TUNRecoveryFile: filepath.Join(root, "run", "tun-recovery.json"),
		LogFile:         filepath.Join(root, "state", "luch.log"),
	}
	helper := writeBackgroundHelper(t)
	if err := os.MkdirAll(filepath.Dir(paths.ConfigFile), 0o700); err != nil {
		t.Fatal(err)
	}
	config := fmt.Sprintf("{\"port\":%d,\"xray_path\":%q}\n", port, helper)
	if err := os.WriteFile(paths.ConfigFile, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	settings := storage.NewConfigStore(paths.ConfigFile)
	store := storage.NewStore(paths)
	runtime := xray.NewRuntime(paths.RuntimeDir, paths.XrayConfig, nil, nil)
	service := application.NewService(store, application.EndpointParserFunc(vless.Parse), nil, runtime, runtime, settings)
	if _, err := service.AddManual("one", testLink(address, "one")); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Use("manual", 1); err != nil {
		t.Fatal(err)
	}
	return &backgroundFixture{
		paths: paths, service: service, settings: settings,
		client: client{socketPath: paths.ControlSocket}, log: newLogFile(paths.LogFile),
	}
}

func (f *backgroundFixture) startManager(t *testing.T) (controlResponse, <-chan error) {
	t.Helper()
	ready := make(chan controlResponse, 1)
	done := make(chan error, 1)
	runtime := xray.NewRuntime(f.paths.RuntimeDir, f.paths.XrayConfig, nil, nil)
	manager := &manager{service: f.service, runtime: runtime, paths: f.paths, log: f.log}
	go func() { done <- manager.serve(func(response controlResponse) { ready <- response }) }()
	select {
	case response := <-ready:
		if !response.OK {
			t.Fatalf("manager startup failed: %+v", response)
		}
		return response, done
	case <-time.After(10 * time.Second):
		t.Fatal("manager readiness timed out")
		return controlResponse{}, done
	}
}

func startTUNManager(
	t *testing.T,
	fixture *backgroundFixture,
	backend tunTransactionBackend,
) (controlResponse, <-chan error) {
	return startTUNManagerWithVerifier(t, fixture, backend, allowTUNTraffic)
}

func startTUNManagerWithVerifier(
	t *testing.T,
	fixture *backgroundFixture,
	backend tunTransactionBackend,
	verifier func(context.Context, string, string) error,
) (controlResponse, <-chan error) {
	return startTUNManagerWithDependencies(t, fixture, backend, verifier, resolveTestTUNServer)
}

func startTUNManagerWithDependencies(
	t *testing.T,
	fixture *backgroundFixture,
	backend tunTransactionBackend,
	verifier func(context.Context, string, string) error,
	resolver func(context.Context, domain.Endpoint, xray.TUNIPFamilies) (*xray.TUNServerResolution, error),
) (controlResponse, <-chan error) {
	t.Helper()
	ready := make(chan controlResponse, 1)
	done := make(chan error, 1)
	runtime := xray.NewRuntime(fixture.paths.RuntimeDir, fixture.paths.XrayConfig, nil, nil)
	manager := &manager{
		service: fixture.service, runtime: runtime, paths: fixture.paths, log: fixture.log,
		mode: application.RuntimeModeTUN, tunBackend: backend,
		recovery:         storageTUNRecovery{store: storage.NewTUNRecoveryStore(fixture.paths.TUNRecoveryFile)},
		verifyTUNTraffic: verifier,
		resolveTUNServer: resolver,
	}
	go func() { done <- manager.serve(func(response controlResponse) { ready <- response }) }()
	select {
	case response := <-ready:
		if !response.OK {
			t.Fatalf("TUN manager startup failed: %+v", response)
		}
		return response, done
	case <-time.After(10 * time.Second):
		t.Fatal("TUN manager readiness timed out")
		return controlResponse{}, done
	}
}

func allowTUNTraffic(context.Context, string, string) error {
	return nil
}

func resolveTestTUNServer(
	_ context.Context,
	endpoint domain.Endpoint,
	families xray.TUNIPFamilies,
) (*xray.TUNServerResolution, error) {
	host, _, err := net.SplitHostPort(endpoint.Address)
	if err != nil {
		return nil, errors.New("test endpoint address is invalid")
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return nil, nil
	}
	addresses := make([]netip.Addr, 0, 2)
	if families.IPv4 {
		addresses = append(addresses, netip.MustParseAddr("192.0.2.10"))
	}
	if families.IPv6 {
		addresses = append(addresses, netip.MustParseAddr("2001:db8::10"))
	}
	return &xray.TUNServerResolution{Domain: host, Addresses: addresses}, nil
}

func writeBackgroundHelper(t *testing.T) string {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "xray")
	contents := fmt.Sprintf("#!/bin/sh\nLUCH_BACKGROUND_XRAY_HELPER=1 exec %q -test.run=TestBackgroundXrayHelper -- \"$@\"\n", executable)
	if err := os.WriteFile(path, []byte(contents), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func testLink(address, name string) string {
	return fmt.Sprintf("vless://%s@%s:443?encryption=none&security=none&type=tcp#%s", backgroundTestUUID, address, name)
}

func freePort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	return port
}

func portAccepts(port int) bool {
	connection, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), 250*time.Millisecond)
	if err != nil {
		return false
	}
	_ = connection.Close()
	return true
}

func fixtureFingerprint(t *testing.T, f *backgroundFixture) string {
	t.Helper()
	target, err := f.service.RuntimeTarget()
	if err != nil {
		t.Fatal(err)
	}
	return target.Fingerprint()
}

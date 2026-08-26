package background

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"luch/internal/application"
	"luch/internal/protocol/vless"
	"luch/internal/storage"
	"luch/internal/xray"
)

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
	for _, argument := range arguments {
		if argument == "-test" {
			os.Exit(0)
		}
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
		Inbounds []struct {
			Port int `json:"port"`
		} `json:"inbounds"`
		Outbounds []struct {
			Settings struct {
				Address string `json:"address"`
			} `json:"settings"`
		} `json:"outbounds"`
	}
	if json.Unmarshal(data, &config) != nil || len(config.Inbounds) != 1 || len(config.Outbounds) != 1 {
		os.Exit(62)
	}
	if config.Outbounds[0].Settings.Address == "fail.example" {
		os.Exit(42)
	}
	listener, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", config.Inbounds[0].Port))
	if err != nil {
		os.Exit(63)
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	<-signals
	_ = listener.Close()
	os.Exit(0)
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
	service := application.NewService(store, application.EndpointParserFunc(vless.Parse), nil, runtime, settings)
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

package xray

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"luch/internal/application"
	"luch/internal/domain"
	"luch/internal/testutil/sshserver"
)

func TestRealXraySSHHTTPAndSOCKSWithIndependentRouting(t *testing.T) {
	executable, err := exec.LookPath("xray")
	if err != nil {
		t.Skip("real Xray is not installed")
	}
	direct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "direct") }))
	defer direct.Close()
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ssh") }))
	defer remote.Close()
	server := sshserver.Start(t, func(string) (string, error) { return remote.Listener.Addr().String(), nil })
	endpoint, err := domain.NewSSHEndpoint("ssh-fixture", server.Config)
	if err != nil {
		t.Fatal(err)
	}
	port, err := availableProbePort()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	runtime := NewRuntime(root, filepath.Join(root, "xray.json"), nil, nil)
	lease, err := runtime.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	defer lease.CloseTransports()
	target := application.RuntimeTarget{Endpoint: endpoint, Settings: application.Settings{Port: port, XrayPath: executable, Route: domain.RouteProxy, Profile: "default", Policy: &domain.RoutingPolicy{Default: domain.RouteProxy, Rules: []domain.RoutingRule{}}}}
	session, err := lease.StartTargetContext(context.Background(), target, true, true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { session.Stop(time.Second) }()
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	ready := func() {
		t.Helper()
		if err := waitForSOCKS(context.Background(), address, session, time.Second); err != nil {
			t.Fatal(err)
		}
	}
	ready()
	if server.Accepted.Load() != 0 {
		t.Fatal("start connected eagerly")
	}
	data, err := os.ReadFile(runtime.configPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), server.Config.Password) || strings.Contains(string(data), server.Config.HostKey) {
		t.Fatal("SSH credentials reached Xray config")
	}
	policyHTTP(t, address, direct.Listener.Addr().String(), true, "ssh")
	policyHTTP(t, address, direct.Listener.Addr().String(), false, "ssh")
	if server.Authenticated.Load() != 1 {
		t.Fatal("HTTP and SOCKS did not share SSH transport")
	}
	bridgeAddress := lease.ssh[0].bridge.Address()
	for _, mode := range []domain.RouteMode{domain.RouteDirect, domain.RouteProxy} {
		target.Settings.Route = mode
		if err := lease.ValidateTargetContext(context.Background(), target, port); err != nil {
			t.Fatal(err)
		}
		if err := session.Stop(time.Second); err != nil {
			t.Fatal(err)
		}
		session, err = lease.StartTargetContext(context.Background(), target, true, false)
		if err != nil {
			t.Fatal(err)
		}
		lease.KeepEndpoint(target.Endpoint)
		ready()
		want := "ssh"
		if mode == domain.RouteDirect {
			want = "direct"
		}
		policyHTTP(t, address, direct.Listener.Addr().String(), true, want)
		if len(lease.ssh) != 1 || lease.ssh[0].bridge.Address() != bridgeAddress || server.Authenticated.Load() != 1 {
			t.Fatal("route change replaced SSH transport")
		}
	}
	// A named all-direct policy gets identical transport lifetime behavior.
	target.Settings.Profile = "arbitrary-name"
	target.Settings.Policy = &domain.RoutingPolicy{Default: domain.RouteDirect, Rules: []domain.RoutingRule{}}
	if err := session.Stop(time.Second); err != nil {
		t.Fatal(err)
	}
	session, err = lease.StartTargetContext(context.Background(), target, true, true)
	if err != nil {
		t.Fatal(err)
	}
	lease.KeepEndpoint(target.Endpoint)
	ready()
	policyHTTP(t, address, direct.Listener.Addr().String(), false, "direct")
	if len(lease.ssh) != 1 || server.Authenticated.Load() != 1 {
		t.Fatal("all-direct profile closed SSH")
	}
	lease.KeepEndpoint(domain.Endpoint{})
	if connection, err := net.DialTimeout("tcp", bridgeAddress, 100*time.Millisecond); err == nil {
		connection.Close()
		t.Fatal("replaced endpoint left bridge alive")
	}
}

func TestRealXraySSHCheckBatchIsolationAndMixedResults(t *testing.T) {
	executable, err := exec.LookPath("xray")
	if err != nil {
		t.Skip("real Xray is not installed")
	}
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	defer receiver.Close()
	server := sshserver.Start(t, nil)
	good, err := domain.NewSSHEndpoint("good", server.Config)
	if err != nil {
		t.Fatal(err)
	}
	config := server.Config
	config.Password = "wrong-secret"
	bad, err := domain.NewSSHEndpoint("bad", config)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	runtime := NewRuntime(root, filepath.Join(root, "main.json"), nil, nil)
	runtime.probeTLSConfig = receiver.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	requests := []application.ProbeRequest{{Endpoint: good, XrayPath: executable, TargetURL: receiver.URL}, {Endpoint: bad, XrayPath: executable, TargetURL: receiver.URL}}
	batch, err := runtime.PrepareCheck(context.Background(), requests)
	if err != nil {
		t.Fatal(err)
	}
	defer batch.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := batch.Probe(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := batch.Probe(ctx, 1); err == nil {
		t.Fatal("wrong SSH password passed HTTPS check")
	}
	owned := batch.(*preparedCheck)
	addresses := []string{owned.ssh[0].Address(), owned.ssh[1].Address()}
	if _, err := os.Stat(runtime.configPath); !os.IsNotExist(err) {
		t.Fatal("check wrote main runtime config")
	}
	if err := batch.Close(); err != nil {
		t.Fatal(err)
	}
	for _, address := range addresses {
		if c, err := net.DialTimeout("tcp", address, 100*time.Millisecond); err == nil {
			c.Close()
			t.Fatal("check left SSH listener alive")
		}
	}
	if _, err := os.Stat(owned.directory); !os.IsNotExist(err) {
		t.Fatal("check left temporary configuration")
	}
}

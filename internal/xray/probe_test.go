package xray

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"luch/internal/application"
	"luch/internal/diagnostic"
	"luch/internal/protocol/vless"
	"luch/internal/runtimeguard"
)

const probeTestUUID = "123e4567-e89b-42d3-a456-426614174000"

func TestRuntimeProbeUsesIsolatedSOCKSAndHTTPS(t *testing.T) {
	target := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/check" {
			t.Fatalf("target path = %q", request.URL.Path)
		}
		response.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()

	runtime, marker := newSyntheticProbeRuntime(t, "proxy")
	runtime.probeTLSConfig = target.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	runtime.environ = func() []string {
		return append(os.Environ(), "HTTP_PROXY=http://forbidden.invalid", "ALL_PROXY=socks5://forbidden.invalid")
	}
	validCtx, cancelValid := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelValid()
	measurement, err := runtime.Probe(validCtx, application.ProbeRequest{
		Endpoint: runtimeEndpoint(), XrayPath: marker.wrapper, TargetURL: target.URL + "/check",
	})
	if err != nil {
		t.Fatal(err)
	}
	if measurement.Latency <= 0 {
		t.Fatalf("latency = %s", measurement.Latency)
	}
	assertProbeCleanup(t, runtime.runtimeDir, marker.pid)
}

func TestRuntimeVerifyProxyHTTPSUsesExistingSOCKS(t *testing.T) {
	target := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/ready" {
			t.Fatalf("target path = %q", request.URL.Path)
		}
		response.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for {
			connection, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go handleSyntheticSOCKS(connection)
		}
	}()
	defer func() {
		_ = listener.Close()
		<-acceptDone
	}()

	runtime := NewRuntime(t.TempDir(), filepath.Join(t.TempDir(), "xray.json"), nil, nil)
	runtime.probeTLSConfig = target.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	var events []diagnostic.Event
	recorder := diagnostic.NewRecorder(func(event diagnostic.Event) error { events = append(events, event); return nil })
	runtime.Observe(recorder)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := runtime.VerifyProxyHTTPS(ctx, listener.Addr().String(), target.URL+"/ready"); err != nil {
		t.Fatal(err)
	}
	recorder.Close(time.Second)
	logged := fmt.Sprint(events)
	for _, phase := range []string{"probe_socks_connect", "probe_tls", "probe_request_written", "probe_response_started", "probe_response_headers", "probe_response_body"} {
		if !strings.Contains(logged, phase) {
			t.Fatalf("missing %s: %s", phase, logged)
		}
	}
	if strings.Contains(logged, target.URL) || strings.Contains(logged, "/ready") {
		t.Fatal("probe trace leaked target", logged)
	}
}

func TestTUNReadinessTimeoutRetainsSafeTypedFailure(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		connection, err := listener.Accept()
		if err == nil {
			defer connection.Close()
			_, _ = io.Copy(io.Discard, connection)
		}
	}()
	runtime := NewRuntime(t.TempDir(), "", nil, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	err = runtime.VerifyProxyHTTPS(ctx, listener.Addr().String(), "https://private.invalid/secret")
	var failure *application.ProbeError
	if !errors.As(err, &failure) || failure.Failure != application.ProbeFailureTimeout || err.Error() != "TUN HTTPS readiness failed: timeout" {
		t.Fatalf("unsafe/untyped timeout: %v", err)
	}
	<-done
}

func TestRuntimeVerifyProxyHTTPSReturnsOnlySafeFailureCategory(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxyAddress := listener.Addr().String()
	accepted := make(chan struct{})
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr == nil {
			_ = connection.Close()
		}
		close(accepted)
	}()

	runtime := NewRuntime(t.TempDir(), filepath.Join(t.TempDir(), "xray.json"), nil, nil)
	err = runtime.VerifyProxyHTTPS(context.Background(), proxyAddress, "https://secret.example/private")
	_ = listener.Close()
	<-accepted
	if err == nil || err.Error() != "TUN HTTPS readiness failed: network" {
		t.Fatalf("readiness failure = %v", err)
	}
	if strings.Contains(err.Error(), proxyAddress) || strings.Contains(err.Error(), "secret.example") {
		t.Fatalf("readiness failure leaked target details: %v", err)
	}
}

func TestRuntimeProbeClassifiesTLSAndHTTPFailures(t *testing.T) {
	for _, test := range []struct {
		name     string
		handler  http.Handler
		trustTLS bool
		failure  application.ProbeFailure
	}{
		{
			name: "TLS verification", handler: http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
				response.WriteHeader(http.StatusNoContent)
			}), failure: application.ProbeFailureTLS,
		},
		{
			name: "HTTP status", handler: http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
				response.WriteHeader(http.StatusServiceUnavailable)
			}), trustTLS: true, failure: application.ProbeFailureHTTP,
		},
		{
			name: "body limit", handler: http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
				response.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(response, strings.Repeat("x", probeBodyLimit+1))
			}), trustTLS: true, failure: application.ProbeFailureHTTP,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			target := httptest.NewTLSServer(test.handler)
			defer target.Close()
			runtime, marker := newSyntheticProbeRuntime(t, "proxy")
			if test.trustTLS {
				runtime.probeTLSConfig = target.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
			}
			_, err := runtime.Probe(context.Background(), application.ProbeRequest{
				Endpoint: runtimeEndpoint(), XrayPath: marker.wrapper, TargetURL: target.URL,
			})
			assertProbeFailure(t, err, test.failure)
			assertProbeCleanup(t, runtime.runtimeDir, marker.pid)
		})
	}
}

func TestRuntimeProbeBoundsAndValidatesHTTPSRedirects(t *testing.T) {
	for _, test := range []struct {
		name     string
		location func(*httptest.Server) string
	}{
		{name: "downgrade", location: func(*httptest.Server) string { return "http://example.com/plain" }},
		{name: "limit", location: func(server *httptest.Server) string { return server.URL + "/again" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			var target *httptest.Server
			target = httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
				response.Header().Set("Location", test.location(target))
				response.WriteHeader(http.StatusFound)
			}))
			defer target.Close()
			runtime, marker := newSyntheticProbeRuntime(t, "proxy")
			runtime.probeTLSConfig = target.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
			_, err := runtime.Probe(context.Background(), application.ProbeRequest{
				Endpoint: runtimeEndpoint(), XrayPath: marker.wrapper, TargetURL: target.URL,
			})
			assertProbeFailure(t, err, application.ProbeFailureHTTP)
			assertProbeCleanup(t, runtime.runtimeDir, marker.pid)
		})
	}
}

func TestRuntimeProbeRequiresSOCKSHandshakeAndKillsChildOnTimeout(t *testing.T) {
	runtime, marker := newSyntheticProbeRuntime(t, "tcp-only")
	runtime.probeReadyTimeout = 150 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err := runtime.Probe(ctx, application.ProbeRequest{
		Endpoint: runtimeEndpoint(), XrayPath: marker.wrapper, TargetURL: "https://example.com/check",
	})
	assertProbeFailure(t, err, application.ProbeFailureTimeout)
	assertProbeCleanup(t, runtime.runtimeDir, marker.pid)
}

func TestRuntimeProbeRedactsEarlyXrayDiagnostics(t *testing.T) {
	runtime, marker := newSyntheticProbeRuntime(t, "early-exit")
	_, err := runtime.Probe(context.Background(), application.ProbeRequest{
		Endpoint: runtimeEndpoint(), XrayPath: marker.wrapper, TargetURL: "https://example.com/check",
	})
	assertProbeFailure(t, err, application.ProbeFailureXray)
	if strings.Contains(err.Error(), probeTestUUID) || strings.Contains(err.Error(), "password") {
		t.Fatalf("probe error leaked generated config: %v", err)
	}
	assertProbeCleanup(t, runtime.runtimeDir, marker.pid)
}

func TestParseProbeURLRejectsUnsafeTargets(t *testing.T) {
	for _, raw := range []string{
		"http://example.com/check",
		"https://user:password@example.com/check",
		"https://example.com/check#fragment",
		"/relative",
	} {
		if _, err := parseProbeURL(raw); !errors.Is(err, errUnsafeProbeURL) {
			t.Fatalf("unsafe target %q error = %v", raw, err)
		}
	}
}

func TestRuntimeCheckGuardAllowsNormalLeaseAndExcludesTUN(t *testing.T) {
	root := t.TempDir()
	runtime := NewRuntime(filepath.Join(root, "runtime"), filepath.Join(root, "runtime", "xray.json"), nil, nil)
	guard, err := runtime.AcquireCheckGuard()
	if err != nil {
		t.Fatal(err)
	}
	lease, err := runtime.Acquire()
	if err != nil {
		t.Fatalf("normal runtime lease: %v", err)
	}
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := runtimeguard.AcquireTUN(runtime.runtimeDir); err == nil || !strings.Contains(err.Error(), "checks") {
		t.Fatalf("TUN guard conflict = %v", err)
	}
	if err := guard.Close(); err != nil {
		t.Fatal(err)
	}
	tunGuard, err := runtimeguard.AcquireTUN(runtime.runtimeDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := tunGuard.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestRuntimeProbeRealXrayVLESSHTTPS(t *testing.T) {
	executable, err := exec.LookPath("xray")
	if err != nil {
		t.Skip("real Xray is not installed")
	}
	localIP, ok := localNonLoopbackIPv4()
	if !ok {
		t.Skip("no non-loopback IPv4 address for the real Xray target")
	}
	serverPort, err := availableProbePort()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	serverConfig := filepath.Join(root, "server.json")
	data := []byte(fmt.Sprintf(`{
  "log": {"loglevel": "debug"},
  "inbounds": [{
    "listen": "127.0.0.1",
    "port": %d,
    "protocol": "vless",
    "settings": {"clients": [{"id": %q}], "decryption": "none"}
  }],
	  "outbounds": [{
	    "protocol": "freedom",
	    "settings": {"finalRules": [{"action": "allow", "ip": [%q]}]}
	  }]
}
`, serverPort, probeTestUUID, localIP.String()))
	if err := os.WriteFile(serverConfig, data, 0o600); err != nil {
		t.Fatal(err)
	}
	diagnosticPath := filepath.Join(root, "server.log")
	diagnostic, err := os.OpenFile(diagnosticPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command(executable, "run", "-c", serverConfig)
	command.Env = withoutProxyVariables(os.Environ())
	command.Stdout = diagnostic
	command.Stderr = diagnostic
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	if err := command.Start(); err != nil {
		diagnostic.Close()
		t.Fatal(err)
	}
	if err := diagnostic.Close(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- command.Wait() }()
	defer stopTestProcess(t, command, done)
	if err := waitTCPAddress(net.JoinHostPort(loopbackAddress, strconv.Itoa(serverPort)), done); err != nil {
		detail, _ := os.ReadFile(diagnosticPath)
		t.Fatalf("real Xray server readiness: %v; diagnostic: %s", err, detail)
	}

	target := httptest.NewUnstartedServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		response.WriteHeader(http.StatusNoContent)
	}))
	_ = target.Listener.Close()
	target.Listener, err = net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	target.StartTLS()
	target.URL = "https://" + net.JoinHostPort(localIP.String(), strconv.Itoa(target.Listener.Addr().(*net.TCPAddr).Port))
	defer target.Close()
	runtime := NewRuntime(filepath.Join(root, "runtime"), filepath.Join(root, "runtime", "xray.json"), nil, nil)
	runtime.probeTLSConfig = target.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	runtime.probeTLSConfig.ServerName = "example.com"
	endpoint, err := vless.Parse("real", fmt.Sprintf(
		"vless://%s@127.0.0.1:%d?encryption=none&security=none&type=tcp#real", probeTestUUID, serverPort,
	))
	if err != nil {
		t.Fatal(err)
	}
	validCtx, cancelValid := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelValid()
	measurement, err := runtime.Probe(validCtx, application.ProbeRequest{
		Endpoint: endpoint, XrayPath: executable, TargetURL: target.URL,
	})
	if err != nil {
		detail, _ := os.ReadFile(diagnosticPath)
		t.Fatalf("real VLESS probe: %v; server diagnostic: %s", err, detail)
	}
	if measurement.Latency <= 0 {
		t.Fatalf("real VLESS latency = %s", measurement.Latency)
	}

	untrustedRuntime := NewRuntime(
		filepath.Join(root, "untrusted-runtime"), filepath.Join(root, "untrusted-runtime", "xray.json"), nil, nil,
	)
	invalidTLSCtx, cancelInvalidTLS := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelInvalidTLS()
	_, err = untrustedRuntime.Probe(invalidTLSCtx, application.ProbeRequest{
		Endpoint: endpoint, XrayPath: executable, TargetURL: target.URL,
	})
	assertProbeFailure(t, err, application.ProbeFailureTLS)

	invalid, err := vless.Parse("invalid", fmt.Sprintf(
		"vless://223e4567-e89b-42d3-a456-426614174000@127.0.0.1:%d?encryption=none&security=none&type=tcp#invalid", serverPort,
	))
	if err != nil {
		t.Fatal(err)
	}
	invalidCtx, cancelInvalid := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelInvalid()
	if _, err := runtime.Probe(invalidCtx, application.ProbeRequest{
		Endpoint: invalid, XrayPath: executable, TargetURL: target.URL,
	}); err == nil {
		t.Fatal("real VLESS probe accepted an invalid credential")
	}

	tcpOnlyListener, err := net.Listen("tcp4", net.JoinHostPort(loopbackAddress, "0"))
	if err != nil {
		t.Fatal(err)
	}
	tcpOnlyDone := make(chan struct{})
	go func() {
		defer close(tcpOnlyDone)
		for {
			connection, acceptErr := tcpOnlyListener.Accept()
			if acceptErr != nil {
				return
			}
			go func(connection net.Conn) {
				defer connection.Close()
				_, _ = io.Copy(io.Discard, connection)
			}(connection)
		}
	}()
	t.Cleanup(func() {
		_ = tcpOnlyListener.Close()
		<-tcpOnlyDone
	})
	tcpOnlyPort := tcpOnlyListener.Addr().(*net.TCPAddr).Port
	tcpOnlyEndpoint, err := vless.Parse("tcp-only", fmt.Sprintf(
		"vless://%s@127.0.0.1:%d?encryption=none&security=none&type=tcp#tcp-only", probeTestUUID, tcpOnlyPort,
	))
	if err != nil {
		t.Fatal(err)
	}
	assertRealMixedBatch(t, runtime, executable, target.URL, endpoint, invalid, tcpOnlyEndpoint)
	tcpOnlyCtx, cancelTCPOnly := context.WithTimeout(context.Background(), 300*time.Millisecond)
	_, err = runtime.Probe(tcpOnlyCtx, application.ProbeRequest{
		Endpoint: tcpOnlyEndpoint, XrayPath: executable, TargetURL: target.URL,
	})
	cancelTCPOnly()
	assertProbeFailure(t, err, application.ProbeFailureTimeout)
	_ = tcpOnlyListener.Close()
	<-tcpOnlyDone
}

type syntheticProbeMarker struct {
	wrapper string
	pid     string
}

func newSyntheticProbeRuntime(t *testing.T, mode string) (*Runtime, syntheticProbeMarker) {
	t.Helper()
	root := t.TempDir()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	marker := syntheticProbeMarker{
		wrapper: filepath.Join(root, "xray"),
		pid:     filepath.Join(root, "xray.pid"),
	}
	script := fmt.Sprintf(
		"#!/bin/sh\nLUCH_PROBE_HELPER=1 LUCH_PROBE_MODE=%q LUCH_PROBE_PID=%q exec %q -test.run=TestRuntimeProbeHelper -- \"$@\"\n",
		mode, marker.pid, executable,
	)
	if err := os.WriteFile(marker.wrapper, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	runtime := NewRuntime(filepath.Join(root, "runtime"), filepath.Join(root, "runtime", "xray.json"), nil, nil)
	return runtime, marker
}

func TestRuntimeProbeHelper(t *testing.T) {
	if os.Getenv("LUCH_PROBE_HELPER") != "1" {
		return
	}
	arguments := argumentsAfterDoubleDash(os.Args)
	if containsArgument(arguments, "-test") {
		if os.Getenv("LUCH_PROBE_MODE") == "validation-hang" {
			if err := os.WriteFile(os.Getenv("LUCH_PROBE_PID"), []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
				t.Fatal(err)
			}
			for {
				time.Sleep(time.Hour)
			}
		}
		return
	}
	if os.Getenv("HTTP_PROXY") != "" || os.Getenv("HTTPS_PROXY") != "" || os.Getenv("ALL_PROXY") != "" ||
		os.Getenv("http_proxy") != "" || os.Getenv("https_proxy") != "" || os.Getenv("all_proxy") != "" {
		t.Fatal("proxy environment reached synthetic Xray")
	}
	configPath := argumentValue(arguments, "-c")
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(os.Getenv("LUCH_PROBE_PID"), []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("LUCH_PROBE_MODE") == "early-exit" {
		_, _ = os.Stderr.Write(data)
		os.Exit(23)
	}
	var config struct {
		Inbounds []struct {
			Port int `json:"port"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(data, &config); err != nil || len(config.Inbounds) == 0 {
		t.Fatalf("decode synthetic Xray config: %v", err)
	}
	if os.Getenv("LUCH_PROBE_MODE") == "ignore-term" {
		signal.Ignore(syscall.SIGTERM)
	}
	var group sync.WaitGroup
	for _, inbound := range config.Inbounds {
		listener, err := net.Listen("tcp4", net.JoinHostPort(loopbackAddress, strconv.Itoa(inbound.Port)))
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		group.Go(func() {
			for {
				connection, err := listener.Accept()
				if err != nil {
					return
				}
				if os.Getenv("LUCH_PROBE_MODE") == "tcp-only" {
					go func(connection net.Conn) {
						defer connection.Close()
						_, _ = io.Copy(io.Discard, connection)
					}(connection)
					continue
				}
				go handleSyntheticSOCKS(connection)
			}
		})
	}
	group.Wait()
}

func handleSyntheticSOCKS(connection net.Conn) {
	defer connection.Close()
	reader := bufio.NewReader(connection)
	greeting := make([]byte, 3)
	if _, err := io.ReadFull(reader, greeting); err != nil || greeting[0] != 5 {
		return
	}
	if _, err := connection.Write([]byte{5, 0}); err != nil {
		return
	}
	header := make([]byte, 4)
	if _, err := io.ReadFull(reader, header); err != nil {
		return
	}
	if header[0] != 5 || header[1] != 1 {
		return
	}
	host, err := readSOCKSHost(reader, header[3])
	if err != nil {
		return
	}
	portBytes := make([]byte, 2)
	if _, err := io.ReadFull(reader, portBytes); err != nil {
		return
	}
	port := int(portBytes[0])<<8 | int(portBytes[1])
	upstream, err := net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		_, _ = connection.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer upstream.Close()
	if _, err := connection.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}); err != nil {
		return
	}
	copyDone := make(chan struct{})
	go func() {
		_, _ = io.Copy(upstream, reader)
		if tcp, ok := upstream.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
		close(copyDone)
	}()
	_, _ = io.Copy(connection, upstream)
	<-copyDone
}

func readSOCKSHost(reader io.Reader, addressType byte) (string, error) {
	switch addressType {
	case 1:
		address := make([]byte, net.IPv4len)
		_, err := io.ReadFull(reader, address)
		return net.IP(address).String(), err
	case 4:
		address := make([]byte, net.IPv6len)
		_, err := io.ReadFull(reader, address)
		return net.IP(address).String(), err
	case 3:
		length := []byte{0}
		if _, err := io.ReadFull(reader, length); err != nil {
			return "", err
		}
		address := make([]byte, int(length[0]))
		_, err := io.ReadFull(reader, address)
		return string(address), err
	default:
		return "", errors.New("invalid SOCKS address type")
	}
}

func argumentsAfterDoubleDash(arguments []string) []string {
	for index, argument := range arguments {
		if argument == "--" {
			return arguments[index+1:]
		}
	}
	return nil
}

func containsArgument(arguments []string, target string) bool {
	for _, argument := range arguments {
		if argument == target {
			return true
		}
	}
	return false
}

func argumentValue(arguments []string, target string) string {
	for index, argument := range arguments {
		if argument == target && index+1 < len(arguments) {
			return arguments[index+1]
		}
	}
	return ""
}

func assertProbeFailure(t *testing.T, err error, failure application.ProbeFailure) {
	t.Helper()
	var probeError *application.ProbeError
	if !errors.As(err, &probeError) || probeError.Failure != failure {
		t.Fatalf("probe error = %v; failure = %q", err, probeErrorFailure(probeError))
	}
}

func probeErrorFailure(err *application.ProbeError) application.ProbeFailure {
	if err == nil {
		return ""
	}
	return err.Failure
}

func assertProbeCleanup(t *testing.T, runtimeDir, pidPath string) {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(runtimeDir, ".check-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 0 {
		t.Fatalf("check directories remained: %v", paths)
	}
	data, err := os.ReadFile(pidPath)
	if err != nil {
		t.Fatalf("read synthetic Xray PID: %v", err)
	}
	pid, err := strconv.Atoi(string(data))
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("synthetic Xray process %d remained: %v", pid, err)
	}
	probePortsMu.Lock()
	defer probePortsMu.Unlock()
	if len(probePorts) != 0 {
		t.Fatalf("check port reservations remained: %d", len(probePorts))
	}
}

func waitTCPAddress(address string, done <-chan error) error {
	deadline := time.Now().Add(3 * time.Second)
	for {
		connection, err := net.DialTimeout("tcp4", address, 50*time.Millisecond)
		if err == nil {
			connection.Close()
			return nil
		}
		select {
		case processErr := <-done:
			return fmt.Errorf("process exited: %w", processErr)
		default:
		}
		if time.Now().After(deadline) {
			return errors.New("TCP readiness timed out")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func localNonLoopbackIPv4() (net.IP, bool) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, false
	}
	for _, networkInterface := range interfaces {
		if networkInterface.Flags&net.FlagUp == 0 || networkInterface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addresses, err := networkInterface.Addrs()
		if err != nil {
			continue
		}
		for _, address := range addresses {
			var ip net.IP
			switch value := address.(type) {
			case *net.IPNet:
				ip = value.IP
			case *net.IPAddr:
				ip = value.IP
			}
			if ipv4 := ip.To4(); ipv4 != nil && !ipv4.IsLoopback() && !ipv4.IsUnspecified() {
				return ipv4, true
			}
		}
	}
	return nil, false
}

func stopTestProcess(t *testing.T, command *exec.Cmd, done <-chan error) {
	t.Helper()
	if err := syscall.Kill(-command.Process.Pid, syscall.SIGTERM); err != nil {
		if errors.Is(err, syscall.ESRCH) {
			return
		}
		t.Errorf("stop test Xray: %v", err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		_ = syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
		<-done
	}
}

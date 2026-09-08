package xray

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"luch/internal/application"
	"luch/internal/domain"
	"luch/internal/protocol/vless"
)

// Different receivers prove the chosen egress; a reachable direct receiver
// must remain untouched when the selected VLESS server rejects credentials.
func TestRealXrayRouteTCPHTTPUDPAndNoFallback(t *testing.T) {
	executable, err := exec.LookPath("xray")
	if err != nil {
		t.Skip("real Xray is not installed")
	}
	var directHits, proxyHits atomic.Int32
	direct := routeReceiver(t, "direct", &directHits)
	proxy := routeReceiver(t, "proxy", &proxyHits)
	serverPort, err := availableProbePort()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	serverConfig := filepath.Join(root, "server.json")
	config := fmt.Sprintf(`{"log":{"loglevel":"warning"},"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"clients":[{"id":%q}],"decryption":"none"}}],"outbounds":[{"protocol":"freedom","settings":{"redirect":%q,"finalRules":[{"action":"allow","ip":["127.0.0.1"]}]}}]}`, serverPort, probeTestUUID, proxy.Listener.Addr().String())
	if err := os.WriteFile(serverConfig, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	command := exec.Command(executable, "run", "-c", serverConfig)
	command.Env = withoutProxyVariables(os.Environ())
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- command.Wait() }()
	defer stopTestProcess(t, command, done)
	if err := waitTCPAddress(fmt.Sprintf("127.0.0.1:%d", serverPort), done); err != nil {
		t.Fatal(err)
	}
	ep, err := vless.Parse("test", fmt.Sprintf("vless://%s@127.0.0.1:%d?security=none&type=tcp", probeTestUUID, serverPort))
	if err != nil {
		t.Fatal(err)
	}
	port, err := availableProbePort()
	if err != nil {
		t.Fatal(err)
	}
	proxyAddress := fmt.Sprintf("127.0.0.1:%d", port)
	runtime := NewRuntime(filepath.Join(root, "runtime"), filepath.Join(root, "runtime", "xray.json"), nil, nil)
	lease, err := runtime.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	for _, mode := range []domain.RouteMode{domain.RouteDirect, domain.RouteProxy, domain.RouteDirect} {
		target := application.RuntimeTarget{Endpoint: ep, Settings: application.Settings{Port: port, XrayPath: executable, Route: mode}}
		session, err := lease.StartTargetContext(context.Background(), target, true, true)
		if err != nil {
			t.Fatal(err)
		}
		func() {
			defer func() {
				if err := session.Stop(time.Second); err != nil {
					t.Error(err)
				}
			}()
			if err := waitForSOCKS(context.Background(), proxyAddress, session, 3*time.Second); err != nil {
				t.Fatal(err)
			}
			beforeDirect, beforeProxy := directHits.Load(), proxyHits.Load()
			for _, httpProxy := range []bool{false, true} {
				transport := &http.Transport{DialContext: socksDialer(proxyAddress), DisableKeepAlives: true}
				if httpProxy {
					transport.DialContext = nil
					transport.Proxy = http.ProxyURL(&url.URL{Scheme: "http", Host: proxyAddress})
				}
				client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
				response, err := client.Get(direct.URL)
				if err != nil {
					t.Fatalf("%s httpProxy=%v: %v", mode, httpProxy, err)
				}
				body, _ := io.ReadAll(response.Body)
				response.Body.Close()
				transport.CloseIdleConnections()
				if string(body) != string(mode) {
					t.Fatalf("%s reached %q", mode, body)
				}
			}
			if got := routeUDP(t, proxyAddress, direct.Listener.Addr().String()); got != string(mode) {
				t.Fatalf("%s UDP reached %q", mode, got)
			}
			if mode == domain.RouteDirect && (directHits.Load() != beforeDirect+3 || proxyHits.Load() != beforeProxy) {
				t.Fatal("direct reached proxy receiver")
			}
			if mode == domain.RouteProxy && (proxyHits.Load() != beforeProxy+3 || directHits.Load() != beforeDirect) {
				t.Fatal("proxy reached direct receiver")
			}
		}()
	}
	invalid := ep
	invalid.Link = strings.Replace(ep.Link, probeTestUUID, "123e4567-e89b-42d3-a456-426614174999", 1)
	target := application.RuntimeTarget{Endpoint: invalid, Settings: application.Settings{Port: port, XrayPath: executable, Route: domain.RouteProxy}}
	session, err := lease.StartTargetContext(context.Background(), target, true, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := waitForSOCKS(context.Background(), proxyAddress, session, 3*time.Second); err != nil {
		session.Stop(time.Second)
		t.Fatal(err)
	}
	beforeDirect, beforeProxy := directHits.Load(), proxyHits.Load()
	transport := &http.Transport{DialContext: socksDialer(proxyAddress), DisableKeepAlives: true}
	response, err := (&http.Client{Transport: transport, Timeout: 500 * time.Millisecond}).Get(direct.URL)
	if response != nil {
		response.Body.Close()
	}
	transport.CloseIdleConnections()
	if err == nil {
		t.Error("invalid proxy succeeded")
	}
	if directHits.Load() != beforeDirect || proxyHits.Load() != beforeProxy {
		t.Error("failed proxy reached a target")
	}
	if err := session.Stop(time.Second); err != nil {
		t.Fatal(err)
	}

	// A live normal direct listener must not turn an endpoint check into direct.
	target.Settings.Route = domain.RouteDirect
	session, err = lease.StartTargetContext(context.Background(), target, true, true)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Stop(time.Second)
	var checkHits atomic.Int32
	https := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { checkHits.Add(1); w.WriteHeader(http.StatusNoContent) }))
	defer https.Close()
	runtime.probeTLSConfig = https.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()
	_, err = runtime.Probe(ctx, application.ProbeRequest{Endpoint: invalid, XrayPath: executable, TargetURL: https.URL})
	if err == nil || checkHits.Load() != 0 {
		t.Fatalf("endpoint check inherited direct: hits=%d err=%v", checkHits.Load(), err)
	}
}

func routeReceiver(t *testing.T, name string, hits *atomic.Int32) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1); fmt.Fprint(w, name) }))
	t.Cleanup(server.Close)
	address, err := net.ResolveUDPAddr("udp4", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenUDP("udp4", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { udp.Close() })
	go func() {
		buffer := make([]byte, 1024)
		for {
			_, peer, err := udp.ReadFromUDP(buffer)
			if err != nil {
				return
			}
			hits.Add(1)
			_, _ = udp.WriteToUDP([]byte(name), peer)
		}
	}()
	return server
}

func routeUDP(t *testing.T, proxyAddress, target string) string {
	t.Helper()
	control, err := net.DialTimeout("tcp4", proxyAddress, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	control.SetDeadline(time.Now().Add(3 * time.Second))
	if err := negotiateSOCKS5(control); err != nil {
		t.Fatal(err)
	}
	if _, err := control.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	var reply [10]byte
	if _, err := io.ReadFull(control, reply[:]); err != nil {
		t.Fatal(err)
	}
	if reply[0] != 5 || reply[1] != 0 || reply[3] != 1 {
		t.Fatalf("UDP associate: %v", reply)
	}
	udp, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IP(reply[4:8]), Port: int(binary.BigEndian.Uint16(reply[8:10]))})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	udp.SetDeadline(time.Now().Add(3 * time.Second))
	host, rawPort, _ := net.SplitHostPort(target)
	port, _ := strconv.Atoi(rawPort)
	packet := append([]byte{0, 0, 0, 1}, net.ParseIP(host).To4()...)
	packet = append(packet, byte(port>>8), byte(port))
	packet = append(packet, []byte("hello")...)
	if _, err := udp.Write(packet); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 1024)
	n, err := udp.Read(buffer)
	if err != nil {
		t.Fatal(err)
	}
	if n < 10 || buffer[3] != 1 {
		t.Fatalf("bad UDP response: %v", buffer[:n])
	}
	return string(buffer[10:n])
}

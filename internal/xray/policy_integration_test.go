package xray

import (
	"context"
	"encoding/json"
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

func startPolicyCore(t *testing.T, executable string, data []byte, port int) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "xray.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	validate := exec.Command(executable, "run", "-test", "-c", path)
	validate.Env = withoutProxyVariables(os.Environ())
	if err := validate.Run(); err != nil {
		t.Fatalf("generated policy rejected: %v", err)
	}
	command := exec.Command(executable, "run", "-c", path)
	command.Env = withoutProxyVariables(os.Environ())
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- command.Wait() }()
	t.Cleanup(func() { stopTestProcess(t, command, done) })
	if err := waitTCPAddress(fmt.Sprintf("127.0.0.1:%d", port), done); err != nil {
		t.Fatal(err)
	}
}

func policyHTTP(t *testing.T, proxyAddress, target string, httpProxy bool, want string) {
	t.Helper()
	transport := &http.Transport{DialContext: socksDialer(proxyAddress), DisableKeepAlives: true}
	if httpProxy {
		transport.DialContext = nil
		transport.Proxy = http.ProxyURL(&url.URL{Scheme: "http", Host: proxyAddress})
	}
	defer transport.CloseIdleConnections()
	response, err := (&http.Client{Transport: transport, Timeout: 2 * time.Second}).Get("http://" + target + "/proof")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 1024))
	if err != nil || string(body) != want {
		t.Fatalf("destination %s httpProxy=%v got %q want %q: %v", target, httpProxy, body, want, err)
	}
}

func TestRealXrayPolicyPrecedenceDNSAndNoFallback(t *testing.T) {
	executable, err := exec.LookPath("xray")
	if err != nil {
		t.Skip("real Xray is not installed")
	}
	var directHits, proxyHits, dnsQueries atomic.Int32
	direct := routeReceiver(t, "direct", &directHits)
	proxy := routeReceiver(t, "proxy", &proxyHits)
	serverPort, err := availableProbePort()
	if err != nil {
		t.Fatal(err)
	}
	server := fmt.Sprintf(`{"log":{"loglevel":"warning"},"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"clients":[{"id":%q}],"decryption":"none"}}],"outbounds":[{"protocol":"freedom","settings":{"redirect":%q,"finalRules":[{"action":"allow","ip":["127.0.0.1"]}]}}]}`, serverPort, probeTestUUID, proxy.Listener.Addr().String())
	startPolicyCore(t, executable, []byte(server), serverPort)
	ep, err := vless.Parse("test", fmt.Sprintf("vless://%s@127.0.0.1:%d?security=none&type=tcp", probeTestUUID, serverPort))
	if err != nil {
		t.Fatal(err)
	}
	dns, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dns.Close() })
	go func() {
		buffer := make([]byte, 1500)
		for {
			_, _, err := dns.ReadFrom(buffer)
			if err != nil {
				return
			}
			dnsQueries.Add(1)
		}
	}()
	_, dnsPort, _ := net.SplitHostPort(dns.LocalAddr().String())
	dnsNumber, _ := strconv.Atoi(dnsPort)
	start := func(t *testing.T, p *domain.RoutingPolicy, invalid bool) string {
		t.Helper()
		port, err := availableProbePort()
		if err != nil {
			t.Fatal(err)
		}
		endpoint := ep
		if invalid {
			endpoint.Link = strings.Replace(endpoint.Link, probeTestUUID, "123e4567-e89b-42d3-a456-426614174999", 1)
		}
		data, err := RenderTarget(application.RuntimeTarget{Endpoint: endpoint, Settings: application.Settings{Port: port, Route: domain.RouteRules, Policy: p}})
		if err != nil {
			t.Fatal(err)
		}
		// Change only each fixture's destination after dispatch. This makes arbitrary
		// hostnames/IPs locally observable without public DNS, routes or target hosts.
		var config map[string]any
		if err := json.Unmarshal(data, &config); err != nil {
			t.Fatal(err)
		}
		for _, raw := range config["outbounds"].([]any) {
			out := raw.(map[string]any)
			if out["tag"] == "direct" {
				out["settings"] = map[string]any{"redirect": direct.Listener.Addr().String()}
			}
		}
		config["dns"] = map[string]any{"servers": []any{map[string]any{"address": "127.0.0.1", "port": dnsNumber}}, "hosts": map[string]string{"full:resolvable.test": "127.0.0.1"}}
		data, err = json.Marshal(config)
		if err != nil {
			t.Fatal(err)
		}
		startPolicyCore(t, executable, data, port)
		return fmt.Sprintf("127.0.0.1:%d", port)
	}
	p := &domain.RoutingPolicy{Default: domain.RouteProxy, Rules: []domain.RoutingRule{
		{Name: "exception", Action: domain.RouteProxy, Match: domain.RouteMatch{Domains: []string{"LOGIN.Example.TEST."}}},
		{Name: "suffix", Action: domain.RouteDirect, Match: domain.RouteMatch{DomainSuffixes: []string{"Example.TEST."}}},
		{Name: "exact", Action: domain.RouteDirect, Match: domain.RouteMatch{Domains: []string{"exact.test"}}},
		{Name: "ip-exception", Action: domain.RouteProxy, Match: domain.RouteMatch{IPs: []string{"192.0.2.7"}}},
		{Name: "v4", Action: domain.RouteDirect, Match: domain.RouteMatch{CIDRs: []string{"192.0.2.0/24"}}},
		{Name: "v6-ip", Action: domain.RouteDirect, Match: domain.RouteMatch{IPs: []string{"2001:db8::7"}}},
		{Name: "v6-cidr", Action: domain.RouteDirect, Match: domain.RouteMatch{CIDRs: []string{"2001:db8:1::/48"}}},
	}}
	t.Run("ordered-destinations", func(t *testing.T) {
		address := start(t, p, false)
		for _, tc := range []struct{ host, want string }{
			{"login.example.test", "proxy"}, {"example.test", "direct"}, {"EXAMPLE.TEST.", "direct"}, {"EXAMPLE.TEST", "direct"}, {"example.test.", "direct"}, {"child.example.test", "direct"},
			{"notexample.test", "proxy"}, {"example.test.other", "proxy"}, {"exact.test", "direct"}, {"EXACT.TEST.", "direct"}, {"child.example.test.", "direct"}, {"child.exact.test", "proxy"},
			{"192.0.2.7", "proxy"}, {"192.0.2.8", "direct"}, {"198.51.100.1", "proxy"},
			{"2001:db8::7", "direct"}, {"2001:db8:1::123", "direct"}, {"2001:db8:2::1", "proxy"},
		} {
			t.Run(tc.host, func(t *testing.T) {
				target := net.JoinHostPort(tc.host, "8080")
				beforeD, beforeP := directHits.Load(), proxyHits.Load()
				policyHTTP(t, address, target, false, tc.want)
				policyHTTP(t, address, target, true, tc.want)
				if tc.want == "direct" && (directHits.Load() != beforeD+2 || proxyHits.Load() != beforeP) || tc.want == "proxy" && (proxyHits.Load() != beforeP+2 || directHits.Load() != beforeD) {
					t.Fatal("unexpected receiver traffic")
				}
			})
		}
	})
	t.Run("mixed-policy-rejects-UDP", func(t *testing.T) {
		address := start(t, p, false)
		connection, err := net.DialTimeout("tcp", address, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer connection.Close()
		connection.SetDeadline(time.Now().Add(time.Second))
		connection.Write([]byte{5, 1, 0})
		greeting := make([]byte, 2)
		if _, err := io.ReadFull(connection, greeting); err != nil {
			t.Fatal(err)
		}
		connection.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
		reply := make([]byte, 10)
		if _, err := io.ReadFull(connection, reply); err != nil {
			t.Fatal(err)
		}
		if reply[0] != 5 || reply[1] != 7 {
			t.Fatalf("UDP must be rejected: %v", reply)
		}
	})

	t.Run("hostname-does-not-match-resolved-IP", func(t *testing.T) {
		policy := &domain.RoutingPolicy{Default: domain.RouteProxy, Rules: []domain.RoutingRule{{Name: "loopback", Action: domain.RouteDirect, Match: domain.RouteMatch{CIDRs: []string{"127.0.0.0/8"}}}}}
		address := start(t, policy, false)
		for _, host := range []string{"resolvable.test", "no-lookup.invalid"} {
			policyHTTP(t, address, host+":8080", false, "proxy")
		}
		policyHTTP(t, address, "127.0.0.1:8080", false, "direct")
	})
	for _, action := range []domain.RouteMode{domain.RouteDirect, domain.RouteProxy} {
		t.Run("empty-default-"+string(action), func(t *testing.T) {
			address := start(t, &domain.RoutingPolicy{Default: action, Rules: []domain.RoutingRule{}}, false)
			policyHTTP(t, address, "unmatched.test:8080", false, string(action))
			if got := routeUDP(t, address, "unmatched.test:8080"); got != string(action) {
				t.Fatal(got)
			}
		})
	}
	t.Run("failed-proxy-never-falls-through", func(t *testing.T) {
		address := start(t, p, true)
		beforeD, beforeP := directHits.Load(), proxyHits.Load()
		transport := &http.Transport{DialContext: socksDialer(address)}
		defer transport.CloseIdleConnections()
		response, err := (&http.Client{Transport: transport, Timeout: 300 * time.Millisecond}).Get("http://login.example.test:8080/")
		if response != nil {
			response.Body.Close()
		}
		if err == nil || directHits.Load() != beforeD || proxyHits.Load() != beforeP {
			t.Fatal("invalid proxy fell through")
		}
	})
	if dnsQueries.Load() != 0 {
		t.Fatalf("routing caused %d extra DNS queries", dnsQueries.Load())
	}
}

func TestRealXrayAllDirectPolicyNativeIPv4IPv6AndHostname(t *testing.T) {
	executable, err := exec.LookPath("xray")
	if err != nil {
		t.Skip("real Xray is not installed")
	}
	for _, network := range []string{"tcp4", "tcp6"} {
		t.Run(network, func(t *testing.T) {
			host := "127.0.0.1"
			if network == "tcp6" {
				host = "::1"
			}
			listener, err := net.Listen(network, net.JoinHostPort(host, "0"))
			if err != nil {
				if network == "tcp6" {
					t.Skipf("IPv6 loopback unavailable: %v", err)
				}
				t.Fatal(err)
			}
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "direct") }))
			server.Listener.Close()
			server.Listener = listener
			server.Start()
			defer server.Close()
			udp, err := net.ListenPacket(strings.Replace(network, "tcp", "udp", 1), listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer udp.Close()
			go func() {
				buffer := make([]byte, 1024)
				for {
					_, peer, err := udp.ReadFrom(buffer)
					if err != nil {
						return
					}
					udp.WriteTo([]byte("direct"), peer)
				}
			}()
			port, err := availableProbePort()
			if err != nil {
				t.Fatal(err)
			}
			target := application.RuntimeTarget{Settings: application.Settings{Port: port, XrayPath: executable, Route: domain.RouteRules, Policy: &domain.RoutingPolicy{Default: domain.RouteDirect, Rules: []domain.RoutingRule{}}}}
			root := t.TempDir()
			runtime := NewRuntime(root, filepath.Join(root, "xray.json"), nil, nil)
			lease, err := runtime.Acquire()
			if err != nil {
				t.Fatal(err)
			}
			defer lease.Close()
			session, err := lease.StartTargetContext(context.Background(), target, true, true)
			if err != nil {
				t.Fatal(err)
			}
			defer session.Stop(time.Second)
			address := fmt.Sprintf("127.0.0.1:%d", port)
			if err := waitForSOCKS(context.Background(), address, session, time.Second); err != nil {
				t.Fatal(err)
			}
			policyHTTP(t, address, listener.Addr().String(), false, "direct")
			policyHTTP(t, address, listener.Addr().String(), true, "direct")
			if got := routeUDP(t, address, listener.Addr().String()); got != "direct" {
				t.Fatal(got)
			}
			if network == "tcp4" {
				_, targetPort, _ := net.SplitHostPort(listener.Addr().String())
				policyHTTP(t, address, "localhost:"+targetPort, false, "direct")
			}
		})
	}
}

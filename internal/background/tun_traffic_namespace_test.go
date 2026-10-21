package background

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"luch/internal/domain"
	"luch/internal/tunhelper"
	"luch/internal/tunproto"
	"luch/internal/xray"
)

const (
	trafficVLESSAddress  = "203.0.113.2"
	trafficVLESSHostname = "vpn.bootstrap.luch.test"
	trafficVLESSPort     = 24443
	trafficHTTPPort      = 18080
	trafficUDPPort       = 18081
	trafficDNSPort       = 15353

	trafficPublicIPv4 = "198.18.0.10"
	trafficPublicIPv6 = "2001:db8:ffff::10"
	trafficLANIPv4    = "10.23.0.10"
	trafficPolicyIPv4 = "10.24.0.10"
	trafficDNSIPv4    = "198.18.0.53"
	trafficDNSIPv6    = "2001:db8:ffff::53"
	trafficLANDNSIPv4 = "10.23.0.53"
)

var trafficBody = bytes.Repeat([]byte("luch-tun-mtu\n"), 20*1024)

func TestNamespaceTUNTrafficMatrix(t *testing.T) {
	if os.Getenv("LUCH_TUN_TRAFFIC_SERVER") == "1" {
		runTUNTrafficServer(t)
		return
	}
	if os.Getenv("LUCH_TUN_TRAFFIC_NAMESPACE") != "1" {
		t.Skip("run only inside a disposable user and network namespace")
	}
	executable, err := exec.LookPath("xray")
	if err != nil {
		t.Skip("xray is not installed in PATH")
	}

	clientNS, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer clientNS.Close()
	serverNS := newTrafficNamespace(t, clientNS)
	defer serverNS.Close()
	clientHandle, err := netlink.NewHandleAt(clientNS)
	if err != nil {
		t.Fatal(err)
	}
	defer clientHandle.Close()
	serverHandle, err := netlink.NewHandleAt(serverNS)
	if err != nil {
		t.Fatal(err)
	}
	defer serverHandle.Close()

	configureTrafficNamespaces(t, clientHandle, serverHandle, serverNS)
	root := t.TempDir()
	server := startTrafficServerProcess(t, serverNS, executable, root)
	defer stopTrafficServerProcess(t, server)

	runtimeAdapter := xray.NewRuntime(
		filepath.Join(root, "client-runtime"),
		filepath.Join(root, "client-runtime", "xray.json"),
		nil,
		nil,
	)
	lease, err := runtimeAdapter.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	endpoint := domain.Endpoint{
		Protocol: domain.ProtocolVLESS,
		Link: fmt.Sprintf(
			"vless://%s@%s:%d?encryption=none&security=none&type=tcp#tun-lab",
			backgroundTestUUID,
			trafficVLESSHostname,
			trafficVLESSPort,
		),
	}
	options := xray.TUNRenderOptions{
		InterfaceName:     tunproto.InterfaceName,
		MTU:               tunproto.InterfaceMTU,
		PhysicalInterface: "phys0",
		ServerResolution: &xray.TUNServerResolution{
			Domain:    trafficVLESSHostname,
			Addresses: []netip.Addr{netip.MustParseAddr(trafficVLESSAddress)},
		},
	}
	proxyPort := freePort(t)
	if err := lease.ValidateTUNCandidate(endpoint, proxyPort, executable, options, 0); err != nil {
		t.Fatal(err)
	}

	engine := tunhelper.NewEngine()
	families := tunproto.AddressFamilies{IPv4: true, IPv6: true}
	prepared, descriptor, err := engine.Execute(uint32(os.Getuid()), tunproto.Request{
		Version:       tunproto.ProtocolVersion,
		Operation:     tunproto.OperationPrepare,
		TransactionID: crashTransactionID,
		Families:      families,
	})
	if err != nil {
		t.Fatal(err)
	}
	session, err := lease.StartTUN(endpoint, proxyPort, executable, options, descriptor)
	if err != nil {
		t.Fatal(err)
	}
	active := true
	defer func() {
		if active {
			_ = session.Stop(2 * time.Second)
		}
	}()
	if err := waitProxyReady(context.Background(), session, proxyPort, nil); err != nil {
		t.Fatal(err)
	}
	request := tunproto.Request{
		Version:        tunproto.ProtocolVersion,
		Operation:      tunproto.OperationActivate,
		TransactionID:  crashTransactionID,
		InterfaceIndex: prepared.InterfaceIndex,
		Families:       families,
	}
	state, _, err := engine.Execute(uint32(os.Getuid()), request)
	if err != nil {
		t.Fatal(err)
	}
	if !state.State.Owned || state.State.IPv4Routes != 2 || state.State.IPv6Routes != 2 {
		t.Fatalf("active TUN state = %+v", state.State)
	}

	t.Run("loop-avoidance-physical-binding", func(t *testing.T) {
		assertUnboundEndpointUsesTUN(t, clientHandle, prepared.InterfaceIndex)
		assertHTTPBody(t, net.JoinHostPort(trafficPublicIPv4, fmt.Sprint(trafficHTTPPort)), len(trafficBody))
	})
	t.Run("hostname-bootstrap-uses-pinned-address", func(t *testing.T) {
		assertHTTPBody(t, net.JoinHostPort(trafficPublicIPv4, fmt.Sprint(trafficHTTPPort)), len(trafficBody))
	})
	t.Run("tcp-ipv4-mtu", func(t *testing.T) {
		assertHTTPBody(t, net.JoinHostPort(trafficPublicIPv4, fmt.Sprint(trafficHTTPPort)), len(trafficBody))
	})
	t.Run("tcp-ipv6-mtu", func(t *testing.T) {
		assertHTTPBody(t, net.JoinHostPort(trafficPublicIPv6, fmt.Sprint(trafficHTTPPort)), len(trafficBody))
	})
	t.Run("udp-ipv4", func(t *testing.T) {
		assertUDPEcho(t, "udp4", net.JoinHostPort(trafficPublicIPv4, fmt.Sprint(trafficUDPPort)))
	})
	t.Run("udp-ipv6", func(t *testing.T) {
		assertUDPEcho(t, "udp6", net.JoinHostPort(trafficPublicIPv6, fmt.Sprint(trafficUDPPort)))
	})
	t.Run("dns-public-ipv4", func(t *testing.T) {
		assertDNSReply(t, "udp4", net.JoinHostPort(trafficDNSIPv4, fmt.Sprint(trafficDNSPort)))
	})
	t.Run("dns-public-ipv6", func(t *testing.T) {
		assertDNSReply(t, "udp6", net.JoinHostPort(trafficDNSIPv6, fmt.Sprint(trafficDNSPort)))
	})
	t.Run("lan-more-specific-tcp", func(t *testing.T) {
		assertHTTPBody(t, net.JoinHostPort(trafficLANIPv4, fmt.Sprint(trafficHTTPPort)), len(trafficBody))
	})
	t.Run("dns-lan-direct", func(t *testing.T) {
		assertDNSReply(t, "udp4", net.JoinHostPort(trafficLANDNSIPv4, fmt.Sprint(trafficDNSPort)))
	})
	t.Run("policy-routing-coexistence", func(t *testing.T) {
		assertHTTPBody(t, net.JoinHostPort(trafficPolicyIPv4, fmt.Sprint(trafficHTTPPort)), len(trafficBody))
	})
	t.Run("dns-loopback-direct", func(t *testing.T) {
		assertLoopbackDNS(t)
	})
	t.Run("sustained-concurrent-tcp-udp", func(t *testing.T) {
		// Keep all four flows active beyond the 15-second startup probe window.
		for _, family := range []struct{ network, host string }{
			{"4", trafficPublicIPv4}, {"6", trafficPublicIPv6},
		} {
			t.Run("tcp-ipv"+family.network, func(t *testing.T) {
				t.Parallel()
				deadline := time.Now().Add(30 * time.Second)
				var completed int
				var slowest time.Duration
				for time.Now().Before(deadline) {
					started := time.Now()
					assertHTTPBody(t, net.JoinHostPort(family.host, fmt.Sprint(trafficHTTPPort)), len(trafficBody))
					slowest = max(slowest, time.Since(started))
					completed++
					time.Sleep(50 * time.Millisecond)
				}
				t.Logf("TCP completed=%d bytes=%d max_request=%s", completed, completed*len(trafficBody), slowest)
			})
			t.Run("udp-ipv"+family.network, func(t *testing.T) {
				t.Parallel()
				connection, err := net.DialTimeout("udp"+family.network, net.JoinHostPort(family.host, fmt.Sprint(trafficUDPPort)), 3*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				defer connection.Close()
				deadline := time.Now().Add(30 * time.Second)
				var completed uint64
				var slowest time.Duration
				response := make([]byte, 4097)
				for time.Now().Before(deadline) {
					size := []int{64, 1200, 4096}[completed%3]
					payload := bytes.Repeat([]byte{byte(completed)}, size)
					binary.BigEndian.PutUint64(payload, completed)
					started := time.Now()
					if err := connection.SetDeadline(started.Add(3 * time.Second)); err != nil {
						t.Fatal(err)
					}
					if _, err := connection.Write(payload); err != nil {
						t.Fatal(err)
					}
					n, err := connection.Read(response)
					if err != nil {
						t.Fatalf("UDP sequence=%d: %v", completed, err)
					}
					if !bytes.Equal(payload, response[:n]) {
						t.Fatalf("UDP sequence=%d mismatch", completed)
					}
					slowest = max(slowest, time.Since(started))
					completed++
					time.Sleep(20 * time.Millisecond)
				}
				t.Logf("UDP sent=%d received=%d lost=0 max_rtt=%s", completed, completed, slowest)
			})
		}
	})

	if err := session.Stop(2 * time.Second); err != nil {
		t.Fatal(err)
	}
	active = false
	request.Operation = tunproto.OperationInspectState
	deadline := time.Now().Add(2 * time.Second)
	for {
		state, _, err = engine.Execute(uint32(os.Getuid()), request)
		if err == nil && state.State.Clean() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("TUN traffic state after stop = %+v error=%v", state.State, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if routes, err := clientHandle.RouteListFiltered(
		unix.AF_UNSPEC,
		&netlink.Route{LinkIndex: prepared.InterfaceIndex},
		netlink.RT_FILTER_OIF,
	); err != nil || len(routes) != 0 {
		t.Fatalf("routes after TUN stop = %+v error=%v", routes, err)
	}
	t.Log("cleanup-after-stop: PASS")
}

func newTrafficNamespace(t *testing.T, current netns.NsHandle) netns.NsHandle {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	namespace, err := netns.New()
	if err != nil {
		t.Fatal(err)
	}
	if err := netns.Set(current); err != nil {
		_ = namespace.Close()
		t.Fatal(err)
	}
	return namespace
}

func configureTrafficNamespaces(
	t *testing.T,
	clientHandle, serverHandle *netlink.Handle,
	serverNS netns.NsHandle,
) {
	t.Helper()
	veth := &netlink.Veth{
		LinkAttrs:     netlink.LinkAttrs{Name: "phys0", MTU: 1500},
		PeerName:      "peer0",
		PeerNamespace: netlink.NsFd(serverNS),
		PeerMTU:       1500,
	}
	if err := clientHandle.LinkAdd(veth); err != nil {
		t.Fatal(err)
	}
	clientLink := trafficLink(t, clientHandle, "phys0")
	serverLink := trafficLink(t, serverHandle, "peer0")
	clientLoopback := trafficLink(t, clientHandle, "lo")
	serverLoopback := trafficLink(t, serverHandle, "lo")
	for _, link := range []struct {
		handle *netlink.Handle
		link   netlink.Link
	}{
		{clientHandle, clientLoopback},
		{clientHandle, clientLink},
		{serverHandle, serverLoopback},
		{serverHandle, serverLink},
	} {
		if err := link.handle.LinkSetUp(link.link); err != nil {
			t.Fatal(err)
		}
	}
	trafficAddAddress(t, clientHandle, clientLink, "192.0.2.1/30")
	trafficAddAddress(t, serverHandle, serverLink, "192.0.2.2/30")
	trafficAddAddress(t, clientHandle, clientLink, "fd00:1::1/64")
	trafficAddAddress(t, serverHandle, serverLink, "fd00:1::2/64")
	for _, address := range []string{
		trafficVLESSAddress + "/32",
		trafficPublicIPv4 + "/32",
		trafficLANIPv4 + "/32",
		trafficPolicyIPv4 + "/32",
		trafficDNSIPv4 + "/32",
		trafficLANDNSIPv4 + "/32",
		trafficPublicIPv6 + "/128",
		trafficDNSIPv6 + "/128",
	} {
		trafficAddAddress(t, serverHandle, serverLoopback, address)
	}
	if err := clientHandle.RouteAdd(&netlink.Route{
		LinkIndex: clientLink.Attrs().Index,
		Gw:        net.ParseIP("192.0.2.2"),
	}); err != nil {
		t.Fatal(err)
	}
	if err := clientHandle.RouteAdd(&netlink.Route{
		LinkIndex: clientLink.Attrs().Index,
		Gw:        net.ParseIP("fd00:1::2"),
	}); err != nil {
		t.Fatal(err)
	}
	trafficAddRoute(t, clientHandle, clientLink, "10.23.0.0/24", "192.0.2.2", unix.RT_TABLE_MAIN)
	trafficAddRoute(t, clientHandle, clientLink, "10.24.0.0/24", "192.0.2.2", 100)
	_, policyDestination, err := net.ParseCIDR("10.24.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	rule := netlink.NewRule()
	rule.Priority = 100
	rule.Table = 100
	rule.Dst = policyDestination
	if err := clientHandle.RuleAdd(rule); err != nil {
		t.Fatal(err)
	}
}

func trafficLink(t *testing.T, handle *netlink.Handle, name string) netlink.Link {
	t.Helper()
	link, err := handle.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	return link
}

func trafficAddAddress(t *testing.T, handle *netlink.Handle, link netlink.Link, raw string) {
	t.Helper()
	address, err := netlink.ParseAddr(raw)
	if err != nil {
		t.Fatal(err)
	}
	if address.IP.To4() == nil {
		address.Flags = unix.IFA_F_NODAD
	}
	if err := handle.AddrAdd(link, address); err != nil {
		t.Fatal(err)
	}
}

func trafficAddRoute(
	t *testing.T,
	handle *netlink.Handle,
	link netlink.Link,
	destination, gateway string,
	table int,
) {
	t.Helper()
	_, prefix, err := net.ParseCIDR(destination)
	if err != nil {
		t.Fatal(err)
	}
	if err := handle.RouteAdd(&netlink.Route{
		LinkIndex: link.Attrs().Index,
		Dst:       prefix,
		Gw:        net.ParseIP(gateway),
		Table:     table,
	}); err != nil {
		t.Fatal(err)
	}
}

func startTrafficServerProcess(
	t *testing.T,
	namespace netns.NsHandle,
	xrayPath, root string,
) *exec.Cmd {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command(executable, "-test.run=TestNamespaceTUNTrafficMatrix$")
	command.Env = append(trafficEnvironment(os.Environ()),
		"LUCH_TUN_TRAFFIC_SERVER=1",
		"LUCH_TUN_TRAFFIC_XRAY="+xrayPath,
		"LUCH_TUN_TRAFFIC_ROOT="+root,
	)
	stdout, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	diagnostic := &bytes.Buffer{}
	command.Stderr = diagnostic
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	if err := startInNetworkNamespace(namespace, command); err != nil {
		t.Fatal(err)
	}
	ready := make(chan error, 1)
	go func() {
		line, err := bufio.NewReader(stdout).ReadString('\n')
		if err == nil && strings.TrimSpace(line) != "READY" {
			err = fmt.Errorf("unexpected server readiness %q", line)
		}
		ready <- err
	}()
	select {
	case err := <-ready:
		if err != nil {
			_ = syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
			_ = command.Wait()
			t.Fatalf("traffic server readiness: %v; diagnostic: %s", err, diagnostic.String())
		}
	case <-time.After(10 * time.Second):
		_ = syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
		_ = command.Wait()
		t.Fatalf("traffic server readiness timed out; diagnostic: %s", diagnostic.String())
	}
	return command
}

func startInNetworkNamespace(namespace netns.NsHandle, command *exec.Cmd) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	current, err := netns.Get()
	if err != nil {
		return err
	}
	defer current.Close()
	if err := netns.Set(namespace); err != nil {
		return err
	}
	startErr := command.Start()
	restoreErr := netns.Set(current)
	return errors.Join(startErr, restoreErr)
}

func stopTrafficServerProcess(t *testing.T, command *exec.Cmd) {
	t.Helper()
	if command == nil || command.Process == nil {
		return
	}
	_ = syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
	_ = command.Wait()
}

func runTUNTrafficServer(t *testing.T) {
	root := os.Getenv("LUCH_TUN_TRAFFIC_ROOT")
	xrayPath := os.Getenv("LUCH_TUN_TRAFFIC_XRAY")
	if root == "" || xrayPath == "" {
		t.Fatal("traffic server environment is incomplete")
	}
	for _, address := range []string{
		net.JoinHostPort(trafficPublicIPv4, fmt.Sprint(trafficHTTPPort)),
		net.JoinHostPort(trafficPublicIPv6, fmt.Sprint(trafficHTTPPort)),
		net.JoinHostPort(trafficLANIPv4, fmt.Sprint(trafficHTTPPort)),
		net.JoinHostPort(trafficPolicyIPv4, fmt.Sprint(trafficHTTPPort)),
	} {
		listener, err := net.Listen("tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		server := &http.Server{Handler: http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
			response.Header().Set("Content-Type", "application/octet-stream")
			response.Header().Set("Content-Length", fmt.Sprint(len(trafficBody)))
			_, _ = response.Write(trafficBody)
		})}
		go func() { _ = server.Serve(listener) }()
	}
	startTrafficUDPEcho(t, "udp4", trafficPublicIPv4)
	startTrafficUDPEcho(t, "udp6", trafficPublicIPv6)
	startTrafficDNS(t, "udp4", trafficDNSIPv4)
	startTrafficDNS(t, "udp6", trafficDNSIPv6)
	startTrafficDNS(t, "udp4", trafficLANDNSIPv4)

	configPath := filepath.Join(root, "server.json")
	diagnosticPath := filepath.Join(root, "server.log")
	config := []byte(fmt.Sprintf(`{
  "log": {"loglevel": "warning"},
  "inbounds": [{
    "listen": %q,
    "port": %d,
    "protocol": "vless",
    "settings": {"clients": [{"id": %q}], "decryption": "none"}
  }],
  "outbounds": [{
    "protocol": "freedom",
    "settings": {"finalRules": [{"action": "allow", "ip": [%q, %q, %q, %q, %q, %q, %q]}]}
  }]
}
`,
		trafficVLESSAddress,
		trafficVLESSPort,
		backgroundTestUUID,
		trafficPublicIPv4,
		trafficPublicIPv6,
		trafficLANIPv4,
		trafficPolicyIPv4,
		trafficDNSIPv4,
		trafficDNSIPv6,
		trafficLANDNSIPv4,
	))
	if err := os.WriteFile(configPath, config, 0o600); err != nil {
		t.Fatal(err)
	}
	diagnostic, err := os.OpenFile(diagnosticPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command(xrayPath, "run", "-c", configPath)
	command.Env = trafficEnvironment(os.Environ())
	command.Stdout = diagnostic
	command.Stderr = diagnostic
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	if err := command.Start(); err != nil {
		_ = diagnostic.Close()
		t.Fatal(err)
	}
	if err := diagnostic.Close(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		connection, err := net.DialTimeout(
			"tcp4",
			net.JoinHostPort(trafficVLESSAddress, fmt.Sprint(trafficVLESSPort)),
			100*time.Millisecond,
		)
		if err == nil {
			_ = connection.Close()
			break
		}
		if time.Now().After(deadline) {
			detail, _ := os.ReadFile(diagnosticPath)
			t.Fatalf("Xray traffic server readiness: %v; diagnostic: %s", err, detail)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := fmt.Fprintln(os.Stdout, "READY"); err != nil {
		t.Fatal(err)
	}
	_ = os.Stdout.Sync()
	select {}
}

func startTrafficUDPEcho(t *testing.T, network, address string) {
	t.Helper()
	connection, err := net.ListenUDP(network, &net.UDPAddr{
		IP:   net.ParseIP(address),
		Port: trafficUDPPort,
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buffer := make([]byte, 64*1024)
		for {
			length, peer, err := connection.ReadFromUDP(buffer)
			if err != nil {
				return
			}
			_, _ = connection.WriteToUDP(buffer[:length], peer)
		}
	}()
}

func startTrafficDNS(t *testing.T, network, address string) {
	t.Helper()
	connection, err := net.ListenUDP(network, &net.UDPAddr{
		IP:   net.ParseIP(address),
		Port: trafficDNSPort,
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buffer := make([]byte, 512)
		for {
			length, peer, err := connection.ReadFromUDP(buffer)
			if err != nil {
				return
			}
			response, err := trafficDNSResponse(buffer[:length])
			if err == nil {
				_, _ = connection.WriteToUDP(response, peer)
			}
		}
	}()
}

func trafficDNSResponse(query []byte) ([]byte, error) {
	if len(query) < 17 || binary.BigEndian.Uint16(query[4:6]) != 1 {
		return nil, errors.New("invalid synthetic DNS query")
	}
	end := 12
	for {
		if end >= len(query) {
			return nil, errors.New("truncated synthetic DNS question")
		}
		labelLength := int(query[end])
		end++
		if labelLength == 0 {
			break
		}
		end += labelLength
	}
	end += 4
	if end > len(query) {
		return nil, errors.New("truncated synthetic DNS question fields")
	}
	response := append([]byte(nil), query[:end]...)
	binary.BigEndian.PutUint16(response[2:4], 0x8180)
	binary.BigEndian.PutUint16(response[6:8], 1)
	response = append(response,
		0xc0, 0x0c,
		0x00, 0x01,
		0x00, 0x01,
		0x00, 0x00, 0x00, 0x3c,
		0x00, 0x04,
		192, 0, 2, 123,
	)
	return response, nil
}

func assertUnboundEndpointUsesTUN(t *testing.T, handle *netlink.Handle, interfaceIndex int) {
	t.Helper()
	routes, err := handle.RouteGet(net.ParseIP(trafficVLESSAddress))
	if err != nil {
		t.Fatal(err)
	}
	for _, route := range routes {
		if route.LinkIndex == interfaceIndex {
			return
		}
	}
	t.Fatalf("ordinary route to VLESS endpoint did not select TUN: %+v", routes)
}

func assertHTTPBody(t *testing.T, address string, expectedBytes int) {
	t.Helper()
	transport := &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
		DialContext:       (&net.Dialer{Timeout: 3 * time.Second}).DialContext,
	}
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second}
	response, err := client.Get("http://" + address + "/matrix")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, int64(expectedBytes+1)))
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK || len(body) != expectedBytes || !bytes.Equal(body, trafficBody) {
		t.Fatalf("HTTP matrix response status=%d bytes=%d", response.StatusCode, len(body))
	}
}

func assertUDPEcho(t *testing.T, network, address string) {
	t.Helper()
	connection, err := net.DialTimeout(network, address, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
	payload := bytes.Repeat([]byte("udp-mtu-"), 512)
	if _, err := connection.Write(payload); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, len(payload)+1)
	length, err := connection.Read(response)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(response[:length], payload) {
		t.Fatalf("UDP echo bytes=%d expected=%d", length, len(payload))
	}
}

func assertDNSReply(t *testing.T, network, address string) {
	t.Helper()
	connection, err := net.DialTimeout(network, address, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
	query := []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x04, 'l', 'u', 'c', 'h',
		0x04, 't', 'e', 's', 't',
		0x00, 0x00, 0x01, 0x00, 0x01,
	}
	if _, err := connection.Write(query); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, 512)
	length, err := connection.Read(response)
	if err != nil {
		t.Fatal(err)
	}
	if length < len(query) || binary.BigEndian.Uint16(response[:2]) != 0x1234 ||
		binary.BigEndian.Uint16(response[2:4])&0x8000 == 0 || binary.BigEndian.Uint16(response[6:8]) != 1 {
		t.Fatalf("invalid DNS matrix response: %x", response[:length])
	}
}

func assertLoopbackDNS(t *testing.T) {
	t.Helper()
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.53"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan error, 1)
	go func() {
		buffer := make([]byte, 512)
		length, peer, err := listener.ReadFromUDP(buffer)
		if err != nil {
			done <- err
			return
		}
		response, err := trafficDNSResponse(buffer[:length])
		if err == nil {
			_, err = listener.WriteToUDP(response, peer)
		}
		done <- err
	}()
	assertDNSReply(t, "udp4", listener.LocalAddr().String())
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func trafficEnvironment(environment []string) []string {
	result := make([]string, 0, len(environment))
	for _, entry := range environment {
		key := entry
		if index := strings.IndexByte(entry, '='); index >= 0 {
			key = entry[:index]
		}
		switch strings.ToLower(key) {
		case "all_proxy", "http_proxy", "https_proxy", "no_proxy":
			continue
		default:
			result = append(result, entry)
		}
	}
	return result
}

package xray

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"luch/internal/domain"
)

const (
	testUUID = "123e4567-e89b-42d3-a456-426614174000"
	testPBK  = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)

func endpoint(link string) domain.Endpoint {
	return domain.Endpoint{Protocol: domain.ProtocolVLESS, Link: link}
}

func testTUNRenderOptions(physicalInterface string) TUNRenderOptions {
	return TUNRenderOptions{
		InterfaceName: "luch0", MTU: 1500, PhysicalInterface: physicalInterface,
		ServerResolution: &TUNServerResolution{
			Domain:    "example.test",
			Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.10")},
		},
	}
}

func TestRenderRealityGRPCUsesLoopbackMixedInbound(t *testing.T) {
	link := "vless://" + testUUID + "@example.test:443?encryption=none&flow=xtls-rprx-vision&security=reality&pbk=" + testPBK + "&sid=0123abcd&fp=chrome&sni=edge.example&type=tcp"
	data, err := Render(endpoint(link), 10808)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{
		`"listen": "127.0.0.1"`,
		`"port": 10808`,
		`"protocol": "socks"`,
		`"address": "example.test"`,
		`"flow": "xtls-rprx-vision"`,
		`"password": "` + testPBK + `"`,
		`"shortId": "0123abcd"`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("rendered config does not contain %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "publicKey") || strings.Contains(text, "direct") {
		t.Fatalf("rendered config contains legacy or fallback fields:\n%s", text)
	}
	var decoded any
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("rendered JSON is invalid: %v", err)
	}
}

func TestRenderTransportSettings(t *testing.T) {
	tests := []struct {
		name string
		link string
		want []string
	}{
		{
			name: "websocket TLS early data",
			link: "vless://" + testUUID + "@example.test:443?security=tls&type=ws&path=%2Fsocket&host=cdn.example&ed=2048&alpn=h2%2Chttp%2F1.1",
			want: []string{`"network": "ws"`, `"path": "/socket?ed=2048"`, `"host": "cdn.example"`, `"fingerprint": "chrome"`},
		},
		{
			name: "grpc multi",
			link: "vless://" + testUUID + "@example.test:443?security=tls&type=grpc&serviceName=edge&authority=cdn.example&mode=multi",
			want: []string{`"network": "grpc"`, `"serviceName": "edge"`, `"authority": "cdn.example"`, `"multiMode": true`},
		},
		{
			name: "xhttp",
			link: "vless://" + testUUID + "@example.test:443?security=tls&type=xhttp&path=%2Fx&mode=stream-up",
			want: []string{`"network": "xhttp"`, `"mode": "stream-up"`},
		},
		{
			name: "mkcp",
			link: "vless://" + testUUID + "@example.test:443?security=none&type=kcp&mtu=1350&tti=50",
			want: []string{`"network": "kcp"`, `"mtu": 1350`, `"tti": 50`},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			data, err := Render(endpoint(test.link), 18080)
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range test.want {
				if !strings.Contains(string(data), want) {
					t.Fatalf("rendered config does not contain %q:\n%s", want, data)
				}
			}
		})
	}
}

func TestRenderRejectsUnsupportedProtocolAndPort(t *testing.T) {
	if _, err := Render(domain.Endpoint{Protocol: "trojan", Link: "secret"}, 10808); err == nil {
		t.Fatal("unsupported protocol was rendered")
	}
	if _, err := Render(endpoint("vless://"+testUUID+"@example.test:443"), 0); err == nil {
		t.Fatal("invalid local port was rendered")
	}
}

func TestRenderTUNKeepsLoopbackInboundAndLeavesHostSetupExternal(t *testing.T) {
	link := "vless://" + testUUID + "@example.test:443?security=tls&type=tcp"
	data, err := RenderTUN(endpoint(link), 10808, TUNRenderOptions{
		InterfaceName: "luch0", MTU: 1500, PhysicalInterface: "enp14s0",
		ServerResolution: &TUNServerResolution{
			Domain: "example.test",
			Addresses: []netip.Addr{
				netip.MustParseAddr("192.0.2.20"), netip.MustParseAddr("192.0.2.10"),
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{
		`"listen": "127.0.0.1"`,
		`"protocol": "socks"`,
		`"protocol": "tun"`,
		`"name": "luch0"`,
		`"mtu": 1500`,
		`"autoOutboundsInterface": "enp14s0"`,
		`"sockopt": {`,
		`"interface": "enp14s0"`,
		`"domainStrategy": "ForceIPv4"`,
		`"dns": {`,
		`"full:example.test": [`,
		`"192.0.2.10"`,
		`"192.0.2.20"`,
		`"address": "example.test"`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("TUN config does not contain %q:\n%s", want, text)
		}
	}
	for _, forbidden := range []string{`"gateway"`, `"autoSystemRoutingTable"`} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("TUN config contains host-managed field %q:\n%s", forbidden, text)
		}
	}
}

func TestRenderNormalModeDoesNotBindOutboundInterface(t *testing.T) {
	data, err := Render(
		endpoint("vless://"+testUUID+"@example.test:443?security=tls&type=tcp"),
		10808,
	)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), `"sockopt"`) || strings.Contains(string(data), `"interface"`) ||
		strings.Contains(string(data), `"dns"`) || strings.Contains(string(data), `"domainStrategy"`) {
		t.Fatalf("normal config contains a TUN outbound binding:\n%s", data)
	}
}

func TestRenderTUNRequiresMatchingResolutionForHostname(t *testing.T) {
	selected := endpoint("vless://" + testUUID + "@example.test:443")
	options := TUNRenderOptions{
		InterfaceName: "luch0", MTU: 1500, PhysicalInterface: "eth0",
	}
	if _, err := RenderTUN(selected, 10808, options); err == nil ||
		!strings.Contains(err.Error(), "requires a pre-route DNS resolution") {
		t.Fatalf("missing resolution error = %v", err)
	}
	options.ServerResolution = &TUNServerResolution{
		Domain: "different.example", Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.10")},
	}
	if _, err := RenderTUN(selected, 10808, options); err == nil ||
		!strings.Contains(err.Error(), "does not match") {
		t.Fatalf("mismatched resolution error = %v", err)
	}
}

func TestRenderTUNLiteralIPNeedsNoDNSPin(t *testing.T) {
	data, err := RenderTUN(
		endpoint("vless://"+testUUID+"@192.0.2.10:443"),
		10808,
		TUNRenderOptions{InterfaceName: "luch0", MTU: 1500, PhysicalInterface: "eth0"},
	)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), `"dns"`) || strings.Contains(string(data), `"domainStrategy"`) {
		t.Fatalf("literal-IP TUN config contains a DNS pin:\n%s", data)
	}
}

func TestRenderTUNChoosesStrategyFromPinnedFamilies(t *testing.T) {
	tests := []struct {
		name      string
		addresses []netip.Addr
		strategy  string
	}{
		{
			name:      "IPv4",
			addresses: []netip.Addr{netip.MustParseAddr("192.0.2.10")},
			strategy:  "ForceIPv4",
		},
		{
			name:      "IPv6",
			addresses: []netip.Addr{netip.MustParseAddr("2001:db8::10")},
			strategy:  "ForceIPv6",
		},
		{
			name: "dual stack",
			addresses: []netip.Addr{
				netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("2001:db8::10"),
			},
			strategy: "ForceIP",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, strategy, err := renderTUNServerResolution("example.test", &TUNServerResolution{
				Domain: "example.test", Addresses: test.addresses,
			})
			if err != nil {
				t.Fatal(err)
			}
			if strategy != test.strategy {
				t.Fatalf("domain strategy = %q; want %q", strategy, test.strategy)
			}
		})
	}
}

func TestRenderTUNRejectsUnsafePhysicalInterface(t *testing.T) {
	link := endpoint("vless://" + testUUID + "@example.test:443")
	for _, name := range []string{"", "bad/name", "white space", "interface-name-that-is-too-long"} {
		t.Run(name, func(t *testing.T) {
			if _, err := RenderTUN(link, 10808, TUNRenderOptions{
				InterfaceName: "luch0", MTU: 1500, PhysicalInterface: name,
			}); err == nil {
				t.Fatalf("physical interface %q was accepted", name)
			}
		})
	}
	if _, err := RenderTUN(link, 10808, TUNRenderOptions{
		InterfaceName: "luch0", MTU: 1500, PhysicalInterface: "luch0",
	}); err == nil {
		t.Fatal("same TUN and physical interface was accepted")
	}
}

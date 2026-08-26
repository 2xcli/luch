package vless

import (
	"strings"
	"testing"

	"luch/internal/domain"
)

const testLink = "vless://123e4567-e89b-42d3-a456-426614174000@Example.COM:443?security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&fp=chrome&type=grpc&serviceName=edge#Germany"

func TestParseNormalizesVLESSLink(t *testing.T) {
	endpoint, err := Parse("home", testLink)
	if err != nil {
		t.Fatal(err)
	}
	if endpoint.Protocol != domain.ProtocolVLESS {
		t.Fatalf("protocol = %q", endpoint.Protocol)
	}
	if endpoint.Address != "example.com:443" {
		t.Fatalf("address = %q", endpoint.Address)
	}
	if strings.Contains(endpoint.Link, "#") || strings.Contains(endpoint.Link, "Germany") {
		t.Fatalf("display fragment remained in canonical link: %q", endpoint.Link)
	}
	for _, want := range []string{"encryption=none", "security=reality", "type=grpc"} {
		if !strings.Contains(endpoint.Link, want) {
			t.Fatalf("canonical link %q does not contain %q", endpoint.Link, want)
		}
	}
}

func TestIdentityIgnoresFragmentAndQueryOrder(t *testing.T) {
	first, err := Parse("first", testLink)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Parse("second", "vless://123e4567-e89b-42d3-a456-426614174000@example.com:443?serviceName=edge&type=grpc&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&security=reality#Other")
	if err != nil {
		t.Fatal(err)
	}
	if first.ID != second.ID {
		t.Fatalf("stable identity changed: %q != %q", first.ID, second.ID)
	}
}

func TestParseRejectsUnsafeOrUnsupportedValues(t *testing.T) {
	tests := map[string]string{
		"missing reality key":         "vless://123e4567-e89b-42d3-a456-426614174000@example.com:443?security=reality&fp=chrome&type=grpc",
		"missing reality fingerprint": "vless://123e4567-e89b-42d3-a456-426614174000@example.com:443?security=reality&pbk=public-key&type=grpc",
		"reality over websocket":      "vless://123e4567-e89b-42d3-a456-426614174000@example.com:443?security=reality&pbk=public-key&fp=chrome&type=ws",
		"duplicate query field":       "vless://123e4567-e89b-42d3-a456-426614174000@example.com:443?security=tls&security=reality",
		"empty defaulted field":       "vless://123e4567-e89b-42d3-a456-426614174000@example.com:443?security=",
		"unsupported scheme":          "trojan://secret@example.com:443",
		"unsupported transport":       "vless://123e4567-e89b-42d3-a456-426614174000@example.com:443?security=tls&type=quic",
		"removed HTTP transport":      "vless://123e4567-e89b-42d3-a456-426614174000@example.com:443?security=tls&type=http",
		"unknown query field":         "vless://123e4567-e89b-42d3-a456-426614174000@example.com:443?security=tls&ignored=yes",
		"invalid reality password":    "vless://123e4567-e89b-42d3-a456-426614174000@example.com:443?security=reality&pbk=short&fp=chrome",
		"unexpected URL path":         "vless://123e4567-e89b-42d3-a456-426614174000@example.com:443/not-a-query?security=tls",
		"embedded newline":            testLink + "\nignored",
	}
	for name, link := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse("home", link); err == nil {
				t.Fatal("invalid link was accepted")
			}
		})
	}
}

func TestParseAcceptsCurrentShareLinkTransports(t *testing.T) {
	for _, transport := range []string{"tcp", "kcp", "ws", "grpc", "httpupgrade", "xhttp", "raw", "splithttp"} {
		t.Run(transport, func(t *testing.T) {
			link := "vless://123e4567-e89b-42d3-a456-426614174000@example.com:443?security=tls&type=" + transport
			if _, err := Parse("home", link); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestDecodeReturnsNormalizedRendererFields(t *testing.T) {
	config, err := Decode("vless://123e4567-e89b-42d3-a456-426614174000@example.com:443?security=tls&type=ws&path=%2Fsocket&host=cdn.example&ed=2048&alpn=h2%2Chttp%2F1.1")
	if err != nil {
		t.Fatal(err)
	}
	if config.Transport != "ws" || config.Path != "/socket" || config.Host != "cdn.example" || config.EarlyData != 2048 {
		t.Fatalf("transport config = %+v", config)
	}
	if config.ServerName != "example.com" || config.Fingerprint != "chrome" {
		t.Fatalf("TLS defaults = %+v", config)
	}
	if strings.Join(config.ALPN, ",") != "h2,http/1.1" {
		t.Fatalf("ALPN = %q", config.ALPN)
	}
}

func TestDecodeRejectsArbitraryProtocolJSON(t *testing.T) {
	for _, field := range []string{
		"extra=%7B%22noSSEHeader%22%3Atrue%7D&type=xhttp",
		"fm=%7B%22tcp%22%3A%5B%5D%7D&type=tcp",
	} {
		if _, err := Decode("vless://123e4567-e89b-42d3-a456-426614174000@example.com:443?security=tls&" + field); err == nil {
			t.Fatalf("arbitrary JSON field was accepted: %s", field)
		}
	}
}

func TestParsePreservesMLKEMValueCase(t *testing.T) {
	const encryption = "mlkem768x25519plus.native.0rtt.AbCdEf"
	endpoint, err := Parse("home", "vless://123e4567-e89b-42d3-a456-426614174000@example.com:443?security=tls&encryption="+encryption)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(endpoint.Link, encryption) {
		t.Fatalf("canonical link changed encryption value: %q", endpoint.Link)
	}
}

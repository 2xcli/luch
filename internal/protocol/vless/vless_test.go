package vless

import (
	"encoding/base64"
	"net/url"
	"reflect"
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

func TestParseRealityMLKEMHintCanonicalIdentity(t *testing.T) {
	const encryption = "mlkem768x25519plus.native.0rtt.AbCdEf"
	const pbk = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	// This synthetic key tests the parser's length check, not cryptographic validity.
	pqv := base64.RawURLEncoding.EncodeToString(make([]byte, 1952))
	query := "type=raw&security=reality&fp=chrome&pbk=" + pbk +
		"&sni=Edge.Example&sid=01aB&flow=xtls-rprx-vision&spx=%2Fprobe&pqv=" + pqv +
		"&encryption=" + encryption
	const server = "vless://123e4567-e89b-42d3-a456-426614174000@Example.COM:443?"
	baseline, err := Parse("original", server+query+"#Original")
	if err != nil {
		t.Fatal(err)
	}
	wantLink := strings.Replace(server, "Example.COM", "example.com", 1) +
		"encryption=" + encryption + "&flow=xtls-rprx-vision&fp=chrome&pbk=" + pbk +
		"&pqv=" + pqv + "&security=reality&sid=01aB&sni=Edge.Example&spx=%2Fprobe&type=tcp"
	if baseline.Link != wantLink {
		t.Fatalf("canonical link = %q; want %q", baseline.Link, wantLink)
	}
	wantConfig := Config{
		UUID: "123e4567-e89b-42d3-a456-426614174000", Address: "example.com", Port: 443,
		Encryption: encryption, Flow: "xtls-rprx-vision", Transport: "tcp", Security: "reality",
		ServerName: "Edge.Example", Fingerprint: "chrome", RealityPassword: pbk,
		ShortID: "01aB", MLDSA65Verify: pqv, SpiderX: "/probe",
	}
	fields := strings.Split(query, "&")
	for left, right := 0, len(fields)-1; left < right; left, right = left+1, right-1 {
		fields[left], fields[right] = fields[right], fields[left]
	}
	reordered := strings.Join(fields, "&")
	for name, link := range map[string]string{
		"unhinted":          server + reordered + "#Renamed",
		"hinted":            server + query + "&support-x25519mlkem768=true#Hinted",
		"encoded reordered": server + "support-x25519mlkem768=%74rue&" + reordered + "#Other",
	} {
		t.Run(name, func(t *testing.T) {
			got, err := Parse("renamed", link)
			if err != nil {
				t.Fatal(err)
			}
			if got.Link != baseline.Link || got.ID != baseline.ID {
				t.Fatalf("hint, order or fragment changed identity: ID %q, link %q", got.ID, got.Link)
			}
			if strings.Contains(got.Link, "support-x25519mlkem768") {
				t.Fatal("hint remained in canonical link")
			}
			for _, raw := range []string{link, got.Link} {
				config, err := Decode(raw)
				if err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(config, wantConfig) {
					t.Fatalf("decoded config = %+v; want %+v", config, wantConfig)
				}
			}
			reparsed, err := Parse("reparsed", got.Link)
			if err != nil {
				t.Fatal(err)
			}
			if reparsed.Link != got.Link || reparsed.ID != got.ID {
				t.Fatal("canonical reparsing changed identity")
			}
		})
	}
}

func TestDecodeRealityMLKEMHintValidation(t *testing.T) {
	base := strings.Split(testLink, "#")[0]
	prefix := strings.Split(testLink, "?")[0] + "?"
	const hint = "&support-x25519mlkem768=true"
	tests := []struct {
		name string
		link string
		ok   bool
	}{
		{"true reality chrome", base + hint, true},
		{"decoded true", base + "&support-x25519mlkem768=%74rue", true},
		{"decoded key", base + "&%73upport-x25519mlkem768=true", true},
		{"normalized security and fingerprint", strings.Replace(strings.Replace(base, "security=reality", "security=%20ReAlItY%20", 1), "fp=chrome", "fp=%20chrome%20", 1) + hint, true},
		{"no hint chrome", base, true},
		{"no hint firefox", strings.Replace(base, "fp=chrome", "fp=firefox", 1), true},
		{"no hint case preserved", strings.Replace(base, "fp=chrome", "fp=Chrome", 1), true},
		{"false", base + "&support-x25519mlkem768=false", false},
		{"uppercase", base + "&support-x25519mlkem768=TRUE", false},
		{"mixed case", base + "&support-x25519mlkem768=True", false},
		{"one", base + "&support-x25519mlkem768=1", false},
		{"short bool", base + "&support-x25519mlkem768=t", false},
		{"empty", base + "&support-x25519mlkem768=", false},
		{"bare", base + "&support-x25519mlkem768", false},
		{"leading space", base + "&support-x25519mlkem768=%20true", false},
		{"trailing space", base + "&support-x25519mlkem768=true+", false},
		{"newline", base + "&support-x25519mlkem768=true%0A", false},
		{"duplicate equal", base + hint + hint, false},
		{"duplicate encoded key", base + hint + "&%73upport-x25519mlkem768=true", false},
		{"duplicate empty", base + hint + "&support-x25519mlkem768=", false},
		{"duplicate different", base + hint + "&support-x25519mlkem768=false", false},
		{"tls", prefix + "security=tls&fp=chrome" + hint, false},
		{"tls default fingerprint", prefix + "security=tls" + hint, false},
		{"none", prefix + "security=none" + hint, false},
		{"default security", prefix + "encryption=none" + hint, false},
		{"firefox", strings.Replace(base, "fp=chrome", "fp=firefox", 1) + hint, false},
		{"fingerprint case", strings.Replace(base, "fp=chrome", "fp=Chrome", 1) + hint, false},
		{"missing fingerprint", strings.Replace(base, "&fp=chrome", "", 1) + hint, false},
		{"unknown key", base + hint + "&ignored=yes", false},
		{"hint key case", base + "&Support-x25519mlkem768=true", false},
		{"different hint key", base + "&support-x25519-mlkem768=true", false},
		{"invalid transport", strings.Replace(base, "type=grpc", "type=ws", 1) + hint, false},
		{"invalid flow", base + hint + "&flow=xtls-rprx-vision", false},
		{"invalid password", strings.Replace(base, "pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "pbk=short", 1) + hint, false},
		{"invalid pqv", base + hint + "&pqv=short", false},
		{"invalid encryption", base + hint + "&encryption=unsupported", false},
		{"arbitrary fm", base + hint + "&fm=%7B%7D", false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, decodeErr := Decode(test.link)
			_, parseErr := Parse("home", test.link)
			if (decodeErr == nil) != test.ok || (parseErr == nil) != test.ok {
				t.Fatalf("accepted = %v/%v; want %v (Decode: %v, Parse: %v)", decodeErr == nil, parseErr == nil, test.ok, decodeErr, parseErr)
			}
		})
	}
}

func TestParseRejectsMalformedQuery(t *testing.T) {
	const marker = "synthetic-private-marker"
	prefix, rest, _ := strings.Cut(testLink, "?")
	valid := strings.Split(rest, "#")[0]
	for _, escape := range []string{"%", "%0", "%GG"} {
		for name, query := range map[string]string{
			"pqv":                valid + "&pqv=" + marker + escape,
			"security":           "security=" + marker + escape,
			"hint":               valid + "&support-x25519mlkem768=" + marker + escape,
			"key":                valid + "&" + marker + escape + "=true",
			"duplicate security": valid + "&security=" + marker + escape,
		} {
			t.Run(name+"/"+escape, func(t *testing.T) {
				assertMalformedVLESSQuery(t, prefix+"?"+query)
			})
		}
	}
	for name, query := range map[string]string{
		"semicolon pqv":      valid + "&pqv=" + marker + ";ignored=true",
		"semicolon security": "security=" + marker + ";security=reality",
		"semicolon unknown":  valid + "&" + marker + ";ignored=true",
	} {
		t.Run(name, func(t *testing.T) {
			assertMalformedVLESSQuery(t, prefix+"?"+query)
		})
	}
	t.Run("valid percent escapes", func(t *testing.T) {
		query := strings.Replace(valid, "security=reality", "secur%69ty=%72eality", 1)
		query = strings.Replace(query, "fp=chrome", "fp=%63hrome", 1)
		query = strings.Replace(query, "serviceName=edge", "serviceName=edge%3B"+marker+"%25", 1)
		link := prefix + "?" + query + "&support-x25519mlkem768=%74rue"
		endpoint, err := Parse("home", link)
		if err != nil {
			t.Fatal(err)
		}
		config, err := Decode(link)
		if err != nil {
			t.Fatal(err)
		}
		if config.Security != "reality" || config.Fingerprint != "chrome" || config.ServiceName != "edge;"+marker+"%" {
			t.Fatalf("valid escapes decoded incorrectly: %+v", config)
		}
		canonical, err := url.Parse(endpoint.Link)
		if err != nil {
			t.Fatal(err)
		}
		if canonical.Query().Get("serviceName") != config.ServiceName {
			t.Fatal("canonical encoding lost escaped semicolon or percent")
		}
	})
}

func assertMalformedVLESSQuery(t *testing.T, link string) {
	t.Helper()
	_, parseErr := Parse("home", link)
	config, decodeErr := Decode(link)
	for name, err := range map[string]error{"Parse": parseErr, "Decode": decodeErr} {
		if err == nil {
			t.Fatalf("%s accepted a malformed query", name)
		}
		if err.Error() != "VLESS query is invalid" ||
			strings.Contains(err.Error(), "synthetic-private-marker") || strings.Contains(err.Error(), link) {
			t.Fatalf("%s returned a non-generic or unsafe error: %v", name, err)
		}
	}
	if !reflect.DeepEqual(config, Config{}) {
		t.Fatal("malformed query returned a partial config")
	}
}

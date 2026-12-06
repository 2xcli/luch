package subscription

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestCanonicalHTTPSOriginContract(t *testing.T) {
	for _, test := range []struct {
		raw  string
		want string
	}{
		{"https://EXAMPLE.test/path?token=one", "https://example.test"},
		{"https://example.test./", "https://example.test"},
		{"https://example.test:443/", "https://example.test"},
		{"https://example.test:00443/", "https://example.test"},
		{"https://example.test:/", "https://example.test"},
		{"https://example.test:08443/", "https://example.test:8443"},
		{"https://example.test:000/", "https://example.test:0"},
		{"https://example.test:000999999999999999999999/", "https://example.test:999999999999999999999"},
		{"https://BÜCHER.example/", "https://xn--bcher-kva.example"},
		{"https://bu\u0308cher.example/", "https://xn--bcher-kva.example"},
		{"https://xn--bcher-kva.example/", "https://xn--bcher-kva.example"},
		{"https://XN--BCHER-KVA.example.:00443/", "https://xn--bcher-kva.example"},
		{"https://bücher.example\u3002/", "https://xn--bcher-kva.example"},
		{"https://faß.example/", "https://xn--fa-hia.example"},
		{"https://192.0.2.1:00443/", "https://192.0.2.1"},
		{"https://[2001:0DB8:0000:0000:0000:0000:0000:0001]/", "https://[2001:db8::1]"},
		{"https://[2001:db8::1]:00443/", "https://[2001:db8::1]"},
		{"https://[2001:db8::1]:08443/", "https://[2001:db8::1]:8443"},
		{"https://[0:0:0:0:0:ffff:c000:201]/", "https://[::ffff:192.0.2.1]"},
		{"https://[FE80:0:0:0:0:0:0:1%25ETH0]/", "https://[fe80::1%ETH0]"},
		{"https://private_NAME.test/list", "https://private_name.test"},
		{"https://ab--legacy.test/list", "https://ab--legacy.test"},
		{"https://example.test../list", "https://example.test."},
	} {
		t.Run(test.raw, func(t *testing.T) {
			parsed, err := validateURL(test.raw)
			if err != nil {
				t.Fatal(err)
			}
			original := *parsed
			got, err := canonicalHTTPSOrigin(parsed)
			if err != nil || got != test.want {
				t.Fatalf("origin = %q, error = %v; want %q", got, err, test.want)
			}
			if *parsed != original {
				t.Fatal("origin derivation rewrote the outgoing URL")
			}
		})
	}
}

func TestHWIDFullHMACVersionedContract(t *testing.T) {
	var secret [32]byte
	for index := range secret {
		secret[index] = byte(index)
	}
	// Independent HMAC-SHA256 vector for the exact separator, NUL and origin.
	const want = "c015c44fc30a63ceafc3334c48db43ae92b3a34a3a16c402c0b484ac7153b5c9"
	if got := hwidForOrigin(secret, "https://example.test"); got != want {
		t.Fatalf("wire identity = %q, want fixed v1 derivation vector", got)
	}
	for _, origin := range []string{
		"https://other.test", "https://sub.example.test", "https://example.test:8443",
		"https://192.0.2.1", "https://[::ffff:192.0.2.1]",
	} {
		if got := hwidForOrigin(secret, origin); got == want || len(got) != 64 {
			t.Fatalf("origin %q has an unscoped or truncated identity", origin)
		}
	}
	secret[0]++
	if hwidForOrigin(secret, "https://example.test") == want {
		t.Fatal("different installation secrets share an identity")
	}
}

func TestHWIDCanonicalAliasesShareScope(t *testing.T) {
	for _, aliases := range [][]string{
		{"https://example.test/one?token=one", "https://EXAMPLE.test.:00443/two?token=two", "https://example.test:/three"},
		{"https://bücher.example/list", "https://XN--BCHER-KVA.example:443/other"},
		{"https://[2001:0DB8:0:0:0:0:0:1]/first", "https://[2001:db8::1]:00443/second"},
	} {
		want := ""
		for _, raw := range aliases {
			parsed, err := validateURL(raw)
			if err != nil {
				t.Fatal(err)
			}
			origin, err := canonicalHTTPSOrigin(parsed)
			if err != nil {
				t.Fatal(err)
			}
			got := hwidForOrigin([32]byte{1}, origin)
			if want != "" && got != want {
				t.Fatal("canonical origin aliases produced different identities")
			}
			want = got
		}
	}
}

func TestHWIDHeaderDiagnostics(t *testing.T) {
	for _, test := range []struct {
		name   string
		status int
		header http.Header
		want   string
	}{
		{"ordinary success", 200, nil, ""},
		{"active success", 200, hwidHeaders("X-Hwid-Active", "true"), ""},
		{"limit success", 200, hwidHeaders("X-Hwid-Limit", "true"), ""},
		{"active and full success", 200, hwidHeaders("X-Hwid-Active", "true", "X-Hwid-Limit", "true"), ""},
		{"ordinary missing", 404, nil, "subscription server returned HTTP 404"},
		{"active missing", 404, hwidHeaders("X-Hwid-Active", "true"), "subscription server returned HTTP 404"},
		{"active full missing", 404, hwidHeaders("X-Hwid-Active", "true", "X-Hwid-Limit", "true"), "subscription server returned HTTP 404"},
		{"required", 404, hwidHeaders("X-Hwid-Active", "true", "X-Hwid-Not-Supported", "true"), "HWID is required or was not accepted"},
		{"blocked", 404, hwidHeaders("X-Hwid-Active", "true", "X-Hwid-Blocked", "true"), "HWID is blocked"},
		{"no slot", 404, hwidHeaders("X-Hwid-Active", "true", "X-Hwid-Max-Devices-Reached", "true", "X-Hwid-Limit", "true"), "HWID device limit reached"},
		{"preserve forbidden", 403, hwidHeaders("X-Hwid-Active", "true", "X-Hwid-Blocked", "true"), "HWID is blocked"},
		{"preserve success status", 200, hwidHeaders("X-Hwid-Active", "true", "X-Hwid-Blocked", "true"), "HWID is blocked"},
		{"case insensitive boolean", 429, hwidHeaders("X-Hwid-Active", " TRUE ", "X-Hwid-Max-Devices-Reached", "True"), "HWID device limit reached"},
		{"false cause", 404, hwidHeaders("X-Hwid-Active", "true", "X-Hwid-Blocked", "false"), "subscription server returned HTTP 404"},
		{"numeric not true", 404, hwidHeaders("X-Hwid-Active", "true", "X-Hwid-Blocked", "1"), "subscription server returned HTTP 404"},
		{"unknown value not true", 404, hwidHeaders("X-Hwid-Active", "true", "X-Hwid-Blocked", "blocked-private-marker"), "subscription server returned HTTP 404"},
		{"inactive cause", 404, hwidHeaders("X-Hwid-Active", "false", "X-Hwid-Blocked", "true"), "subscription server returned HTTP 404"},
		{"cause without active", 404, hwidHeaders("X-Hwid-Blocked", "true"), "subscription server returned HTTP 404"},
		{"conflicting causes", 404, hwidHeaders("X-Hwid-Active", "true", "X-Hwid-Blocked", "true", "X-Hwid-Not-Supported", "true"), "subscription server returned HTTP 404"},
		{"unknown header", 404, hwidHeaders("X-Hwid-Active", "true", "X-Hwid-Required", "true", "X-Hwid-Limit-Reached", "true"), "subscription server returned HTTP 404"},
		{"joined value not true", 404, hwidHeaders("X-Hwid-Active", "true", "X-Hwid-Blocked", "true, false"), "subscription server returned HTTP 404"},
		{"repeated cause is ambiguous", 404, http.Header{"X-Hwid-Active": {"true"}, "X-Hwid-Blocked": {"true", "false"}}, "subscription server returned HTTP 404"},
	} {
		t.Run(test.name, func(t *testing.T) {
			header := test.header.Clone()
			if header == nil {
				header = make(http.Header)
			}
			header.Set("Announce", "header-private-marker HWID required Device blocked")
			requests := 0
			wireID := ""
			transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
				requests++
				wireID = request.Header.Get(hwidHeader)
				return response(request, test.status, header, parserLinkOne+"\nbody-private-marker"), nil
			})
			_, err := newLoader(transport, fixedIdentityStore{1}).Load(t.Context(), "https://example.test/path-private-marker?token=query-private-marker")
			if test.want == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else {
				if err == nil || !strings.Contains(err.Error(), test.want) ||
					!strings.Contains(err.Error(), fmt.Sprintf("HTTP %d", test.status)) {
					t.Fatalf("error = %v, want HTTP %d and %q", err, test.status, test.want)
				}
				if test.want == "subscription server returned HTTP 404" && err.Error() != test.want {
					t.Fatalf("ordinary 404 was relabeled: %v", err)
				}
				for _, private := range []string{
					"example.test", "path-private-marker", "query-private-marker", "body-private-marker",
					"header-private-marker", "blocked-private-marker", wireID,
				} {
					if private != "" && strings.Contains(err.Error(), private) {
						t.Fatalf("diagnostic exposed untrusted or identifying data: %v", err)
					}
				}
			}
			if requests != 1 {
				t.Fatalf("requests = %d; HWID errors must not retry", requests)
			}
		})
	}
}

func hwidHeaders(pairs ...string) http.Header {
	header := make(http.Header)
	for index := 0; index < len(pairs); index += 2 {
		header.Set(pairs[index], pairs[index+1])
	}
	return header
}

func TestHWIDRejectionDummyPlainAndBase64(t *testing.T) {
	for _, test := range []struct {
		label string
		want  string
	}{
		{"HWID%20required", "HWID is required or was not accepted"},
		{"Device%20blocked", "HWID is blocked"},
		{"Device%20limit%20reached", "HWID device limit reached"},
	} {
		for _, form := range []struct {
			name     string
			encoding *base64.Encoding
		}{
			{"plain", nil},
			{"standard padded", base64.StdEncoding},
			{"standard raw", base64.RawStdEncoding},
			{"URL padded", base64.URLEncoding},
			{"URL raw", base64.RawURLEncoding},
		} {
			t.Run(test.label+"/"+form.name, func(t *testing.T) {
				body := "socks://192.0.2.1:1#" + test.label + "\n"
				if form.encoding != nil {
					body = form.encoding.EncodeToString([]byte(body))
				}
				transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
					return response(request, http.StatusOK, hwidHeaders("X-Hwid-Active", "true"), body), nil
				})
				_, err := newLoader(transport, fixedIdentityStore{1}).Load(t.Context(), "https://example.test/private-token")
				if err == nil || !strings.Contains(err.Error(), "HTTP 200") || !strings.Contains(err.Error(), test.want) {
					t.Fatalf("dummy response error = %v", err)
				}
				if strings.Contains(err.Error(), "192.0.2.1") || strings.Contains(err.Error(), "private-token") {
					t.Fatalf("dummy diagnostic exposed response/request content: %v", err)
				}
			})
		}
	}
}

func TestHWIDDummyRecognitionDoesNotGeneralize(t *testing.T) {
	const dummy = "socks://192.0.2.1:1#Device%20blocked"
	for _, test := range []struct {
		name    string
		status  int
		header  http.Header
		body    string
		success bool
	}{
		{"no active", 200, nil, dummy, false},
		{"false active", 200, hwidHeaders("X-Hwid-Active", "false"), dummy, false},
		{"only limit", 200, hwidHeaders("X-Hwid-Limit", "true"), dummy, false},
		{"not 200", 201, hwidHeaders("X-Hwid-Active", "true"), dummy, false},
		{"ordinary 404 with dummy", 404, hwidHeaders("X-Hwid-Active", "true"), dummy, false},
		{"different address", 200, nil, "socks://192.0.2.2:1#Device%20blocked", false},
		{"local SOCKS", 200, nil, "socks://127.0.0.1:1080#Device%20blocked", false},
		{"different port", 200, nil, "socks://192.0.2.1:2#Device%20blocked", false},
		{"different port spelling", 200, nil, "socks://192.0.2.1:01#Device%20blocked", false},
		{"unknown label", 200, nil, "socks://192.0.2.1:1#Unknown%20private-marker", false},
		{"query", 200, nil, "socks://192.0.2.1:1?private-marker#Device%20blocked", false},
		{"credentials", 200, nil, "socks://user:private-marker@192.0.2.1:1#Device%20blocked", false},
		{"path", 200, nil, "socks://192.0.2.1:1/private-marker#Device%20blocked", false},
		{"unencoded label", 200, nil, "socks://192.0.2.1:1#Device blocked", false},
		{"duplicate dummy", 200, nil, dummy + "\n" + dummy, false},
		{"other unsupported node", 200, nil, dummy + "\nvmess://private-marker", false},
		{"supported node", 200, nil, dummy + "\n" + parserLinkOne, true},
		{"known label on VLESS", 200, nil, strings.Split(parserLinkOne, "#")[0] + "#Device%20blocked", true},
		{"announce alone", 200, hwidHeaders("Announce", "base64:"+base64.StdEncoding.EncodeToString([]byte("Device blocked private-marker"))), parserLinkOne, true},
		{"JSON dummy unsupported", 200, nil, `{"tag":"proxy","protocol":"blackhole","settings":{}}`, false},
		{"YAML dummy unsupported", 200, nil, "proxies:\n- name: Device blocked\n  type: socks5\n  server: 192.0.2.1\n  port: 1", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			header := test.header
			if header == nil && test.name != "no active" {
				header = hwidHeaders("X-Hwid-Active", "true", "Announce", "HWID required private-marker")
			}
			transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
				return response(request, test.status, header, test.body), nil
			})
			result, err := newLoader(transport, fixedIdentityStore{1}).Load(t.Context(), "https://example.test/list")
			if test.success {
				if err != nil || len(result.Endpoints) != 1 {
					t.Fatalf("ordinary subscription result = %+v, error = %v", result, err)
				}
				return
			}
			if err == nil || strings.Contains(err.Error(), "HWID") ||
				strings.Contains(err.Error(), "private-marker") || strings.Contains(err.Error(), "192.0.2.1") {
				t.Fatalf("unrelated response was classified as HWID or exposed data: %v", err)
			}
			if test.status == 404 && err.Error() != "subscription server returned HTTP 404" {
				t.Fatalf("ordinary 404 was relabeled: %v", err)
			}
		})
	}
}

func TestHWIDDummyStillHonorsBodyLimit(t *testing.T) {
	body := "socks://192.0.2.1:1#Device%20blocked\n" + strings.Repeat(" ", maxBodyBytes)
	transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		return response(request, http.StatusOK, hwidHeaders("X-Hwid-Active", "true"), body), nil
	})
	_, err := newLoader(transport, fixedIdentityStore{1}).Load(t.Context(), "https://example.test/list")
	if err == nil || !strings.Contains(err.Error(), "exceeds 4 MiB") {
		t.Fatalf("body limit error = %v", err)
	}
}

func TestHWIDLoaderPreservesParserLimits(t *testing.T) {
	for _, test := range []struct {
		name  string
		body  string
		cause string
	}{
		{"entries", parserLinkOne + "\n" + strings.Repeat("vmess://unsupported\n", maxEntries), "5000 entries"},
		{"endpoints", manySupportedLinks(maxEndpoints + 1), "2000 supported endpoints"},
	} {
		t.Run(test.name, func(t *testing.T) {
			transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
				return response(request, http.StatusOK, hwidHeaders("X-Hwid-Active", "true"), test.body), nil
			})
			_, err := newLoader(transport, fixedIdentityStore{1}).Load(t.Context(), "https://example.test/list")
			if err == nil || !strings.Contains(err.Error(), test.cause) {
				t.Fatalf("parser limit error = %v", err)
			}
		})
	}
}

func manySupportedLinks(count int) string {
	var body strings.Builder
	for index := range count {
		fmt.Fprintf(&body, "vless://%08x-e89b-42d3-a456-426614174000@one.example:443?security=tls&encryption=none&type=tcp#node\n", index+1)
	}
	return body.String()
}

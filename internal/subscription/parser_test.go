package subscription

import (
	"encoding/base64"
	"reflect"
	"strings"
	"testing"
)

const (
	parserLinkOne = "vless://123e4567-e89b-42d3-a456-426614174000@one.example:443?encryption=none&security=tls&type=ws&path=%2Fws#Нидерланды%20🇳🇱"
	parserLinkTwo = "vless://223e4567-e89b-42d3-a456-426614174000@two.example:443?encryption=none&security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&fp=chrome&type=grpc#Germany"
)

func TestParsePlainMixedSubscription(t *testing.T) {
	body := strings.Join([]string{
		parserLinkOne,
		"vmess://unsupported",
		"vless://not-valid",
		parserLinkTwo,
		parserLinkOne,
	}, "\n")
	result, err := Parse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Endpoints) != 2 || result.Skipped != 3 {
		t.Fatalf("result = %+v", result)
	}
	if result.Endpoints[0].Name != "Нидерланды 🇳🇱" || result.Endpoints[1].Name != "Germany" {
		t.Fatalf("endpoint names = %q, %q", result.Endpoints[0].Name, result.Endpoints[1].Name)
	}
}

func TestParseStandardAndURLSafeBase64(t *testing.T) {
	payload := []byte(parserLinkOne + "\r\n" + parserLinkTwo + "\r\n")
	encoded := [][]byte{
		[]byte(base64.StdEncoding.EncodeToString(payload)),
		[]byte(base64.RawURLEncoding.EncodeToString(payload)),
	}
	for index, body := range encoded {
		result, err := Parse(body)
		if err != nil {
			t.Fatalf("case %d: %v", index, err)
		}
		if len(result.Endpoints) != 2 || result.Skipped != 0 {
			t.Fatalf("case %d: %+v", index, result)
		}
	}
}

func TestParseUsesSafeFallbackName(t *testing.T) {
	link := strings.Split(parserLinkOne, "#")[0] + "#%00%0A"
	result, err := Parse([]byte(link))
	if err != nil {
		t.Fatal(err)
	}
	if result.Endpoints[0].Name != "server-1" {
		t.Fatalf("name = %q", result.Endpoints[0].Name)
	}
}

func TestParseRejectsUnsupportedOrEmptySnapshotWithoutLeakingIt(t *testing.T) {
	const secret = "super-secret-material"
	for _, body := range []string{"", "vmess://" + secret, "vless://" + secret} {
		_, err := Parse([]byte(body))
		if err == nil {
			t.Fatalf("body %q was accepted", body)
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("secret leaked in error: %v", err)
		}
	}
}

func TestParseLimitsEntries(t *testing.T) {
	lines := make([]string, maxEntries+1)
	for index := range lines {
		lines[index] = "vmess://unsupported"
	}
	lines[0] = parserLinkOne
	if _, err := Parse([]byte(strings.Join(lines, "\n"))); err == nil || !strings.Contains(err.Error(), "entries") {
		t.Fatalf("entry limit error = %v", err)
	}
}

func TestParseRealityMLKEMHintThreeNodeSubscription(t *testing.T) {
	links := []string{
		strings.Replace(strings.Replace(parserLinkTwo, "two.example", "one.example", 1), "#Germany", "#Нидерланды%20🇳🇱", 1),
		parserLinkTwo,
		strings.Replace(strings.Replace(parserLinkTwo, "two.example:443", "three.example:8443", 1), "#Germany", "#Third", 1),
	}
	baseline, err := Parse([]byte(strings.Join(links, "\n")))
	if err != nil {
		t.Fatal(err)
	}
	if len(baseline.Endpoints) != 3 || baseline.Skipped != 0 {
		t.Fatalf("baseline = %+v", baseline)
	}
	identities := make(map[string]bool)
	for index, wantName := range []string{"Нидерланды 🇳🇱", "Germany", "Third"} {
		got := baseline.Endpoints[index]
		if identities[got.ID] || got.Name != wantName {
			t.Fatalf("node %d is not distinct or has wrong name: %+v", index, got)
		}
		identities[got.ID] = true
		links[index] = strings.Replace(links[index], "#", "&support-x25519mlkem768=true#", 1)
	}
	payload := []byte(strings.Join(links, "\r\n") + "\r\n")
	for _, test := range []struct {
		name     string
		encoding *base64.Encoding
	}{
		{"plaintext", nil},
		{"standard padded", base64.StdEncoding},
		{"standard raw", base64.RawStdEncoding},
		{"URL padded", base64.URLEncoding},
		{"URL raw", base64.RawURLEncoding},
	} {
		t.Run(test.name, func(t *testing.T) {
			body := payload
			if test.encoding != nil {
				body = []byte(test.encoding.EncodeToString(payload))
			}
			got, err := Parse(body)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, baseline) {
				t.Fatalf("hint changed endpoints, names, order or skips: got %+v; want %+v", got, baseline)
			}
		})
	}
}

func TestParseRealityMLKEMHintPreservesSkipPolicy(t *testing.T) {
	baseline, err := Parse([]byte(parserLinkTwo))
	if err != nil {
		t.Fatal(err)
	}
	hinted := strings.Replace(parserLinkTwo, "#", "&support-x25519mlkem768=true#", 1)
	malformed := strings.Split(parserLinkTwo, "?")[0] + "?security=synthetic-private-marker%GG"
	unknown := strings.Replace(hinted, "#", "&ignored=true#", 1)
	for _, test := range []struct {
		name    string
		lines   []string
		skipped int
	}{
		{"unhinted first", []string{parserLinkTwo, hinted}, 1},
		{"hinted first", []string{hinted, parserLinkTwo}, 1},
		{"partial snapshot", []string{malformed, hinted, unknown, "vmess://unsupported"}, 3},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := Parse([]byte(strings.Join(test.lines, "\n")))
			if err != nil {
				t.Fatal(err)
			}
			if got.Skipped != test.skipped || !reflect.DeepEqual(got.Endpoints, baseline.Endpoints) {
				t.Fatalf("skip policy changed: got %+v; want endpoints %+v, skips %d", got, baseline.Endpoints, test.skipped)
			}
		})
	}
	t.Run("all invalid", func(t *testing.T) {
		body := strings.Join([]string{
			malformed, unknown, strings.Replace(hinted, "mlkem768=true", "mlkem768=false", 1), "vmess://unsupported",
		}, "\n")
		if _, err := Parse([]byte(body)); err == nil || strings.Contains(err.Error(), "synthetic-private-marker") {
			t.Fatalf("all-invalid snapshot returned no error or leaked input: %v", err)
		}
	})
}

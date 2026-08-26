package subscription

import (
	"encoding/base64"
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

package subscription

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"luch/internal/application"
	"luch/internal/domain"
	"luch/internal/protocol/vless"
)

const (
	maxEntries   = 5000
	maxEndpoints = 2000
)

var linkPrefixes = []string{
	"vless://", "vmess://", "trojan://", "ss://", "ssr://",
	"hysteria://", "hysteria2://", "hy2://", "tuic://", "socks://",
}

type Result = application.SubscriptionSnapshot

func Parse(body []byte) (Result, error) {
	payload, err := decodePayload(body)
	if err != nil {
		return Result{}, err
	}

	lines := bytes.Split(payload, []byte{'\n'})
	result := Result{Endpoints: make([]domain.Endpoint, 0)}
	identities := make(map[string]struct{})
	entries := 0
	for lineNumber, rawLine := range lines {
		line := strings.TrimSpace(strings.TrimPrefix(string(rawLine), "\ufeff"))
		if line == "" {
			continue
		}
		entries++
		if entries > maxEntries {
			return Result{}, fmt.Errorf("subscription contains more than %d entries", maxEntries)
		}
		if !strings.HasPrefix(strings.ToLower(line), "vless://") {
			result.Skipped++
			continue
		}
		endpoint, err := vless.Parse(endpointName(line, lineNumber+1), line)
		if err != nil {
			result.Skipped++
			continue
		}
		if _, exists := identities[endpoint.ID]; exists {
			result.Skipped++
			continue
		}
		if len(result.Endpoints) >= maxEndpoints {
			return Result{}, fmt.Errorf("subscription contains more than %d supported endpoints", maxEndpoints)
		}
		identities[endpoint.ID] = struct{}{}
		result.Endpoints = append(result.Endpoints, endpoint)
	}
	if len(result.Endpoints) == 0 {
		return Result{}, errors.New("subscription contains no supported VLESS endpoints")
	}
	return result, nil
}

func decodePayload(body []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(body, []byte("\xef\xbb\xbf")))
	if len(trimmed) == 0 {
		return nil, errors.New("subscription response is empty")
	}
	if containsShareLink(trimmed) {
		return trimmed, nil
	}

	compact := bytes.Join(bytes.Fields(trimmed), nil)
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, encoding := range encodings {
		decoded, err := encoding.DecodeString(string(compact))
		if err == nil && utf8.Valid(decoded) && containsShareLink(decoded) {
			return decoded, nil
		}
	}
	return nil, errors.New("subscription response is neither a plain nor base64 share-link list")
}

func containsShareLink(payload []byte) bool {
	for _, rawLine := range bytes.Split(payload, []byte{'\n'}) {
		line := strings.ToLower(strings.TrimSpace(string(rawLine)))
		for _, prefix := range linkPrefixes {
			if strings.HasPrefix(line, prefix) {
				return true
			}
		}
	}
	return false
}

func endpointName(link string, fallbackNumber int) string {
	parsed, err := url.Parse(link)
	if err == nil {
		var clean strings.Builder
		for _, value := range parsed.Fragment {
			if !unicode.IsControl(value) {
				clean.WriteRune(value)
			}
		}
		name := strings.Join(strings.Fields(clean.String()), " ")
		runes := []rune(name)
		if len(runes) > 128 {
			name = string(runes[:128])
		}
		if domain.ValidEndpointName(name) {
			return name
		}
	}
	return fmt.Sprintf("server-%d", fallbackNumber)
}

package subscription

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"golang.org/x/net/idna"
)

const (
	hwidHeader = "X-HWID"
	hwidDomain = "luch/subscription-hwid/v1\x00"
)

// canonicalHTTPSOrigin is an identity contract, not URL rewriting or additional
// ASCII hostname validation. Changing it can consume new provider device slots.
//
// The scope is https://host[:port], without path, query, source name or fragment.
// DNS names are lowercase, Unicode uses the pinned IDNA Lookup mapping, and one
// terminal DNS root dot is removed. Already-ASCII names bypass IDNA validation
// just as net/http does, preserving accepted names such as private_name.test.
// IP literals use netip's canonical spelling and IPv6 brackets. IPv6 zones keep
// their case; IPv4-mapped IPv6 stays distinct from IPv4. Ports lose leading zeros;
// missing, empty and 443 are equivalent. Derivation never performs a DNS lookup.
func canonicalHTTPSOrigin(parsed *url.URL) (string, error) {
	if err := validateParsedURL(parsed); err != nil {
		return "", errors.New("subscription URL is not a valid HTTPS origin")
	}
	host := parsed.Hostname()
	if address, err := netip.ParseAddr(host); err == nil {
		host = address.String()
		if address.Is6() {
			host = "[" + host + "]"
		}
	} else {
		for index := 0; index < len(host); index++ {
			if host[index] >= 0x80 {
				ascii, err := idna.Lookup.ToASCII(host)
				if err != nil {
					return "", errors.New("subscription URL host cannot be normalized for HWID")
				}
				host = ascii
				break
			}
		}
		host = strings.TrimSuffix(strings.ToLower(host), ".")
	}

	port := parsed.Port()
	if port != "" {
		port = strings.TrimLeft(port, "0")
		if port == "" {
			port = "0"
		}
	}
	origin := "https://" + host
	if port != "" && port != "443" {
		origin += ":" + port
	}
	return origin, nil
}

func hwidForOrigin(secret [32]byte, origin string) string {
	mac := hmac.New(sha256.New, secret[:])
	mac.Write([]byte(hwidDomain))
	mac.Write([]byte(origin))
	return hex.EncodeToString(mac.Sum(nil))
}

type hwidRejection uint8

const (
	hwidAccepted hwidRejection = iota
	hwidRequired
	hwidBlocked
	hwidDeviceLimit
)

func trueHeader(header http.Header, name string) bool {
	values := header.Values(name)
	return len(values) == 1 && strings.EqualFold(strings.TrimSpace(values[0]), "true")
}

func hwidHeaderRejection(header http.Header) hwidRejection {
	if !trueHeader(header, "X-Hwid-Active") {
		return hwidAccepted
	}
	required := trueHeader(header, "X-Hwid-Not-Supported")
	blocked := trueHeader(header, "X-Hwid-Blocked")
	limit := trueHeader(header, "X-Hwid-Max-Devices-Reached")
	// The checked server reports exactly one cause. Active and Limit are also
	// sent on successful loads; neither is evidence of rejection by itself.
	switch {
	case required && !blocked && !limit:
		return hwidRequired
	case blocked && !required && !limit:
		return hwidBlocked
	case limit && !required && !blocked:
		return hwidDeviceLimit
	default:
		return hwidAccepted
	}
}

func hwidDummyRejection(body []byte) hwidRejection {
	payload, err := decodePayload(body)
	if err != nil {
		return hwidAccepted
	}
	// 3x-ui v3.12.0 statusNode.link/writeHwidRejection emits exactly one of
	// these links, optionally base64-encoded. Do not infer errors from Announce,
	// labels on other nodes, or general SOCKS/JSON/YAML content.
	switch string(bytes.TrimSpace(payload)) {
	case "socks://192.0.2.1:1#HWID%20required":
		return hwidRequired
	case "socks://192.0.2.1:1#Device%20blocked":
		return hwidBlocked
	case "socks://192.0.2.1:1#Device%20limit%20reached":
		return hwidDeviceLimit
	default:
		return hwidAccepted
	}
}

func (reason hwidRejection) responseError(status int) error {
	var action string
	switch reason {
	case hwidRequired:
		action = "HWID is required or was not accepted; contact the provider to check HWID support"
	case hwidBlocked:
		action = "this installation's HWID is blocked; ask the provider to unblock this device"
	case hwidDeviceLimit:
		action = "HWID device limit reached; ask the provider to remove an unused device or increase the limit"
	}
	return fmt.Errorf("subscription server returned HTTP %d: %s", status, action)
}

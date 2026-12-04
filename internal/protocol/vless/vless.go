package vless

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"luch/internal/domain"
)

const (
	maxLinkBytes     = 16 << 10
	realityMLKEMHint = "support-x25519mlkem768"
)

var (
	uuidPattern = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	knownFields = map[string]struct{}{
		"encryption": {}, "flow": {}, "type": {}, "security": {},
		"path": {}, "host": {}, "ed": {},
		"serviceName": {}, "mode": {}, "authority": {},
		"mtu": {}, "tti": {}, "seed": {}, "headerType": {},
		"sni": {}, "fp": {}, "alpn": {}, "ech": {}, "pcs": {}, "vcn": {},
		"pbk": {}, "sid": {}, "pqv": {}, "spx": {},
		realityMLKEMHint: {},
		"extra":          {}, "fm": {},
	}
)

// Config is the normalized VLESS share-link representation used by renderers.
// It intentionally contains protocol fields, not Xray JSON.
type Config struct {
	UUID       string
	Address    string
	Port       int
	Encryption string
	Flow       string
	Transport  string
	Security   string

	Path        string
	Host        string
	EarlyData   int
	ServiceName string
	Mode        string
	Authority   string
	KCPMTU      *uint32
	KCPTTI      *uint32

	ServerName           string
	Fingerprint          string
	ALPN                 []string
	ECHConfigList        string
	PinnedPeerCertSHA256 string
	VerifyPeerCertByName string
	RealityPassword      string
	ShortID              string
	MLDSA65Verify        string
	SpiderX              string
}

func Parse(name, raw string) (domain.Endpoint, error) {
	if !domain.ValidEndpointName(name) {
		return domain.Endpoint{}, errors.New("endpoint name must contain 1-128 printable characters")
	}
	config, canonical, err := decode(raw)
	if err != nil {
		return domain.Endpoint{}, err
	}
	sum := sha256.Sum256([]byte(canonical))
	return domain.Endpoint{
		ID:       hex.EncodeToString(sum[:16]),
		Name:     name,
		Protocol: domain.ProtocolVLESS,
		Address:  net.JoinHostPort(config.Address, strconv.Itoa(config.Port)),
		Link:     canonical,
	}, nil
}

// Decode validates and normalizes a VLESS share link for rendering.
func Decode(raw string) (Config, error) {
	config, _, err := decode(raw)
	return config, err
}

func decode(raw string) (Config, string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return Config{}, "", errors.New("VLESS link is empty")
	}
	if len(value) > maxLinkBytes {
		return Config{}, "", fmt.Errorf("VLESS link exceeds %d bytes", maxLinkBytes)
	}
	if strings.ContainsAny(value, "\r\n") {
		return Config{}, "", errors.New("VLESS link must be one line")
	}

	u, err := url.Parse(value)
	if err != nil || !strings.EqualFold(u.Scheme, "vless") {
		return Config{}, "", errors.New("link must start with vless://")
	}
	if u.User == nil || u.User.Username() == "" {
		return Config{}, "", errors.New("VLESS UUID is missing")
	}
	uuid := strings.ToLower(u.User.Username())
	if !uuidPattern.MatchString(uuid) {
		return Config{}, "", errors.New("VLESS UUID is invalid")
	}
	if _, hasPassword := u.User.Password(); hasPassword {
		return Config{}, "", errors.New("password in VLESS userinfo is not supported")
	}
	if u.EscapedPath() != "" {
		return Config{}, "", errors.New("path before VLESS query is not supported")
	}

	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return Config{}, "", errors.New("VLESS server address is missing")
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 {
		return Config{}, "", errors.New("VLESS server port is invalid")
	}

	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return Config{}, "", errors.New("VLESS query is invalid")
	}
	for key, values := range query {
		if _, ok := knownFields[key]; !ok {
			return Config{}, "", fmt.Errorf("VLESS query field %q is not supported", key)
		}
		if len(values) != 1 {
			return Config{}, "", fmt.Errorf("VLESS query field %q must appear once", key)
		}
	}

	config := Config{UUID: uuid, Address: host, Port: port}
	if config.Encryption, err = requiredValue(query, "encryption", "none"); err != nil {
		return Config{}, "", err
	}
	switch {
	case strings.EqualFold(config.Encryption, "none"):
		config.Encryption = "none"
	case strings.HasPrefix(config.Encryption, "mlkem768x25519"):
	default:
		return Config{}, "", fmt.Errorf("VLESS encryption %q is not supported", config.Encryption)
	}
	query.Set("encryption", config.Encryption)

	if config.Transport, err = requiredValue(query, "type", "tcp"); err != nil {
		return Config{}, "", err
	}
	config.Transport = strings.ToLower(config.Transport)
	switch config.Transport {
	case "tcp", "kcp", "ws", "grpc", "httpupgrade", "xhttp":
	case "raw":
		config.Transport = "tcp"
	case "splithttp":
		config.Transport = "xhttp"
	case "http":
		return Config{}, "", errors.New("VLESS transport \"http\" was removed from current Xray; use xhttp")
	default:
		return Config{}, "", fmt.Errorf("VLESS transport %q is not supported", config.Transport)
	}
	query.Set("type", config.Transport)

	if config.Security, err = requiredValue(query, "security", "none"); err != nil {
		return Config{}, "", err
	}
	config.Security = strings.ToLower(config.Security)
	if config.Security != "none" && config.Security != "tls" && config.Security != "reality" {
		return Config{}, "", fmt.Errorf("VLESS transport security %q is not supported", config.Security)
	}
	query.Set("security", config.Security)

	config.Flow = optionalValue(query, "flow")
	if config.Flow != "" {
		config.Flow = strings.ToLower(config.Flow)
		if config.Flow != "xtls-rprx-vision" && config.Flow != "xtls-rprx-vision-udp443" {
			return Config{}, "", fmt.Errorf("VLESS flow %q is not supported by current Xray", config.Flow)
		}
		if config.Transport != "tcp" || (config.Security != "tls" && config.Security != "reality") {
			return Config{}, "", errors.New("VLESS Vision flow requires TCP with TLS or REALITY")
		}
		query.Set("flow", config.Flow)
	}

	if err := decodeTransport(&config, query); err != nil {
		return Config{}, "", err
	}
	if err := decodeSecurity(&config, query); err != nil {
		return Config{}, "", err
	}
	if optionalValue(query, "fm") != "" {
		return Config{}, "", errors.New("VLESS fm is not supported yet because arbitrary Xray JSON is not accepted")
	}
	if values, exists := query[realityMLKEMHint]; exists {
		if values[0] != "true" || config.Security != "reality" || config.Fingerprint != "chrome" {
			return Config{}, "", fmt.Errorf("VLESS query field %q requires true with REALITY and chrome fingerprint", realityMLKEMHint)
		}
		// The validated share-link hint is metadata, not runtime configuration.
		query.Del(realityMLKEMHint)
	}

	u.Scheme = "vless"
	u.User = url.User(uuid)
	u.Host = net.JoinHostPort(host, strconv.Itoa(port))
	u.RawQuery = query.Encode()
	u.Fragment = ""
	u.ForceQuery = false
	return config, u.String(), nil
}

func decodeTransport(config *Config, query url.Values) error {
	transportFields := []string{"path", "host", "ed", "serviceName", "mode", "authority", "mtu", "tti", "seed", "headerType", "extra"}
	allowed := map[string]bool{}
	switch config.Transport {
	case "tcp":
		allowed["headerType"] = true
	case "kcp":
		allowed["mtu"], allowed["tti"], allowed["seed"], allowed["headerType"] = true, true, true, true
	case "ws", "httpupgrade":
		allowed["path"], allowed["host"], allowed["ed"] = true, true, true
	case "grpc":
		allowed["serviceName"], allowed["mode"], allowed["authority"] = true, true, true
	case "xhttp":
		allowed["path"], allowed["host"], allowed["mode"], allowed["extra"] = true, true, true, true
	}
	for _, key := range transportFields {
		if _, exists := query[key]; exists && !allowed[key] {
			return fmt.Errorf("VLESS query field %q does not apply to %s transport", key, config.Transport)
		}
	}

	switch config.Transport {
	case "tcp":
		header := optionalValue(query, "headerType")
		if header != "" && !strings.EqualFold(header, "none") {
			return errors.New("VLESS TCP headerType is not supported; use raw TCP")
		}
		query.Del("headerType")
	case "kcp":
		if optionalValue(query, "seed") != "" || optionalValue(query, "headerType") != "" {
			return errors.New("VLESS mKCP seed/headerType are obsolete in current Xray; use the fm share-link field")
		}
		query.Del("seed")
		query.Del("headerType")
		var err error
		if config.KCPMTU, err = optionalUint32(query, "mtu", 21, ^uint32(0)); err != nil {
			return err
		}
		if config.KCPTTI, err = optionalUint32(query, "tti", 10, 1000); err != nil {
			return err
		}
	case "ws", "httpupgrade":
		config.Path = optionalValue(query, "path")
		if config.Path == "" {
			config.Path = "/"
		} else if !strings.HasPrefix(config.Path, "/") {
			return errors.New("VLESS transport path must start with '/'")
		}
		config.Host = optionalValue(query, "host")
		if value := optionalValue(query, "ed"); value != "" {
			earlyData, err := strconv.Atoi(value)
			if err != nil || earlyData < 0 {
				return errors.New("VLESS early data value is invalid")
			}
			config.EarlyData = earlyData
			query.Set("ed", strconv.Itoa(earlyData))
		}
	case "grpc":
		config.ServiceName = optionalValue(query, "serviceName")
		config.Authority = optionalValue(query, "authority")
		config.Mode = strings.ToLower(optionalValue(query, "mode"))
		if config.Mode == "" {
			config.Mode = "gun"
		}
		if config.Mode != "gun" && config.Mode != "multi" {
			return fmt.Errorf("VLESS gRPC mode %q is not supported by the current renderer", config.Mode)
		}
		query.Set("mode", config.Mode)
	case "xhttp":
		config.Path = optionalValue(query, "path")
		if config.Path == "" {
			config.Path = "/"
		} else if !strings.HasPrefix(config.Path, "/") {
			return errors.New("VLESS transport path must start with '/'")
		}
		config.Host = optionalValue(query, "host")
		config.Mode = strings.ToLower(optionalValue(query, "mode"))
		if config.Mode == "" {
			config.Mode = "auto"
		}
		switch config.Mode {
		case "auto", "packet-up", "stream-up", "stream-one":
		default:
			return fmt.Errorf("VLESS XHTTP mode %q is invalid", config.Mode)
		}
		query.Set("mode", config.Mode)
		if optionalValue(query, "extra") != "" {
			return errors.New("VLESS XHTTP extra is not supported yet because arbitrary Xray JSON is not accepted")
		}
	}
	return nil
}

func decodeSecurity(config *Config, query url.Values) error {
	securityFields := []string{"sni", "fp", "alpn", "ech", "pcs", "vcn", "pbk", "sid", "pqv", "spx"}
	if config.Security == "none" {
		for _, key := range securityFields {
			if value := optionalValue(query, key); value != "" {
				return fmt.Errorf("VLESS query field %q requires TLS or REALITY", key)
			}
			query.Del(key)
		}
		return nil
	}

	config.ServerName = optionalValue(query, "sni")
	if config.ServerName == "" {
		config.ServerName = config.Address
	}
	config.Fingerprint = optionalValue(query, "fp")
	if config.Fingerprint == "" && config.Security == "tls" {
		config.Fingerprint = "chrome"
	}
	if value := optionalValue(query, "alpn"); value != "" {
		for _, protocol := range strings.Split(value, ",") {
			if protocol == "" || strings.TrimSpace(protocol) != protocol {
				return errors.New("VLESS ALPN must be a comma-separated list without spaces")
			}
			config.ALPN = append(config.ALPN, protocol)
		}
	}

	if config.Security == "tls" {
		for _, key := range []string{"pbk", "sid", "pqv", "spx"} {
			if value := optionalValue(query, key); value != "" {
				return fmt.Errorf("VLESS query field %q applies only to REALITY", key)
			}
			query.Del(key)
		}
		config.ECHConfigList = optionalValue(query, "ech")
		config.PinnedPeerCertSHA256 = optionalValue(query, "pcs")
		config.VerifyPeerCertByName = optionalValue(query, "vcn")
		return nil
	}

	if config.Transport != "tcp" && config.Transport != "xhttp" && config.Transport != "grpc" {
		return fmt.Errorf("VLESS REALITY does not support %q transport", config.Transport)
	}
	if config.Fingerprint == "" {
		return errors.New("VLESS REALITY fingerprint is missing")
	}
	config.RealityPassword = optionalValue(query, "pbk")
	if config.RealityPassword == "" {
		return errors.New("VLESS REALITY password is missing")
	}
	key, err := base64.RawURLEncoding.DecodeString(config.RealityPassword)
	if err != nil || len(key) != 32 {
		return errors.New("VLESS REALITY password must be a 32-byte base64url value")
	}
	config.ShortID = optionalValue(query, "sid")
	if len(config.ShortID) > 16 || len(config.ShortID)%2 != 0 {
		return errors.New("VLESS REALITY short ID must contain up to 16 hexadecimal characters")
	}
	if config.ShortID != "" {
		if _, err := hex.DecodeString(config.ShortID); err != nil {
			return errors.New("VLESS REALITY short ID must contain up to 16 hexadecimal characters")
		}
	}
	config.MLDSA65Verify = optionalValue(query, "pqv")
	if config.MLDSA65Verify != "" {
		value, err := base64.RawURLEncoding.DecodeString(config.MLDSA65Verify)
		if err != nil || len(value) != 1952 {
			return errors.New("VLESS REALITY ML-DSA-65 key is invalid")
		}
	}
	config.SpiderX = optionalValue(query, "spx")
	if config.SpiderX != "" && !strings.HasPrefix(config.SpiderX, "/") {
		return errors.New("VLESS REALITY spiderX must start with '/'")
	}
	for _, key := range []string{"alpn", "ech", "pcs", "vcn"} {
		if value := optionalValue(query, key); value != "" {
			return fmt.Errorf("VLESS query field %q does not apply to REALITY", key)
		}
		query.Del(key)
	}
	return nil
}

func requiredValue(query url.Values, key, fallback string) (string, error) {
	values, exists := query[key]
	if !exists {
		return fallback, nil
	}
	value := strings.TrimSpace(values[0])
	if value == "" {
		return "", fmt.Errorf("VLESS query field %q must not be empty", key)
	}
	return value, nil
}

func optionalValue(query url.Values, key string) string {
	values, exists := query[key]
	if !exists {
		return ""
	}
	value := strings.TrimSpace(values[0])
	if value == "" {
		query.Del(key)
		return ""
	}
	query.Set(key, value)
	return value
}

func optionalUint32(query url.Values, key string, minimum, maximum uint32) (*uint32, error) {
	value := optionalValue(query, key)
	if value == "" {
		return nil, nil
	}
	parsed, err := strconv.ParseUint(value, 10, 32)
	if err != nil || parsed < uint64(minimum) || parsed > uint64(maximum) {
		return nil, fmt.Errorf("VLESS %s value is invalid", key)
	}
	result := uint32(parsed)
	query.Set(key, strconv.FormatUint(parsed, 10))
	return &result, nil
}

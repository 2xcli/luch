package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
)

// SSHConfig is connection data, never a routing policy or an engine document.
type SSHConfig struct {
	Host       string    `json:"host"`
	Port       int       `json:"port"`
	User       string    `json:"user"`
	KeyPath    string    `json:"key_path,omitempty"`
	HostKey    string    `json:"host_key,omitempty"`
	KnownHosts string    `json:"known_hosts,omitempty"`
	Password   string    `json:"password,omitempty"`
	Passphrase string    `json:"passphrase,omitempty"`
	Secret     SSHSecret `json:"-"`
}

type SSHSecret struct {
	Password   string `json:"password,omitempty"`
	Passphrase string `json:"passphrase,omitempty"`
}

func (s SSHConfig) Address() string { return net.JoinHostPort(s.Host, strconv.Itoa(s.Port)) }

func (s SSHConfig) Normalize() (SSHConfig, error) {
	if s.Port == 0 {
		s.Port = 22
	}
	if ip, err := netip.ParseAddr(s.Host); err == nil && ip.Zone() == "" {
		s.Host = ip.String()
	} else {
		host, err := normalizeRouteValue("domains", s.Host)
		if err != nil {
			return s, errors.New("SSH host must be an IP address or ASCII hostname")
		}
		s.Host = host
	}
	if s.Port < 1 || s.Port > 65535 || len(s.User) == 0 || len(s.User) > 128 || strings.ContainsAny(s.User, "\x00\r\n") {
		return s, errors.New("SSH requires a user and port 1-65535")
	}
	if s.KeyPath != "" && !filepath.IsAbs(s.KeyPath) || s.KnownHosts != "" && !filepath.IsAbs(s.KnownHosts) {
		return s, errors.New("SSH file paths must be absolute")
	}
	if len(s.KeyPath) > 4096 || len(s.KnownHosts) > 4096 || len(s.HostKey) > 16384 {
		return s, errors.New("SSH key or path exceeds size limit")
	}
	if s.HostKey == "" && s.KnownHosts == "" || s.HostKey != "" && s.KnownHosts != "" {
		return s, errors.New("SSH requires exactly one trusted host_key or known_hosts file")
	}
	if len(s.Password) > 1024 || len(s.Passphrase) > 1024 || len(s.Secret.Password) > 1024 || len(s.Secret.Passphrase) > 1024 {
		return s, errors.New("SSH secret exceeds 1024 bytes")
	}
	if s.KeyPath == "" && (s.Passphrase != "" || s.Secret.Passphrase != "") || s.KeyPath != "" && (s.Password != "" || s.Secret.Password != "") {
		return s, errors.New("SSH requires password authentication or a private key, not both")
	}
	return s, nil
}

func NewSSHEndpoint(name string, config SSHConfig) (Endpoint, error) {
	config, err := config.Normalize()
	if err != nil {
		return Endpoint{}, err
	}
	// Display labels, key rotation and password changes do not change server identity.
	identity, _ := json.Marshal([]string{"ssh", config.Host, strconv.Itoa(config.Port), config.User})
	sum := sha256.Sum256(identity)
	endpoint := Endpoint{ID: hex.EncodeToString(sum[:16]), Name: name, Protocol: ProtocolSSH, Address: config.Address(), SSH: &config}
	if err := validateEndpoint(endpoint); err != nil {
		return Endpoint{}, err
	}
	return endpoint, nil
}

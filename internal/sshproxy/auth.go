// Package sshproxy owns SSH transport and a private TCP-only SOCKS bridge.
// It deliberately has no knowledge of routing profiles or capture modes.
package sshproxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"luch/internal/domain"
)

var ErrHostKey = errors.New("SSH host key is not trusted or has changed")
var ErrAuthentication = errors.New("SSH authentication failed")
var ErrSecretRequired = errors.New("SSH password or key passphrase is required")

func readKey(path string, private bool) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot open SSH key file")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("SSH key must be a regular file")
	}
	if private && info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("SSH private key must be owner-only (chmod 600)")
	}
	data, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if err != nil || len(data) > 1<<20 {
		return nil, errors.New("SSH key file exceeds 1 MiB or cannot be read")
	}
	return data, nil
}

func trustedCallback(config domain.SSHConfig) (ssh.HostKeyCallback, error) {
	if config.HostKey != "" {
		key, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(config.HostKey))
		if err != nil || len(options) > 0 || len(bytes.TrimSpace(rest)) > 0 {
			return nil, errors.New("invalid SSH host public key")
		}
		return func(_ string, _ net.Addr, actual ssh.PublicKey) error {
			if !bytes.Equal(key.Marshal(), actual.Marshal()) {
				return ErrHostKey
			}
			return nil
		}, nil
	}
	// Validate size/type before letting the standard known_hosts reader parse it.
	if _, err := readKey(config.KnownHosts, false); err != nil {
		return nil, err
	}
	callback, err := knownhosts.New(config.KnownHosts)
	if err != nil {
		return nil, errors.New("invalid SSH known_hosts file")
	}
	return func(host string, remote net.Addr, key ssh.PublicKey) error {
		if callback(host, remote, key) != nil {
			return ErrHostKey
		}
		return nil
	}, nil
}

func clientConfig(config domain.SSHConfig) (*ssh.ClientConfig, error) {
	config, err := config.Normalize()
	if err != nil {
		return nil, err
	}
	callback, err := trustedCallback(config)
	if err != nil {
		return nil, err
	}
	var auth ssh.AuthMethod
	if config.KeyPath == "" {
		password := config.Password
		if password == "" {
			password = config.Secret.Password
		}
		if password == "" {
			return nil, ErrSecretRequired
		}
		auth = ssh.Password(password)
	} else {
		data, err := readKey(config.KeyPath, true)
		if err != nil {
			return nil, err
		}
		defer clear(data)
		passphrase := config.Passphrase
		if passphrase == "" {
			passphrase = config.Secret.Passphrase
		}
		var signer ssh.Signer
		if passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(data, []byte(passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey(data)
		}
		var missing *ssh.PassphraseMissingError
		if errors.As(err, &missing) {
			return nil, ErrSecretRequired
		}
		if err != nil {
			return nil, errors.New("cannot unlock or parse SSH private key")
		}
		auth = ssh.PublicKeys(signer)
	}
	return &ssh.ClientConfig{User: config.User, Auth: []ssh.AuthMethod{auth}, HostKeyCallback: callback, Timeout: 10 * time.Second}, nil
}

// Validate prepares authentication without connecting or changing trust.
func Validate(config domain.SSHConfig) error { _, err := clientConfig(config); return err }

// InspectHostKey retrieves only the server identity. It never authenticates.
// The caller must explicitly accept the fingerprint before persisting this key.
func InspectHostKey(ctx context.Context, host string, port int, user string) (string, string, error) {
	config := domain.SSHConfig{Host: host, Port: port, User: user, HostKey: "pending"}
	config, err := config.Normalize()
	if err != nil {
		return "", "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", config.Address())
	if err != nil {
		return "", "", errors.New("cannot reach SSH server")
	}
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	raw.SetDeadline(deadline)
	var captured ssh.PublicKey
	_, _, _, _ = ssh.NewClientConn(raw, config.Address(), &ssh.ClientConfig{User: user, HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error { captured = key; return ErrHostKey }})
	if captured == nil {
		return "", "", errors.New("SSH server did not provide a host key")
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(captured))), ssh.FingerprintSHA256(captured), nil
}

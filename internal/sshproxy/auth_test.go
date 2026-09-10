package sshproxy

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"luch/internal/domain"
	"luch/internal/testutil/sshserver"
)

func TestEncryptedKeyAndExplicitKnownHosts(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	receiver := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer receiver.Close()
	server := sshserver.Start(t, nil, signer.PublicKey())
	block, err := ssh.MarshalPrivateKeyWithPassphrase(private, "fixture", []byte(" fixture passphrase "))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0600); err != nil {
		t.Fatal(err)
	}
	known := filepath.Join(t.TempDir(), "known_hosts")
	line := knownhosts.Line([]string{knownhosts.Normalize(server.Config.Address())}, server.PublicKey) + "\n"
	if err := os.WriteFile(known, []byte(line), 0600); err != nil {
		t.Fatal(err)
	}
	config := server.Config
	config.Password = ""
	config.KeyPath = path
	config.HostKey = ""
	config.KnownHosts = known
	if err := Validate(config); !errors.Is(err, ErrSecretRequired) {
		t.Fatalf("missing passphrase: %v", err)
	}
	config.Secret = domain.SSHSecret{Passphrase: " fixture passphrase "}
	transport, err := newTransport(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	defer transport.close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	connection, err := transport.dial(ctx, receiver.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	connection.Close()
	if server.Authenticated.Load() != 1 {
		t.Fatal("key login did not authenticate")
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if err := Validate(config); err == nil {
		t.Fatal("accepted public-readable private key")
	}
}

func TestInspectKeyDoesNotAuthenticateOrAcceptTrust(t *testing.T) {
	server := sshserver.Start(t, nil)
	key, fingerprint, err := InspectHostKey(context.Background(), server.Config.Host, server.Config.Port, server.Config.User)
	if err != nil || key != server.Config.HostKey || fingerprint != ssh.FingerprintSHA256(server.PublicKey) {
		t.Fatal("incorrect host identity", err)
	}
	if server.Authenticated.Load() != 0 {
		t.Fatal("inspection authenticated before acceptance")
	}
}

func TestExplicitRetryRereadsKnownHostsAndKeepsListener(t *testing.T) {
	server := sshserver.Start(t, nil)
	other := sshserver.Start(t, nil)
	receiver := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer receiver.Close()
	path := filepath.Join(t.TempDir(), "known_hosts")
	write := func(key ssh.PublicKey) {
		t.Helper()
		line := knownhosts.Line([]string{knownhosts.Normalize(server.Config.Address())}, key) + "\n"
		if err := os.WriteFile(path, []byte(line), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(other.PublicKey)
	config := server.Config
	config.HostKey = ""
	config.KnownHosts = path
	bridge, err := New(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	defer bridge.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := bridge.currentTransport().dial(ctx, receiver.Listener.Addr().String()); !errors.Is(err, ErrHostKey) {
		t.Fatal("wrong key was trusted", err)
	}
	address := bridge.Address()
	write(server.PublicKey)
	if err := bridge.RetryBlocked(); err != nil {
		t.Fatal(err)
	}
	connection, err := bridge.currentTransport().dial(ctx, receiver.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	connection.Close()
	if bridge.Address() != address {
		t.Fatal("retry replaced the local listener")
	}
}

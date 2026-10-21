package sshproxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"luch/internal/diagnostic"
	"luch/internal/testutil/sshserver"
)

func TestTransportLazyReuseReconnectAndDestinationIsolation(t *testing.T) {
	var events []diagnostic.Event
	recorder := diagnostic.NewRecorder(func(event diagnostic.Event) error { events = append(events, event); return nil })
	defer recorder.Close(time.Second)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "through-ssh") }))
	defer receiver.Close()
	server := sshserver.Start(t, func(address string) (string, error) {
		if strings.HasPrefix(address, "denied.test:") {
			return "", errors.New("denied")
		}
		if !strings.HasPrefix(address, "remote-only.test:") {
			t.Error("hostname was resolved before SSH", address)
		}
		return receiver.Listener.Addr().String(), nil
	})
	transport, err := newTransport(context.Background(), server.Config, recorder)
	if err != nil {
		t.Fatal(err)
	}
	defer transport.close()
	if server.Accepted.Load() != 0 {
		t.Fatal("transport connected eagerly")
	}
	request := func() {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		connection, err := transport.dial(ctx, "remote-only.test:80")
		if err != nil {
			t.Fatal(err)
		}
		defer connection.Close()
		io.WriteString(connection, "GET / HTTP/1.0\r\nHost: fixture\r\n\r\n")
		data, err := io.ReadAll(connection)
		if err != nil || !strings.Contains(string(data), "through-ssh") {
			t.Fatalf("forward: %q %v", data, err)
		}
	}
	request()
	request()
	if server.Authenticated.Load() != 1 {
		t.Fatal("did not share SSH session")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := transport.dial(ctx, "denied.test:80"); err == nil {
		t.Fatal("accepted rejected destination")
	}
	request()
	if server.Authenticated.Load() != 1 {
		t.Fatal("destination failure reconnected transport")
	}
	server.Disconnect()
	deadline := time.Now().Add(4 * time.Second)
	for server.Authenticated.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if server.Authenticated.Load() < 2 {
		t.Fatal("did not reconnect after transport failure")
	}
	request()
	transport.close()
	before := server.Accepted.Load()
	time.Sleep(1100 * time.Millisecond)
	if server.Accepted.Load() != before {
		t.Fatal("reconnected after stop")
	}
	recorder.Close(time.Second)
	logs := fmt.Sprint(events)
	for _, evidence := range []string{"ssh_connect", "ssh_disconnected", "ssh_retry_scheduled", "delay_ms 1000", "ssh_recovered", "transport_id", "op_id", "elapsed_ms"} {
		if !strings.Contains(logs, evidence) {
			t.Fatal("missing transport evidence", evidence)
		}
	}
	for _, private := range []string{"remote-only.test", "denied.test", server.Config.Password, server.Config.HostKey, server.Config.User} {
		if private != "" && strings.Contains(logs, private) {
			t.Fatal("SSH private data in diagnostics", private)
		}
	}
}

func TestAuthenticationAndHostKeyFailuresDoNotRetry(t *testing.T) {
	server := sshserver.Start(t, nil)
	other := sshserver.Start(t, nil)
	for _, kind := range []string{"password", "host-key"} {
		t.Run(kind, func(t *testing.T) {
			var events []diagnostic.Event
			recorder := diagnostic.NewRecorder(func(event diagnostic.Event) error { events = append(events, event); return nil })
			defer recorder.Close(time.Second)
			config := server.Config
			want := ErrAuthentication
			if kind == "password" {
				config.Password = "wrong-secret"
			} else {
				config.HostKey = other.Config.HostKey
				want = ErrHostKey
			}
			transport, err := newTransport(context.Background(), config, recorder)
			if err != nil {
				t.Fatal(err)
			}
			defer transport.close()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if _, err := transport.dial(ctx, "127.0.0.1:1"); !errors.Is(err, want) {
				t.Fatalf("want safe error %v, got %v", want, err)
			}
			count := server.Accepted.Load()
			time.Sleep(1100 * time.Millisecond)
			if server.Accepted.Load() != count {
				t.Fatal("retried permanent failure")
			}
			transport.close()
			recorder.Close(time.Second)
			logs := fmt.Sprint(events)
			category := "authentication"
			if kind == "host-key" {
				category = "host_key"
			}
			if !strings.Contains(logs, "ssh_blocked") || !strings.Contains(logs, category) || strings.Contains(logs, "wrong-secret") {
				t.Fatal("missing safe blocked observation", logs)
			}
		})
	}
}

func TestCloseCancelsStalledHandshakeAndBridgeClients(t *testing.T) {
	server := sshserver.Start(t, nil)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	host, port, _ := net.SplitHostPort(listener.Addr().String())
	server.Config.Host = host
	server.Config.Port = mustPort(t, port)
	bridge, err := New(context.Background(), server.Config)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		bridge.transport.dial(ctx, "remote.test:80")
		close(done)
	}()
	raw, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	started := time.Now()
	bridge.Close()
	if time.Since(started) > time.Second {
		t.Fatal("close did not cancel handshake")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("dial remained blocked")
	}
}

func mustPort(t *testing.T, value string) int {
	t.Helper()
	address, err := net.ResolveTCPAddr("tcp", "127.0.0.1:"+value)
	if err != nil {
		t.Fatal(err)
	}
	return address.Port
}

func TestKeepaliveDistinguishesIdleFromUnresponsive(t *testing.T) {
	for _, unresponsive := range []bool{false, true} {
		t.Run(map[bool]string{false: "idle", true: "unresponsive"}[unresponsive], func(t *testing.T) {
			var events []diagnostic.Event
			recorder := diagnostic.NewRecorder(func(event diagnostic.Event) error { events = append(events, event); return nil })
			defer recorder.Close(time.Second)
			receiver := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
			defer receiver.Close()
			server := sshserver.StartWithOptions(t, nil, sshserver.Options{IgnoreKeepalive: unresponsive})
			transport, err := newTransport(context.Background(), server.Config, recorder)
			if err != nil {
				t.Fatal(err)
			}
			defer transport.close()
			transport.keepaliveInterval = 50 * time.Millisecond
			transport.keepaliveTimeout = 50 * time.Millisecond
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			connection, err := transport.dial(ctx, receiver.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			connection.Close()
			if unresponsive {
				deadline := time.Now().Add(3 * time.Second)
				for server.Authenticated.Load() < 2 && time.Now().Before(deadline) {
					time.Sleep(10 * time.Millisecond)
				}
				if server.Authenticated.Load() < 2 {
					t.Fatal("missing keepalive reply did not reconnect")
				}
			} else {
				time.Sleep(250 * time.Millisecond)
				if server.Authenticated.Load() != 1 {
					t.Fatal("quiet healthy connection was reconnected")
				}
			}
			transport.close()
			recorder.Close(time.Second)
			logs := fmt.Sprint(events)
			if !strings.Contains(logs, "ssh_keepalive") || !strings.Contains(logs, "phase start") || !strings.Contains(logs, "phase finish") {
				t.Fatal("keepalive chain absent", logs)
			}
			if unresponsive && (!strings.Contains(logs, "error timeout") || !strings.Contains(logs, "ssh_recovered")) {
				t.Fatal("unresponsive peer/recovery unobserved", logs)
			}
			if !unresponsive && (!strings.Contains(logs, "result ok") || strings.Contains(logs, "error timeout")) {
				t.Fatal("healthy idle peer misreported", logs)
			}
		})
	}
}

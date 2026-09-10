// Package sshserver provides an isolated loopback SSH forwarding fixture.
package sshserver

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/ssh"

	"luch/internal/domain"
)

type Server struct {
	Listener      net.Listener
	Config        domain.SSHConfig
	Accepted      atomic.Int32
	Authenticated atomic.Int32
	Forwarded     atomic.Int32
	PublicKey     ssh.PublicKey
	mu            sync.Mutex
	sockets       map[net.Conn]bool
	wg            sync.WaitGroup
	closed        bool
}

// Destination optionally maps requested names to a local test receiver.
func Start(t testing.TB, destination func(string) (string, error), keys ...ssh.PublicKey) *Server {
	return StartWithOptions(t, destination, Options{Keys: keys})
}

type Options struct {
	Keys            []ssh.PublicKey
	IgnoreKeepalive bool
}

func StartWithOptions(t testing.TB, destination func(string) (string, error), options Options) *Server {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	host, port, _ := net.SplitHostPort(listener.Addr().String())
	number, _ := strconv.Atoi(port)
	s := &Server{Listener: listener, sockets: make(map[net.Conn]bool), PublicKey: signer.PublicKey(), Config: domain.SSHConfig{Host: host, Port: number, User: "fixture", Password: "fixture-password", HostKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))}}
	config := &ssh.ServerConfig{PasswordCallback: func(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
		if meta.User() == "fixture" && bytes.Equal(password, []byte("fixture-password")) {
			return nil, nil
		}
		return nil, errors.New("fixture authentication rejected")
	}}
	config.AddHostKey(signer)
	if len(options.Keys) > 0 {
		config.PublicKeyCallback = func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			for _, allowed := range options.Keys {
				if meta.User() == "fixture" && bytes.Equal(allowed.Marshal(), key.Marshal()) {
					return nil, nil
				}
			}
			return nil, errors.New("fixture public key rejected")
		}
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			raw, err := listener.Accept()
			if err != nil {
				return
			}
			s.Accepted.Add(1)
			s.mu.Lock()
			if s.closed {
				s.mu.Unlock()
				raw.Close()
				return
			}
			s.sockets[raw] = true
			s.wg.Add(1)
			s.mu.Unlock()
			go func() {
				defer s.wg.Done()
				defer raw.Close()
				defer func() { s.mu.Lock(); delete(s.sockets, raw); s.mu.Unlock() }()
				connection, channels, requests, err := ssh.NewServerConn(raw, config)
				if err != nil {
					return
				}
				defer connection.Close()
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				s.Authenticated.Add(1)
				go func() {
					for request := range requests {
						if !options.IgnoreKeepalive && request.WantReply {
							request.Reply(false, nil)
						}
					}
				}()
				var forwards sync.WaitGroup
				for request := range channels {
					if request.ChannelType() != "direct-tcpip" {
						request.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					var target struct {
						Host       string
						Port       uint32
						Origin     string
						OriginPort uint32
					}
					if ssh.Unmarshal(request.ExtraData(), &target) != nil {
						request.Reject(ssh.ConnectionFailed, "invalid")
						continue
					}
					address := net.JoinHostPort(target.Host, strconv.Itoa(int(target.Port)))
					if destination != nil {
						address, err = destination(address)
						if err != nil {
							request.Reject(ssh.ConnectionFailed, "fixture rejected destination")
							continue
						}
					}
					remote, err := net.Dial("tcp", address)
					if err != nil {
						request.Reject(ssh.ConnectionFailed, "fixture cannot reach destination")
						continue
					}
					channel, requests, err := request.Accept()
					if err != nil {
						remote.Close()
						continue
					}
					s.Forwarded.Add(1)
					go ssh.DiscardRequests(requests)
					forwards.Add(1)
					go func() {
						defer forwards.Done()
						defer remote.Close()
						stop := context.AfterFunc(ctx, func() { remote.Close() })
						defer stop()
						defer channel.Close()
						done := make(chan struct{})
						go func() {
							io.Copy(remote, channel)
							if c, ok := remote.(interface{ CloseWrite() error }); ok {
								c.CloseWrite()
							}
							close(done)
						}()
						io.Copy(channel, remote)
						channel.Close()
						remote.Close()
						<-done
					}()
				}
				connection.Close()
				cancel()
				forwards.Wait()
			}()
		}
	}()
	t.Cleanup(s.Close)
	return s
}

func (s *Server) Disconnect() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for socket := range s.sockets {
		socket.Close()
	}
}
func (s *Server) Close() {
	s.mu.Lock()
	s.closed = true
	s.Listener.Close()
	for socket := range s.sockets {
		socket.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

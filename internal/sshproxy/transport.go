package sshproxy

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"luch/internal/domain"
)

type transport struct {
	ctx               context.Context
	cancel            context.CancelFunc
	config            *ssh.ClientConfig
	address           string
	mu                sync.Mutex
	client            *ssh.Client
	changed           chan struct{}
	terminal          error
	started           bool
	closed            bool
	wg                sync.WaitGroup
	pending           chan struct{}
	keepaliveInterval time.Duration
	keepaliveTimeout  time.Duration
}

func newTransport(parent context.Context, config domain.SSHConfig) (*transport, error) {
	config, err := config.Normalize()
	if err != nil {
		return nil, err
	}
	auth, err := clientConfig(config)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	return &transport{ctx: ctx, cancel: cancel, config: auth, address: config.Address(), changed: make(chan struct{}), pending: make(chan struct{}, 64), keepaliveInterval: 15 * time.Second, keepaliveTimeout: 5 * time.Second}, nil
}

func (t *transport) signal() { close(t.changed); t.changed = make(chan struct{}) }

func (t *transport) dial(ctx context.Context, address string) (net.Conn, error) {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil, net.ErrClosed
	}
	if !t.started {
		t.started = true
		t.wg.Add(1)
		go t.maintain()
	}
	for {
		if t.terminal != nil {
			err := t.terminal
			t.mu.Unlock()
			return nil, err
		}
		if t.closed {
			t.mu.Unlock()
			return nil, net.ErrClosed
		}
		if t.client != nil {
			break
		}
		changed := t.changed
		t.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-t.ctx.Done():
			return nil, net.ErrClosed
		case <-changed:
		}
		t.mu.Lock()
	}
	client := t.client
	// Keep a permit until the library's channel-open actually returns. A remote
	// server that ignores requests cannot accumulate unbounded canceled goroutines.
	select {
	case t.pending <- struct{}{}:
	default:
		t.mu.Unlock()
		return nil, errors.New("SSH forwarding is busy")
	}
	t.wg.Add(1)
	t.mu.Unlock()
	type result struct {
		connection net.Conn
		err        error
	}
	done := make(chan result)
	go func() {
		defer t.wg.Done()
		defer func() { <-t.pending }()
		connection, err := client.Dial("tcp", address)
		select {
		case done <- result{connection, err}:
		case <-ctx.Done():
			if connection != nil {
				connection.Close()
			}
		case <-t.ctx.Done():
			if connection != nil {
				connection.Close()
			}
		}
	}()
	select {
	case result := <-done:
		return result.connection, result.err
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-t.ctx.Done():
		return nil, net.ErrClosed
	}
}

func (t *transport) connect() (*ssh.Client, error) {
	ctx, cancel := context.WithTimeout(t.ctx, 10*time.Second)
	defer cancel()
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", t.address)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	raw.SetDeadline(deadline)
	connection, channels, requests, err := ssh.NewClientConn(raw, t.address, t.config)
	if err != nil {
		raw.Close()
		return nil, err
	}
	if !stop() || ctx.Err() != nil {
		connection.Close()
		return nil, ctx.Err()
	}
	raw.SetDeadline(time.Time{})
	return ssh.NewClient(connection, channels, requests), nil
}

func (t *transport) maintain() {
	defer t.wg.Done()
	backoff := time.Second
	for t.ctx.Err() == nil {
		client, err := t.connect()
		if err != nil {
			if errors.Is(err, ErrHostKey) || strings.Contains(err.Error(), "ssh: unable to authenticate") {
				t.mu.Lock()
				t.terminal = ErrAuthentication
				if errors.Is(err, ErrHostKey) {
					t.terminal = ErrHostKey
				}
				t.signal()
				t.mu.Unlock()
				return
			}
		} else {
			t.mu.Lock()
			if t.closed {
				t.mu.Unlock()
				client.Close()
				return
			}
			t.client = client
			t.signal()
			t.mu.Unlock()
			backoff = time.Second
			t.watch(client)
			t.mu.Lock()
			t.client = nil
			t.signal()
			t.mu.Unlock()
		}
		timer := time.NewTimer(backoff)
		select {
		case <-t.ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		if backoff < 30*time.Second {
			backoff *= 2
			if backoff > 30*time.Second {
				backoff = 30 * time.Second
			}
		}
	}
}

func (t *transport) watch(client *ssh.Client) {
	defer client.Close()
	done := make(chan struct{})
	go func() { client.Wait(); close(done) }()
	ticker := time.NewTicker(t.keepaliveInterval)
	defer ticker.Stop()
	for {
		select {
		case <-t.ctx.Done():
			client.Close()
			<-done
			return
		case <-done:
			return
		case <-ticker.C:
			replied := make(chan struct{})
			go func() { client.SendRequest("keepalive@openssh.com", true, nil); close(replied) }()
			timer := time.NewTimer(t.keepaliveTimeout)
			select {
			case <-replied:
				timer.Stop()
			case <-timer.C:
				client.Close()
				<-replied
				<-done
				return
			case <-done:
				timer.Stop()
				<-replied
				return
			case <-t.ctx.Done():
				timer.Stop()
				client.Close()
				<-replied
				<-done
				return
			}
		}
	}
}

func (t *transport) close() {
	t.mu.Lock()
	t.closed = true
	t.cancel()
	if t.client != nil {
		t.client.Close()
	}
	t.signal()
	t.mu.Unlock()
	t.wg.Wait()
}

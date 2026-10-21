package sshproxy

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"luch/internal/diagnostic"
	"luch/internal/domain"
)

// Bridge accepts only SOCKS5 CONNECT on an ephemeral IPv4 loopback listener.
// Hostnames remain names in direct-tcpip requests; the SSH server resolves them.
type Bridge struct {
	transportMu sync.RWMutex
	config      domain.SSHConfig
	listener    net.Listener
	transport   *transport
	ctx         context.Context
	cancel      context.CancelFunc
	once        sync.Once
	wg          sync.WaitGroup
	slots       chan struct{}
	diagnostic  diagnostic.Sink
}

func New(ctx context.Context, config domain.SSHConfig) (*Bridge, error) {
	return NewObserved(ctx, config, nil)
}

// NewObserved observes transport lifetime only; destinations and authentication
// material are never passed to the diagnostic sink.
func NewObserved(ctx context.Context, config domain.SSHConfig, sink diagnostic.Sink) (*Bridge, error) {
	sink = diagnostic.With(sink, "bridge_id", diagnostic.ID())
	config, err := config.Normalize()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	transport, err := newTransport(ctx, config, sink)
	if err != nil {
		cancel()
		return nil, err
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		cancel()
		transport.close()
		return nil, err
	}
	bridge := &Bridge{listener: listener, transport: transport, config: config, ctx: ctx, cancel: cancel, slots: make(chan struct{}, 128), diagnostic: sink}
	bridge.wg.Add(1)
	go bridge.serve()
	return bridge, nil
}

func (b *Bridge) Address() string { return b.listener.Addr().String() }

func (b *Bridge) Status() (string, string) {
	t := b.currentTransport()
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return "stopped", ""
	}
	if t.terminal != nil {
		return "blocked", t.terminal.Error()
	}
	if t.client != nil {
		return "connected", ""
	}
	if t.started {
		return "connecting", ""
	}
	return "idle", ""
}
func (b *Bridge) currentTransport() *transport {
	b.transportMu.RLock()
	defer b.transportMu.RUnlock()
	return b.transport
}

// RetryBlocked rereads credentials/trust only on an explicit caller request.
// The local listener is retained, so Xray need not be restarted for this retry.
func (b *Bridge) RetryBlocked() error {
	return b.RetryBlockedContext(context.Background())
}

func (b *Bridge) RetryBlockedContext(ctx context.Context) (returnErr error) {
	state, _ := b.Status()
	if state != "blocked" {
		return nil
	}
	_, step := diagnostic.Begin(ctx, b.diagnostic, "ssh_retry_blocked")
	defer func() { step.End(returnErr) }()
	if b.ctx.Err() != nil {
		return net.ErrClosed
	}
	replacement, err := newTransport(b.ctx, b.config, b.diagnostic)
	if err != nil {
		return err
	}
	b.transportMu.Lock()
	if b.ctx.Err() != nil {
		b.transportMu.Unlock()
		replacement.close()
		return net.ErrClosed
	}
	old := b.transport
	b.transport = replacement
	b.transportMu.Unlock()
	old.close()
	return nil
}

func (b *Bridge) Close() error {
	b.once.Do(func() { b.cancel(); b.listener.Close(); b.currentTransport().close(); b.wg.Wait() })
	return nil
}

func (b *Bridge) serve() {
	defer b.wg.Done()
	stop := context.AfterFunc(b.ctx, func() { b.listener.Close() })
	defer stop()
	for {
		connection, err := b.listener.Accept()
		if err != nil {
			return
		}
		select {
		case b.slots <- struct{}{}:
		default:
			connection.Close()
			continue
		}
		b.wg.Add(1)
		go func() {
			defer b.wg.Done()
			defer func() { <-b.slots }()
			defer connection.Close()
			b.forward(connection)
		}()
	}
}

func (b *Bridge) forward(local net.Conn) {
	stop := context.AfterFunc(b.ctx, func() { local.Close() })
	defer stop()
	local.SetDeadline(time.Now().Add(10 * time.Second))
	header := make([]byte, 2)
	if _, err := io.ReadFull(local, header); err != nil || header[0] != 5 || header[1] == 0 {
		return
	}
	methods := make([]byte, int(header[1]))
	if _, err := io.ReadFull(local, methods); err != nil {
		return
	}
	noAuth := false
	for _, method := range methods {
		if method == 0 {
			noAuth = true
		}
	}
	if !noAuth {
		local.Write([]byte{5, 255})
		return
	}
	if _, err := local.Write([]byte{5, 0}); err != nil {
		return
	}
	request := make([]byte, 4)
	if _, err := io.ReadFull(local, request); err != nil || request[0] != 5 || request[2] != 0 {
		return
	}
	if request[1] != 1 {
		reply(local, 7)
		return
	}
	host, err := readHost(local, request[3])
	if err != nil {
		reply(local, 8)
		return
	}
	port := make([]byte, 2)
	if _, err := io.ReadFull(local, port); err != nil {
		return
	}
	number := binary.BigEndian.Uint16(port)
	if number == 0 {
		reply(local, 1)
		return
	}
	ctx, cancel := context.WithTimeout(b.ctx, 30*time.Second)
	remote, err := b.currentTransport().dial(ctx, net.JoinHostPort(host, strconv.Itoa(int(number))))
	cancel()
	if err != nil {
		reply(local, 5)
		return
	}
	defer remote.Close()
	closeRemote := context.AfterFunc(b.ctx, func() { remote.Close() })
	defer closeRemote()
	if err := reply(local, 0); err != nil {
		return
	}
	local.SetDeadline(time.Time{})
	done := make(chan struct{})
	go func() {
		_, err := io.Copy(remote, local)
		if closer, ok := remote.(interface{ CloseWrite() error }); ok {
			closer.CloseWrite()
		}
		if err != nil {
			remote.Close()
		}
		close(done)
	}()
	io.Copy(local, remote)
	local.Close()
	remote.Close()
	<-done
}

func reply(connection net.Conn, code byte) error {
	_, err := connection.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
	return err
}

func readHost(reader io.Reader, kind byte) (string, error) {
	size := 0
	switch kind {
	case 1:
		size = 4
	case 4:
		size = 16
	case 3:
		length := make([]byte, 1)
		if _, err := io.ReadFull(reader, length); err != nil {
			return "", err
		}
		size = int(length[0])
		if size == 0 {
			return "", errors.New("empty SOCKS host")
		}
	default:
		return "", errors.New("unsupported SOCKS address")
	}
	host := make([]byte, size)
	if _, err := io.ReadFull(reader, host); err != nil {
		return "", err
	}
	if kind == 3 {
		for _, c := range host {
			if c == 0 || c == '\r' || c == '\n' {
				return "", errors.New("invalid SOCKS host")
			}
		}
		return string(host), nil
	}
	return net.IP(host).String(), nil
}

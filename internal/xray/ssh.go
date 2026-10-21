package xray

import (
	"context"
	"errors"
	"reflect"

	"luch/internal/application"
	"luch/internal/diagnostic"
	"luch/internal/domain"
	"luch/internal/sshproxy"
)

type sshEntry struct {
	endpoint domain.Endpoint
	bridge   *sshproxy.Bridge
}

func (l *Lease) SSHStatus(endpoint domain.Endpoint) (string, string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if endpoint.Protocol != domain.ProtocolSSH {
		return "", ""
	}
	for _, entry := range l.ssh {
		if entry.endpoint.ID == endpoint.ID {
			return entry.bridge.Status()
		}
	}
	return "idle", ""
}

// prepareSSHLocked owns local bridge lifetime across Xray session replacement.
// No SSH connection is made by validation or by creating this listener.
func (l *Lease) prepareSSHLocked(ctx context.Context, target application.RuntimeTarget) (application.RuntimeTarget, error) {
	if !target.Settings.NeedsProxy() || target.Endpoint.Protocol != domain.ProtocolSSH {
		return target, nil
	}
	if target.Endpoint.SSH == nil {
		return target, errors.New("SSH connection data is missing")
	}
	for _, entry := range l.ssh {
		if entry.endpoint.ID == target.Endpoint.ID && reflect.DeepEqual(entry.endpoint.SSH, target.Endpoint.SSH) {
			target.ProxyBridge = entry.bridge.Address()
			return target, nil
		}
	}
	sink := diagnostic.With(l.runtime.diagnostic, "endpoint_id", target.Endpoint.ID, "protocol", "ssh", "created_op_id", diagnostic.OperationID(ctx))
	bridge, err := sshproxy.NewObserved(context.Background(), *target.Endpoint.SSH, sink)
	if err != nil {
		return target, err
	}
	l.ssh = append(l.ssh, sshEntry{endpoint: target.Endpoint, bridge: bridge})
	target.ProxyBridge = bridge.Address()
	return target, nil
}

// KeepEndpoint is called after committing or rolling back a manager transaction.
// Its decision depends only on connection identity, never on routing rules.
func (l *Lease) KeepEndpoint(endpoint domain.Endpoint) {
	l.mu.Lock()
	defer l.mu.Unlock()
	kept := l.ssh[:0]
	for _, entry := range l.ssh {
		if entry.endpoint.ID == endpoint.ID && reflect.DeepEqual(entry.endpoint.SSH, endpoint.SSH) {
			kept = append(kept, entry)
		} else {
			entry.bridge.Close()
		}
	}
	l.ssh = kept
}

func (l *Lease) RetryBlockedSSH(endpoint domain.Endpoint) error {
	return l.RetryBlockedSSHContext(context.Background(), endpoint)
}

func (l *Lease) RetryBlockedSSHContext(ctx context.Context, endpoint domain.Endpoint) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, entry := range l.ssh {
		if entry.endpoint.ID == endpoint.ID && reflect.DeepEqual(entry.endpoint.SSH, endpoint.SSH) {
			return entry.bridge.RetryBlockedContext(ctx)
		}
	}
	return nil
}

func (l *Lease) CloseTransports() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closeTransportsLocked()
}

func (l *Lease) closeTransportsLocked() {
	for _, entry := range l.ssh {
		entry.bridge.Close()
	}
	l.ssh = nil
}

package xray

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"

	"luch/internal/application"
	"luch/internal/domain"
	"luch/internal/sshproxy"
)

type checkRow struct {
	address string
	target  *url.URL
	err     error
}

type preparedCheck struct {
	ssh          []*sshproxy.Bridge
	runtime      *Runtime
	ctx          context.Context
	cancel       context.CancelFunc
	rows         []checkRow
	directory    string
	configPath   string
	config       []byte
	releasePorts []func()
	session      *Session
	closeOnce    sync.Once
	closeErr     error
}

// PrepareCheck validates and starts a single private Xray for the collection.
// The context budget covers preparation and every subsequent Probe; Close
// owns the separate cleanup reserve. Row indexes never depend on display names.
func (r *Runtime) PrepareCheck(ctx context.Context, requests []application.ProbeRequest) (_ application.CheckBatch, retErr error) {
	ctx, cancel := context.WithTimeout(ctx, application.CheckWorkBudget)
	batch := &preparedCheck{runtime: r, ctx: ctx, cancel: cancel, rows: make([]checkRow, len(requests))}
	defer func() {
		if retErr != nil {
			retErr = errors.Join(retErr, batch.Close())
		}
	}()
	if err := ctx.Err(); err != nil {
		return nil, contextProbeError(err)
	}
	if len(requests) == 0 {
		return batch, nil
	}
	executable, err := r.lookPath(requests[0].XrayPath)
	if err != nil {
		return nil, application.NewProbeError(application.ProbeFailureXray, errors.New("find check Xray executable"))
	}
	if err := verifyUnprivilegedExecutable(executable); err != nil {
		return nil, application.NewProbeError(application.ProbeFailureXray, err)
	}
	doc := checkDocument{document: document{Log: logConfig{LogLevel: "warning"}}}
	for index, request := range requests {
		if err := ctx.Err(); err != nil {
			return nil, contextProbeError(err)
		}
		if request.XrayPath != requests[0].XrayPath {
			return nil, application.NewProbeError(application.ProbeFailureXray, errors.New("check batch requires one Xray executable"))
		}
		row := &batch.rows[index]
		row.target, err = parseProbeURL(request.TargetURL)
		if err != nil {
			row.err = application.NewProbeError(application.ProbeFailureHTTP, err)
			continue
		}
		// Decode before reserving a port, so invalid rows consume no listeners.
		bridgeAddress := ""
		if request.Endpoint.Protocol == domain.ProtocolSSH {
			if request.Endpoint.SSH == nil {
				row.err = application.NewProbeError(application.ProbeFailureNetwork, errors.New("missing SSH settings"))
				continue
			}
			bridge, bridgeErr := sshproxy.New(ctx, *request.Endpoint.SSH)
			if bridgeErr != nil {
				row.err = application.NewProbeError(application.ProbeFailureNetwork, errors.New("invalid SSH settings or credentials"))
				continue
			}
			batch.ssh = append(batch.ssh, bridge)
			bridgeAddress = bridge.Address()
		}
		endpointDoc, err := renderDocument(request.Endpoint, 1, nil, bridgeAddress)
		if err != nil {
			row.err = application.NewProbeError(application.ProbeFailureXray, errors.New("render check endpoint"))
			continue
		}
		port, release, err := reserveProbePort()
		if err != nil {
			row.err = application.NewProbeError(application.ProbeFailureXray, errors.New("allocate check loopback port"))
			continue
		}
		batch.releasePorts = append(batch.releasePorts, release)
		endpointDoc.Inbounds[0].Port = port
		doc.add(index, endpointDoc)
		row.address = net.JoinHostPort(loopbackAddress, strconv.Itoa(port))
	}
	if len(doc.Inbounds) == 0 {
		return batch, nil
	}
	batch.config, err = json.Marshal(doc)
	if err != nil {
		return nil, application.NewProbeError(application.ProbeFailureXray, errors.New("encode check configuration"))
	}
	if err := secureRuntimeDir(r.runtimeDir); err != nil {
		return nil, application.NewProbeError(application.ProbeFailureXray, err)
	}
	batch.directory, err = os.MkdirTemp(r.runtimeDir, ".check-*")
	if err != nil {
		return nil, application.NewProbeError(application.ProbeFailureXray, errors.New("create private check directory"))
	}
	batch.configPath = filepath.Join(batch.directory, "xray.json")
	if err := writePrivateConfig(batch.configPath, batch.config); err != nil {
		return nil, application.NewProbeError(application.ProbeFailureXray, err)
	}
	environment := withoutProxyVariables(r.environ())
	if err := r.validate(ctx, executable, environment, batch.configPath, batch.config, true); err != nil {
		if ctx.Err() != nil {
			return nil, contextProbeError(ctx.Err())
		}
		batch.failPending(application.NewProbeError(application.ProbeFailureXray, errors.New("Xray rejected check configuration")))
		return batch, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, contextProbeError(err)
	}
	command := r.command(executable, environment, "run", "-c", batch.configPath)
	// Rows expose only safe failure categories. Send raw runtime diagnostics
	// to /dev/null; do not retain secrets or wait on inherited log pipes.
	command.Stdout, command.Stderr = nil, nil
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	if err := command.Start(); err != nil {
		batch.failPending(application.NewProbeError(application.ProbeFailureXray, errors.New("start check Xray")))
		return batch, nil
	}
	batch.session = &Session{command: command, done: make(chan struct{})}
	go func() {
		result := processResult(command.Wait())
		batch.session.mu.Lock()
		batch.session.result = result
		batch.session.mu.Unlock()
		close(batch.session.done)
	}()
	return batch, nil
}

func (b *preparedCheck) failPending(err error) {
	for index := range b.rows {
		if b.rows[index].err == nil {
			b.rows[index].err = err
		}
	}
}

func (b *preparedCheck) Probe(ctx context.Context, index int) (application.ProbeMeasurement, error) {
	if index < 0 || index >= len(b.rows) {
		return application.ProbeMeasurement{}, application.NewProbeError(application.ProbeFailureXray, errors.New("invalid check row"))
	}
	row := b.rows[index]
	if row.err != nil {
		return application.ProbeMeasurement{}, row.err
	}
	// Respect both the batch's absolute deadline and the individual caller.
	deadline, _ := b.ctx.Deadline()
	ctx, cancel := context.WithDeadline(ctx, deadline)
	stop := context.AfterFunc(b.ctx, cancel)
	defer func() { stop(); cancel() }()
	if err := b.ctx.Err(); err != nil {
		return application.ProbeMeasurement{}, contextProbeError(err)
	}
	if err := waitForSOCKS(ctx, row.address, b.session, b.runtime.probeReadyTimeout); err != nil {
		return application.ProbeMeasurement{}, err
	}
	return b.runtime.probeHTTPS(ctx, row.address, row.target)
}

func (b *preparedCheck) Close() error {
	b.closeOnce.Do(func() {
		b.cancel()
		for _, bridge := range b.ssh {
			bridge.Close()
		}
		if b.session != nil {
			// Leave half the reserve for reaping, closing and file cleanup.
			b.closeErr = b.session.Stop(application.CheckCleanupReserve / 2)
			// Also remove descendants if the leader exited first. The group was
			// created exclusively for this batch and is never shared with main Xray.
			if err := syscall.Kill(-b.session.command.Process.Pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
				b.closeErr = errors.Join(b.closeErr, fmt.Errorf("terminate check process group: %w", err))
			}
		}
		if b.directory != "" {
			b.closeErr = errors.Join(b.closeErr, os.RemoveAll(b.directory))
		}
		for _, release := range b.releasePorts {
			release()
		}
	})
	return b.closeErr
}

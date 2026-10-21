package xray

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"luch/internal/application"
	"luch/internal/diagnostic"
)

const runtimeLineLimit = 8 << 10

// Observe is configured before acquiring/starting a managed runtime. Check
// runtimes omit it, preserving isolated, nonpersistent probe diagnostics.
func (r *Runtime) Observe(sink diagnostic.Sink) { r.diagnostic = sink }

type processObservation struct {
	sink    diagnostic.Sink
	pid     atomic.Int64
	version atomic.Value
	started time.Time
	outputs []*runtimeOutput
}

func (r *Runtime) observeCommand(ctx context.Context, command *exec.Cmd, target application.RuntimeTarget) *processObservation {
	if r.diagnostic == nil {
		return nil
	}
	observation := &processObservation{started: time.Now(), sink: diagnostic.With(r.diagnostic,
		"xray_id", diagnostic.ID(), "origin_op_id", diagnostic.OperationID(ctx),
		"endpoint_id", target.Endpoint.ID, "protocol", string(target.Endpoint.Protocol),
		"route", string(target.Settings.GlobalMode()), "profile", target.Settings.Profile)}
	stdout := &runtimeOutput{process: observation, stream: "stdout"}
	stderr := &runtimeOutput{process: observation, stream: "stderr"}
	observation.outputs = []*runtimeOutput{stdout, stderr}
	// These writers consume every byte and never perform disk or terminal I/O.
	command.Stdout, command.Stderr = stdout, stderr
	return observation
}

func (p *processObservation) start(pid int) {
	if p == nil {
		return
	}
	p.pid.Store(int64(pid))
	diagnostic.Emit(p.sink, "xray_process", "phase", "start", "result", "ok", "xray_pid", fmt.Sprint(pid), "xray_version", p.xrayVersion(), "elapsed_ms", diagnostic.Milliseconds(time.Since(p.started)))
}

func (p *processObservation) xrayVersion() string {
	if version, ok := p.version.Load().(string); ok {
		return version
	}
	return "unknown"
}

func (p *processObservation) finish(err error) {
	if p == nil {
		return
	}
	for _, output := range p.outputs {
		output.flush()
	}
	result := "ok"
	exitCode := "0"
	if err != nil {
		result = "error"
		exitCode = "unknown"
		var processError *ProcessError
		if errors.As(err, &processError) {
			exitCode = fmt.Sprint(processError.ExitCode())
		}
	}
	diagnostic.Emit(p.sink, "xray_process", "phase", "finish", "result", result,
		"error", diagnostic.Error(err), "exit_code", exitCode, "xray_pid", fmt.Sprint(p.pid.Load()), "xray_version", p.xrayVersion(), "elapsed_ms", diagnostic.Milliseconds(time.Since(p.started)))
}

type runtimeOutput struct {
	mu        sync.Mutex
	process   *processObservation
	stream    string
	line      []byte
	truncated bool
}

func (w *runtimeOutput) Write(data []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	written := len(data)
	for len(data) > 0 {
		index := bytes.IndexByte(data, '\n')
		part := data
		if index >= 0 {
			part = data[:index]
		}
		remaining := runtimeLineLimit - len(w.line)
		if len(part) > remaining {
			w.truncated = true
		}
		w.line = append(w.line, part[:min(len(part), remaining)]...)
		if index < 0 {
			break
		}
		w.emit(false)
		w.line = w.line[:0]
		w.truncated = false
		data = data[index+1:]
	}
	return written, nil
}

func (w *runtimeOutput) flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.line) > 0 || w.truncated {
		w.emit(true)
		w.line = nil
		w.truncated = false
	}
}

func (w *runtimeOutput) emit(partial bool) {
	text := strings.TrimSpace(string(w.line))
	if text == "" {
		return
	}
	if !w.truncated && !partial && strings.HasPrefix(text, "Xray ") {
		if version, ok := parseXrayVersion(text); ok {
			versionText := fmt.Sprintf("%d.%d.%d", version[0], version[1], version[2])
			w.process.version.Store(versionText)
			diagnostic.Emit(w.process.sink, "xray_version", "xray_pid", fmt.Sprint(w.process.pid.Load()),
				"version", versionText)
			return
		}
	}
	level := "unknown"
	lower := strings.ToLower(text)
	switch {
	case strings.Contains(lower, "[error]"), strings.Contains(lower, "[fatal]"):
		level = "error"
	case strings.Contains(lower, "[warning]"), strings.Contains(lower, "[warn]"):
		level = "warning"
	case strings.Contains(lower, "[info]"), strings.Contains(lower, "[debug]"):
		return // no access/success traffic history
	default:
		if w.stream == "stdout" && !w.truncated && !partial {
			return // ordinary banners
		}
	}
	// Only known component labels and categories leave this boundary. Regex
	// redaction of arbitrary remote strings cannot guarantee site/secret privacy.
	component := "unknown"
	for _, candidate := range []string{
		"proxy/vless/outbound", "proxy/vmess/outbound", "proxy/socks", "proxy/http", "proxy/freedom",
		"transport/internet/tcp", "transport/internet/websocket", "transport/internet/grpc",
		"transport/internet/splithttp", "transport/internet/httpupgrade", "transport/internet/kcp",
		"transport/internet/reality", "transport/internet/tls", "app/proxyman/outbound", "app/dns", "common/mux", "core",
	} {
		if strings.Contains(lower, candidate+":") {
			component = candidate
			break
		}
	}
	completeness := "complete"
	if w.truncated {
		completeness = "truncated"
	} else if partial {
		completeness = "partial"
	}
	diagnostic.Repeat(w.process.sink, "xray_diagnostic", "xray_pid", fmt.Sprint(w.process.pid.Load()),
		"xray_version", w.process.xrayVersion(),
		"stream", w.stream, "level", level, "component", component, "error", diagnostic.Classify(text),
		"line", completeness, "elapsed_ms", diagnostic.Milliseconds(time.Since(w.process.started)))
}

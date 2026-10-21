package xray

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"golang.org/x/sys/unix"

	"luch/internal/application"
	"luch/internal/diagnostic"
	"luch/internal/domain"
)

const (
	loopbackAddress        = "127.0.0.1"
	diagnosticCaptureLimit = 16 << 10
	diagnosticOutputLimit  = 4 << 10
	diagnosticLineLimit    = 20
	validationTimeout      = 10 * time.Second
	minimumTUNXrayVersion  = "26.6.22"
)

var (
	diagnosticUUIDPattern  = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b`)
	diagnosticVLESSPattern = regexp.MustCompile(`(?i)vless://[^\s"'<>]+`)
	diagnosticTokenPattern = regexp.MustCompile(`\b[A-Za-z0-9_-]{24,}\b`)
	xrayVersionPattern     = regexp.MustCompile(`(?m)^Xray ([0-9]+)\.([0-9]+)\.([0-9]+)\b`)
)

// Runtime owns only the Xray child processes and transient files it creates.
type Runtime struct {
	runtimeDir        string
	configPath        string
	stdout            io.Writer
	stderr            io.Writer
	environ           func() []string
	lookPath          func(string) (string, error)
	checkPort         func(int) error
	validationTimeout time.Duration
	probeReadyTimeout time.Duration
	probeTLSConfig    *tls.Config
	diagnostic        diagnostic.Sink
}

// Lease owns the single-runtime lock for one foreground or background manager.
// It may replace Xray sessions while retaining exclusive ownership across reloads.
type Lease struct {
	ssh     []sshEntry
	runtime *Runtime
	unlock  func()
	mu      sync.Mutex
	session *Session
	closed  bool
}

// Session owns one started Xray process group.
type Session struct {
	command     *exec.Cmd
	done        chan struct{}
	mu          sync.Mutex
	result      error
	observation *processObservation
}

// ProcessError preserves the exit status of a successfully started Xray child.
type ProcessError struct {
	code int
	err  error
}

func (e *ProcessError) Error() string {
	return fmt.Sprintf("Xray exited with status %d", e.code)
}

func (e *ProcessError) Unwrap() error { return e.err }
func (e *ProcessError) ExitCode() int { return e.code }

func NewRuntime(runtimeDir, configPath string, stdout, stderr io.Writer) *Runtime {
	return &Runtime{
		runtimeDir:        runtimeDir,
		configPath:        configPath,
		stdout:            stdout,
		stderr:            stderr,
		environ:           os.Environ,
		lookPath:          exec.LookPath,
		checkPort:         checkLoopbackPort,
		validationTimeout: validationTimeout,
		probeReadyTimeout: probeReadinessTimeout,
	}
}

func (r *Runtime) Run(endpoint domain.Endpoint, localPort int, configuredPath string) error {
	return r.RunTarget(application.RuntimeTarget{Endpoint: endpoint, Settings: application.Settings{Port: localPort, XrayPath: configuredPath}})
}

func (r *Runtime) RunTarget(target application.RuntimeTarget) error {
	localPort := target.Settings.Port
	lease, err := r.Acquire()
	if err != nil {
		return err
	}
	defer lease.Close()
	if _, err := fmt.Fprintf(r.output(), "Starting Xray on %s:%d.\n", loopbackAddress, localPort); err != nil {
		return fmt.Errorf("write startup message: %w", err)
	}
	session, err := lease.StartTargetContext(context.Background(), target, false, true)
	if err != nil {
		return err
	}
	return waitSessionWithSignals(session)
}

func (r *Runtime) Acquire() (*Lease, error) {
	unlock, err := acquireRuntimeLock(r.runtimeDir)
	if err != nil {
		return nil, err
	}
	return &Lease{runtime: r, unlock: unlock}, nil
}

func (l *Lease) Start(endpoint domain.Endpoint, localPort int, configuredPath string, quietValidation bool) (*Session, error) {
	return l.StartContext(context.Background(), endpoint, localPort, configuredPath, quietValidation)
}

func (l *Lease) StartContext(
	ctx context.Context,
	endpoint domain.Endpoint,
	localPort int,
	configuredPath string,
	quietValidation bool,
) (*Session, error) {
	return l.StartTargetContext(ctx, application.RuntimeTarget{Endpoint: endpoint, Settings: application.Settings{Port: localPort, XrayPath: configuredPath}}, quietValidation, true)
}

// StartValidated starts a candidate already checked through ValidateCandidate.
// It is used only while the same lease retains the candidate values across a
// transactional reload.
func (l *Lease) StartValidated(endpoint domain.Endpoint, localPort int, configuredPath string) (*Session, error) {
	return l.StartValidatedContext(context.Background(), endpoint, localPort, configuredPath)
}

func (l *Lease) StartValidatedContext(
	ctx context.Context,
	endpoint domain.Endpoint,
	localPort int,
	configuredPath string,
) (*Session, error) {
	return l.StartTargetContext(ctx, application.RuntimeTarget{Endpoint: endpoint, Settings: application.Settings{Port: localPort, XrayPath: configuredPath}}, true, false)
}

// ValidateTUNCandidate validates a TUN candidate without opening a TUN device
// or starting the proxy. Xray's convert command checks the schema because its
// run -test command opens the TUN inbound and requires the real descriptor.
func (l *Lease) ValidateTUNCandidate(
	endpoint domain.Endpoint,
	localPort int,
	configuredPath string,
	options TUNRenderOptions,
	activePort int,
) error {
	return l.ValidateTUNCandidateContext(
		context.Background(), endpoint, localPort, configuredPath, options, activePort,
	)
}

func (l *Lease) ValidateTUNCandidateContext(
	ctx context.Context,
	endpoint domain.Endpoint,
	localPort int,
	configuredPath string,
	options TUNRenderOptions,
	activePort int,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return errors.New("Xray runtime lease is closed")
	}
	l.mu.Unlock()
	r := l.runtime
	data, err := RenderTUN(endpoint, localPort, options)
	if err != nil {
		return err
	}
	executable, err := r.lookPath(configuredPath)
	if err != nil {
		return fmt.Errorf("find Xray executable %q: %w", configuredPath, err)
	}
	if err := verifyUnprivilegedExecutable(executable); err != nil {
		return err
	}
	if err := r.validateTUNVersion(ctx, executable, withoutProxyVariables(r.environ())); err != nil {
		return err
	}
	if localPort != activePort {
		if err := r.checkPort(localPort); err != nil {
			return err
		}
	}
	return r.validateTUNSchema(ctx, executable, withoutProxyVariables(r.environ()), data)
}

func (r *Runtime) validateTUNVersion(ctx context.Context, executable string, environment []string) error {
	diagnostic := &tailBuffer{limit: diagnosticCaptureLimit}
	command := r.command(executable, environment, "version")
	command.Stdout = diagnostic
	command.Stderr = diagnostic
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := command.Start(); err != nil {
		return fmt.Errorf("start Xray version check: %w", err)
	}
	done := make(chan error, 1)
	go func() { done <- command.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			return fmt.Errorf("Xray version check failed: %w", err)
		}
	case <-time.After(r.validationTimeout):
		_ = syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
		<-done
		return fmt.Errorf("Xray version check timed out after %s", r.validationTimeout)
	case <-ctx.Done():
		_ = syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
		<-done
		return fmt.Errorf("Xray version check canceled: %w", ctx.Err())
	}
	version, ok := parseXrayVersion(diagnostic.String())
	if !ok {
		return errors.New("Xray version output is unsupported for TUN compatibility checks")
	}
	minimum, _ := parseXrayVersion("Xray " + minimumTUNXrayVersion)
	if compareVersion(version, minimum) < 0 {
		return fmt.Errorf(
			"Xray %d.%d.%d does not support Linux external TUN descriptors; version %s or newer is required",
			version[0], version[1], version[2], minimumTUNXrayVersion,
		)
	}
	return nil
}

func parseXrayVersion(output string) ([3]int, bool) {
	match := xrayVersionPattern.FindStringSubmatch(output)
	if len(match) != 4 {
		return [3]int{}, false
	}
	var version [3]int
	for index := range version {
		value, err := strconv.Atoi(match[index+1])
		if err != nil || value < 0 {
			return [3]int{}, false
		}
		version[index] = value
	}
	return version, true
}

func compareVersion(left, right [3]int) int {
	for index := range left {
		if left[index] < right[index] {
			return -1
		}
		if left[index] > right[index] {
			return 1
		}
	}
	return 0
}

// StartTUN consumes descriptor, starts Xray with it as fd 3, and keeps the
// child-creating Linux thread alive until Xray has been reaped.
func (l *Lease) StartTUN(
	endpoint domain.Endpoint,
	localPort int,
	configuredPath string,
	options TUNRenderOptions,
	descriptor *os.File,
) (*Session, error) {
	return l.StartTUNContext(context.Background(), endpoint, localPort, configuredPath, options, descriptor)
}

func (l *Lease) StartTUNContext(
	ctx context.Context,
	endpoint domain.Endpoint,
	localPort int,
	configuredPath string,
	options TUNRenderOptions,
	descriptor *os.File,
) (*Session, error) {
	if descriptor == nil {
		return nil, errors.New("TUN descriptor is required")
	}
	consumed := false
	defer func() {
		if !consumed {
			_ = descriptor.Close()
		}
	}()

	l.mu.Lock()
	defer l.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if l.closed {
		return nil, errors.New("Xray runtime lease is closed")
	}
	if l.session != nil {
		return nil, errors.New("Xray session is already active")
	}
	r := l.runtime
	data, err := RenderTUN(endpoint, localPort, options)
	if err != nil {
		return nil, err
	}
	executable, err := r.lookPath(configuredPath)
	if err != nil {
		return nil, fmt.Errorf("find Xray executable %q: %w", configuredPath, err)
	}
	if err := verifyUnprivilegedExecutable(executable); err != nil {
		return nil, err
	}
	if err := r.checkPort(localPort); err != nil {
		return nil, err
	}
	if err := writePrivateConfig(r.configPath, data); err != nil {
		return nil, err
	}
	environment := withTUNDescriptorEnvironment(withoutProxyVariables(r.environ()))
	command := r.command(executable, environment, "run", "-c", r.configPath)
	command.ExtraFiles = []*os.File{descriptor}
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	observedTarget := application.RuntimeTarget{Endpoint: endpoint, Settings: application.Settings{Port: localPort, XrayPath: configuredPath}}
	observation := r.observeCommand(ctx, command, observedTarget)
	session := &Session{command: command, done: make(chan struct{}), observation: observation}
	started := make(chan error, 1)
	consumed = true
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		startErr := command.Start()
		_ = descriptor.Close()
		if startErr == nil {
			observation.start(command.Process.Pid)
		} else {
			observation.finish(startErr)
		}
		started <- startErr
		if startErr != nil {
			return
		}
		l.completeSession(session, command.Wait())
	}()
	if err := <-started; err != nil {
		_ = os.Remove(r.configPath)
		return nil, fmt.Errorf("start Xray: %w", err)
	}
	l.session = session
	return session, nil
}

func (l *Lease) StartTargetContext(
	ctx context.Context, target application.RuntimeTarget, quietValidation, validate bool,
) (*Session, error) {
	localPort, configuredPath := target.Settings.Port, target.Settings.XrayPath
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if l.closed {
		return nil, errors.New("Xray runtime lease is closed")
	}
	if l.session != nil {
		return nil, errors.New("Xray session is already active")
	}
	r := l.runtime
	target, err := l.prepareSSHLocked(ctx, target)
	if err != nil {
		return nil, err
	}
	data, err := RenderTarget(target)
	if err != nil {
		return nil, err
	}
	executable, err := r.lookPath(configuredPath)
	if err != nil {
		return nil, fmt.Errorf("find Xray executable %q: %w", configuredPath, err)
	}
	if err := r.checkPort(localPort); err != nil {
		return nil, err
	}
	if err := writePrivateConfig(r.configPath, data); err != nil {
		return nil, err
	}
	environment := withoutProxyVariables(r.environ())
	if validate {
		if err := r.validate(ctx, executable, environment, r.configPath, data, quietValidation); err != nil {
			_ = os.Remove(r.configPath)
			return nil, err
		}
	}
	command := r.command(executable, environment, "run", "-c", r.configPath)
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	observation := r.observeCommand(ctx, command, target)
	if err := command.Start(); err != nil {
		observation.finish(err)
		_ = os.Remove(r.configPath)
		return nil, fmt.Errorf("start Xray: %w", err)
	}
	observation.start(command.Process.Pid)
	session := &Session{command: command, done: make(chan struct{}), observation: observation}
	l.session = session
	go func() {
		l.completeSession(session, command.Wait())
	}()
	return session, nil
}

func (l *Lease) completeSession(session *Session, waitErr error) {
	result := processResult(waitErr)
	session.observation.finish(result)
	_ = os.Remove(l.runtime.configPath)
	session.mu.Lock()
	session.result = result
	session.mu.Unlock()
	l.mu.Lock()
	if l.session == session {
		l.session = nil
	}
	l.mu.Unlock()
	close(session.done)
}

func (l *Lease) ValidateCandidate(endpoint domain.Endpoint, localPort int, configuredPath string, activePort int) error {
	return l.ValidateCandidateContext(context.Background(), endpoint, localPort, configuredPath, activePort)
}

func (l *Lease) ValidateCandidateContext(
	ctx context.Context,
	endpoint domain.Endpoint,
	localPort int,
	configuredPath string,
	activePort int,
) error {
	return l.ValidateTargetContext(ctx, application.RuntimeTarget{Endpoint: endpoint, Settings: application.Settings{Port: localPort, XrayPath: configuredPath}}, activePort)
}

func (l *Lease) ValidateTargetContext(ctx context.Context, target application.RuntimeTarget, activePort int) error {
	localPort, configuredPath := target.Settings.Port, target.Settings.XrayPath
	if err := ctx.Err(); err != nil {
		return err
	}
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return errors.New("Xray runtime lease is closed")
	}
	l.mu.Unlock()
	r := l.runtime
	l.mu.Lock()
	target, err := l.prepareSSHLocked(ctx, target)
	l.mu.Unlock()
	if err != nil {
		return err
	}
	data, err := RenderTarget(target)
	if err != nil {
		return err
	}
	executable, err := r.lookPath(configuredPath)
	if err != nil {
		return fmt.Errorf("find Xray executable %q: %w", configuredPath, err)
	}
	if localPort != activePort {
		if err := r.checkPort(localPort); err != nil {
			return err
		}
	}
	configPath, cleanup, err := writePrivateCandidate(r.runtimeDir, data)
	if err != nil {
		return err
	}
	defer cleanup()
	environment := withoutProxyVariables(r.environ())
	return r.validate(ctx, executable, environment, configPath, data, true)
}

func (l *Lease) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	if l.session != nil {
		return errors.New("cannot close Xray runtime lease while a session is active")
	}
	l.closed = true
	l.closeTransportsLocked()
	l.unlock()
	return nil
}

func (s *Session) Done() <-chan struct{} {
	return s.done
}

func (s *Session) PID() int {
	if s == nil || s.command == nil || s.command.Process == nil {
		return 0
	}
	return s.command.Process.Pid
}

func (s *Session) Wait() error {
	<-s.done
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.result
}

func (s *Session) Signal(signal syscall.Signal) error {
	select {
	case <-s.done:
		return nil
	default:
	}
	if err := syscall.Kill(-s.command.Process.Pid, signal); err != nil && !errors.Is(err, syscall.ESRCH) {
		return fmt.Errorf("signal Xray: %w", err)
	}
	return nil
}

func (s *Session) Stop(timeout time.Duration) error {
	return s.StopContext(context.Background(), timeout)
}

func (s *Session) StopContext(ctx context.Context, timeout time.Duration) (returnErr error) {
	var sink diagnostic.Sink
	if s.observation != nil {
		sink = s.observation.sink
	}
	ctx, step := diagnostic.Begin(ctx, sink, "xray_stop", "xray_pid", fmt.Sprint(s.PID()))
	defer func() { step.End(returnErr) }()
	select {
	case <-s.done:
		return nil
	default:
	}
	if err := s.Signal(syscall.SIGTERM); err != nil {
		_ = s.command.Process.Kill()
		<-s.done
		return err
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-s.done:
		return nil
	case <-timer.C:
		diagnostic.Emit(sink, "xray_stop_escalation", "op_id", diagnostic.OperationID(ctx), "reason", "term_timeout", "xray_pid", fmt.Sprint(s.PID()))
		if err := syscall.Kill(-s.command.Process.Pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
			return fmt.Errorf("kill Xray after stop timeout: %w", err)
		}
		<-s.done
		return nil
	case <-ctx.Done():
		diagnostic.Emit(sink, "xray_stop_escalation", "op_id", diagnostic.OperationID(ctx), "reason", "operation_deadline", "xray_pid", fmt.Sprint(s.PID()))
		if err := syscall.Kill(-s.command.Process.Pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
			return errors.Join(ctx.Err(), fmt.Errorf("kill Xray after operation deadline: %w", err))
		}
		<-s.done
		return ctx.Err()
	}
}

func (r *Runtime) validate(
	ctx context.Context,
	executable string,
	environment []string,
	configPath string,
	config []byte,
	quiet bool,
) (returnErr error) {
	ctx, step := diagnostic.Begin(ctx, r.diagnostic, "xray_validate")
	defer func() { step.End(returnErr) }()
	command := r.command(executable, environment, "run", "-test", "-c", configPath)
	var diagnostic *tailBuffer
	if quiet || r.diagnostic != nil {
		diagnostic = &tailBuffer{limit: diagnosticCaptureLimit}
		command.Stdout = diagnostic
		command.Stderr = diagnostic
	}
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := command.Start(); err != nil {
		return fmt.Errorf("start Xray configuration validation: %w", err)
	}
	done := make(chan error, 1)
	go func() { done <- command.Wait() }()
	var runErr error
	select {
	case runErr = <-done:
	case <-time.After(r.validationTimeout):
		_ = syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
		<-done
		return fmt.Errorf("Xray configuration validation timed out after %s", r.validationTimeout)
	case <-ctx.Done():
		_ = syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
		<-done
		return fmt.Errorf("Xray configuration validation canceled: %w", ctx.Err())
	}
	if runErr != nil {
		if diagnostic != nil {
			if detail := sanitizeXrayDiagnostic(diagnostic.String(), configPath, config); detail != "" {
				return fmt.Errorf("Xray rejected generated configuration: %w: %s", runErr, detail)
			}
		}
		return fmt.Errorf("Xray rejected generated configuration: %w", runErr)
	}
	return nil
}

func (r *Runtime) validateTUNSchema(ctx context.Context, executable string, environment []string, config []byte) (returnErr error) {
	ctx, step := diagnostic.Begin(ctx, r.diagnostic, "xray_validate", "validation", "tun_schema")
	defer func() { step.End(returnErr) }()
	configPath, cleanupConfig, err := writePrivateCandidate(r.runtimeDir, config)
	if err != nil {
		return err
	}
	defer cleanupConfig()
	protobuf, err := os.CreateTemp(r.runtimeDir, ".candidate-*.pb")
	if err != nil {
		return fmt.Errorf("create temporary Xray schema output: %w", err)
	}
	protobufPath := protobuf.Name()
	if err := protobuf.Close(); err != nil {
		_ = os.Remove(protobufPath)
		return fmt.Errorf("close temporary Xray schema output: %w", err)
	}
	if err := os.Remove(protobufPath); err != nil {
		return fmt.Errorf("prepare temporary Xray schema output: %w", err)
	}
	defer os.Remove(protobufPath)

	diagnostic := &tailBuffer{limit: diagnosticCaptureLimit}
	command := r.command(executable, environment, "convert", "pb", "-outpbfile", protobufPath, configPath)
	command.Stdout = diagnostic
	command.Stderr = diagnostic
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := command.Start(); err != nil {
		return fmt.Errorf("start Xray TUN schema validation: %w", err)
	}
	done := make(chan error, 1)
	go func() { done <- command.Wait() }()
	select {
	case runErr := <-done:
		if runErr == nil {
			info, statErr := os.Stat(protobufPath)
			if statErr != nil || !info.Mode().IsRegular() {
				return errors.New("Xray TUN schema validation produced no regular output")
			}
			return nil
		}
		if detail := sanitizeXrayDiagnostic(diagnostic.String(), configPath, config); detail != "" {
			return fmt.Errorf("Xray rejected generated TUN configuration: %w: %s", runErr, detail)
		}
		return fmt.Errorf("Xray rejected generated TUN configuration: %w", runErr)
	case <-time.After(r.validationTimeout):
		_ = syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
		<-done
		return fmt.Errorf("Xray TUN schema validation timed out after %s", r.validationTimeout)
	case <-ctx.Done():
		_ = syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
		<-done
		return fmt.Errorf("Xray TUN schema validation canceled: %w", ctx.Err())
	}
}

func verifyUnprivilegedExecutable(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("inspect Xray executable: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("Xray executable is not a regular file")
	}
	if info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
		return errors.New("Xray executable must not have setuid or setgid bits")
	}
	size, err := unix.Getxattr(path, "security.capability", nil)
	if err == nil && size > 0 {
		return errors.New("Xray executable must not have file capabilities")
	}
	if err != nil && !errors.Is(err, unix.ENODATA) && !errors.Is(err, unix.ENOTSUP) && !errors.Is(err, unix.EOPNOTSUPP) {
		return fmt.Errorf("inspect Xray executable capabilities: %w", err)
	}
	return nil
}

func withTUNDescriptorEnvironment(environment []string) []string {
	result := make([]string, 0, len(environment)+1)
	for _, entry := range environment {
		key, _, found := strings.Cut(entry, "=")
		if found && (key == "XRAY_TUN_FD" || key == "xray.tun.fd") {
			continue
		}
		result = append(result, entry)
	}
	return append(result, "XRAY_TUN_FD=3")
}

type tailBuffer struct {
	mu    sync.Mutex
	data  []byte
	limit int
}

func (b *tailBuffer) Write(data []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	written := len(data)
	if b.limit <= 0 {
		return written, nil
	}
	if len(data) >= b.limit {
		b.data = append(b.data[:0], data[len(data)-b.limit:]...)
		return written, nil
	}
	overflow := len(b.data) + len(data) - b.limit
	if overflow > 0 {
		copy(b.data, b.data[overflow:])
		b.data = b.data[:len(b.data)-overflow]
	}
	b.data = append(b.data, data...)
	return written, nil
}

func (b *tailBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.data)
}

func sanitizeXrayDiagnostic(raw, configPath string, config []byte) string {
	value := strings.ReplaceAll(raw, configPath, "<runtime-config>")
	for _, secret := range sensitiveConfigValues(config) {
		value = strings.ReplaceAll(value, secret, "[redacted]")
	}
	value = diagnosticVLESSPattern.ReplaceAllString(value, "[redacted-vless]")
	value = diagnosticUUIDPattern.ReplaceAllString(value, "[redacted-uuid]")
	value = diagnosticTokenPattern.ReplaceAllString(value, "[redacted-token]")

	value = strings.Map(func(character rune) rune {
		switch character {
		case '\n', '\r', '\t':
			return character
		default:
			if unicode.IsControl(character) {
				return ' '
			}
			return character
		}
	}, value)
	value = strings.ReplaceAll(value, "\r\n", "\n")
	value = strings.ReplaceAll(value, "\r", "\n")

	lines := strings.Split(value, "\n")
	cleaned := make([]string, 0, min(len(lines), diagnosticLineLimit))
	for _, line := range lines {
		line = strings.Join(strings.Fields(line), " ")
		if line == "" {
			continue
		}
		cleaned = append(cleaned, line)
		if len(cleaned) == diagnosticLineLimit {
			break
		}
	}
	value = strings.Join(cleaned, "; ")
	if len(value) > diagnosticOutputLimit {
		value = strings.ToValidUTF8(value[:diagnosticOutputLimit], "") + "..."
	}
	return value
}

func sensitiveConfigValues(config []byte) []string {
	var document any
	if err := json.Unmarshal(config, &document); err != nil {
		return nil
	}
	sensitiveKeys := map[string]struct{}{
		"echconfiglist": {}, "id": {}, "mldsa65verify": {}, "password": {},
		"pinnedpeercertsha256": {}, "shortid": {}, "spiderx": {},
	}
	unique := map[string]struct{}{}
	var inspect func(any)
	inspect = func(value any) {
		switch typed := value.(type) {
		case map[string]any:
			for key, nested := range typed {
				if _, sensitive := sensitiveKeys[strings.ToLower(key)]; sensitive {
					if text, ok := nested.(string); ok && text != "" {
						unique[text] = struct{}{}
					}
				}
				inspect(nested)
			}
		case []any:
			for _, nested := range typed {
				inspect(nested)
			}
		}
	}
	inspect(document)

	result := make([]string, 0, len(unique))
	for value := range unique {
		result = append(result, value)
	}
	sort.Slice(result, func(left, right int) bool { return len(result[left]) > len(result[right]) })
	return result
}

func (r *Runtime) command(executable string, environment []string, arguments ...string) *exec.Cmd {
	command := exec.Command(executable, arguments...)
	command.Env = environment
	command.Stdout = r.output()
	command.Stderr = r.errorOutput()
	return command
}

func (r *Runtime) output() io.Writer {
	if r.stdout == nil {
		return io.Discard
	}
	return r.stdout
}

func (r *Runtime) errorOutput() io.Writer {
	if r.stderr == nil {
		return io.Discard
	}
	return r.stderr
}

func acquireRuntimeLock(directory string) (func(), error) {
	if err := secureRuntimeDir(directory); err != nil {
		return nil, err
	}
	path := filepath.Join(directory, ".run.lock")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open runtime lock: %w", err)
	}
	if err := file.Chmod(0o600); err != nil {
		file.Close()
		return nil, fmt.Errorf("secure runtime lock: %w", err)
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		file.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, errors.New("luch run is already active")
		}
		return nil, fmt.Errorf("lock runtime: %w", err)
	}
	return func() {
		_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
		_ = file.Close()
	}, nil
}

func secureRuntimeDir(path string) error {
	if path == "" || !filepath.IsAbs(path) {
		return errors.New("runtime directory must be absolute")
	}
	if err := os.MkdirAll(path, 0o700); err != nil {
		return fmt.Errorf("create private runtime directory: %w", err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect private runtime directory: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return errors.New("runtime path is not a directory")
	}
	if err := os.Chmod(path, 0o700); err != nil {
		return fmt.Errorf("secure private runtime directory: %w", err)
	}
	return nil
}

func writePrivateConfig(path string, data []byte) (returnErr error) {
	if path == "" || !filepath.IsAbs(path) {
		return errors.New("runtime configuration path must be absolute")
	}
	if err := secureRuntimeDir(filepath.Dir(path)); err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".xray-*.json")
	if err != nil {
		return fmt.Errorf("create temporary Xray configuration: %w", err)
	}
	temporary := file.Name()
	closed := false
	defer func() {
		if !closed {
			_ = file.Close()
		}
		_ = os.Remove(temporary)
	}()
	if err := file.Chmod(0o600); err != nil {
		return fmt.Errorf("secure temporary Xray configuration: %w", err)
	}
	if _, err := file.Write(data); err != nil {
		return fmt.Errorf("write temporary Xray configuration: %w", err)
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync temporary Xray configuration: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close temporary Xray configuration: %w", err)
	}
	closed = true
	if err := os.Rename(temporary, path); err != nil {
		return fmt.Errorf("replace Xray configuration: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("secure Xray configuration: %w", err)
	}
	return nil
}

func writePrivateCandidate(directory string, data []byte) (string, func(), error) {
	if err := secureRuntimeDir(directory); err != nil {
		return "", nil, err
	}
	file, err := os.CreateTemp(directory, ".candidate-*.json")
	if err != nil {
		return "", nil, fmt.Errorf("create candidate Xray configuration: %w", err)
	}
	path := file.Name()
	cleanup := func() { _ = os.Remove(path) }
	fail := func(err error) (string, func(), error) {
		_ = file.Close()
		cleanup()
		return "", nil, err
	}
	if err := file.Chmod(0o600); err != nil {
		return fail(fmt.Errorf("secure candidate Xray configuration: %w", err))
	}
	if _, err := file.Write(data); err != nil {
		return fail(fmt.Errorf("write candidate Xray configuration: %w", err))
	}
	if err := file.Sync(); err != nil {
		return fail(fmt.Errorf("sync candidate Xray configuration: %w", err))
	}
	if err := file.Close(); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("close candidate Xray configuration: %w", err)
	}
	return path, cleanup, nil
}

func checkLoopbackPort(port int) error {
	address := fmt.Sprintf("%s:%d", loopbackAddress, port)
	tcpListener, err := net.Listen("tcp4", address)
	if err != nil {
		return fmt.Errorf("local proxy TCP port %s is unavailable: %w", address, err)
	}
	if err := tcpListener.Close(); err != nil {
		return fmt.Errorf("close TCP port check for %s: %w", address, err)
	}
	udpAddress := &net.UDPAddr{IP: net.ParseIP(loopbackAddress), Port: port}
	udpListener, err := net.ListenUDP("udp4", udpAddress)
	if err != nil {
		return fmt.Errorf("local proxy UDP port %s is unavailable: %w", address, err)
	}
	if err := udpListener.Close(); err != nil {
		return fmt.Errorf("close UDP port check for %s: %w", address, err)
	}
	return nil
}

func withoutProxyVariables(environment []string) []string {
	blocked := map[string]struct{}{
		"HTTP_PROXY": {}, "HTTPS_PROXY": {}, "ALL_PROXY": {},
		"http_proxy": {}, "https_proxy": {}, "all_proxy": {},
	}
	result := make([]string, 0, len(environment))
	for _, entry := range environment {
		key, _, found := strings.Cut(entry, "=")
		if found {
			if _, remove := blocked[key]; remove {
				continue
			}
		}
		result = append(result, entry)
	}
	return result
}

func waitWithSignals(command *exec.Cmd) error {
	signals := make(chan os.Signal, 2)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(signals)
	return waitWithSignalChannel(command, signals)
}

func waitSessionWithSignals(session *Session) error {
	signals := make(chan os.Signal, 2)
	signal.Notify(signals, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(signals)
	for {
		select {
		case received := <-signals:
			systemSignal, ok := received.(syscall.Signal)
			if !ok {
				continue
			}
			if err := session.Signal(systemSignal); err != nil {
				_ = session.Stop(time.Second)
				return fmt.Errorf("forward signal to Xray: %w", err)
			}
		case <-session.Done():
			return session.Wait()
		}
	}
}

func waitWithSignalChannel(command *exec.Cmd, signals <-chan os.Signal) error {
	done := make(chan error, 1)
	go func() {
		done <- command.Wait()
	}()
	for {
		select {
		case received := <-signals:
			systemSignal, ok := received.(syscall.Signal)
			if !ok {
				continue
			}
			if err := syscall.Kill(-command.Process.Pid, systemSignal); err != nil && !errors.Is(err, syscall.ESRCH) {
				_ = command.Process.Kill()
				<-done
				return fmt.Errorf("forward signal to Xray: %w", err)
			}
		case err := <-done:
			return processResult(err)
		}
	}
}

func processResult(err error) error {
	if err == nil {
		return nil
	}
	var exitError *exec.ExitError
	if !errors.As(err, &exitError) {
		return fmt.Errorf("wait for Xray: %w", err)
	}
	status, ok := exitError.Sys().(syscall.WaitStatus)
	if !ok {
		return &ProcessError{code: 1, err: err}
	}
	code := status.ExitStatus()
	if status.Signaled() {
		code = 128 + int(status.Signal())
	}
	if code < 1 || code > 255 {
		code = 1
	}
	return &ProcessError{code: code, err: err}
}

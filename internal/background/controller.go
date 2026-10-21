package background

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"

	"luch/internal/application"
	"luch/internal/runtimeguard"
	"luch/internal/storage"
	"luch/internal/tun"
	"luch/internal/xray"
)

const backgroundEntrypoint = "__background"

func BackgroundEntrypointMode(args []string) (application.RuntimeMode, bool) {
	if len(args) != 2 || args[0] != backgroundEntrypoint {
		return "", false
	}
	mode := application.RuntimeMode(args[1])
	return mode, mode.Valid()
}

type Controller struct {
	paths    storage.Paths
	service  *application.Service
	out      io.Writer
	errOut   io.Writer
	observer tunResidueObserver
	version  string
}

// SetVersion supplies the same build identity displayed by the CLI.
func (c *Controller) SetVersion(version string) { c.version = version }

type tunResidueObserver interface {
	Observe(context.Context, *tun.RecoveryEvidence) (tun.ResidueObservation, error)
}

func NewController(paths storage.Paths, service *application.Service, out, errOut io.Writer) *Controller {
	client := tun.NewClient()
	return &Controller{
		paths: paths, service: service, out: out, errOut: errOut,
		observer: tun.NewObserver(client),
	}
}

func (c *Controller) RunForeground() error {
	runtime := xray.NewRuntime(c.paths.RuntimeDir, c.paths.XrayConfig, c.out, c.errOut)
	return c.newManager(runtime, true, application.RuntimeModeNormal).serve(nil)
}

func (c *Controller) Start(mode application.RuntimeMode) (application.ActiveRuntime, error) {
	if !mode.Valid() {
		return application.ActiveRuntime{}, fmt.Errorf("unsupported runtime mode %q", mode)
	}
	active, err := c.Active()
	if err != nil {
		return application.ActiveRuntime{}, err
	}
	if active != nil {
		return application.ActiveRuntime{}, errors.New("Luch is already running")
	}
	if err := c.log().event("start_requested", "mode", string(mode)); err != nil {
		return application.ActiveRuntime{}, err
	}
	executable, err := os.Executable()
	if err != nil {
		return application.ActiveRuntime{}, fmt.Errorf("find current Luch executable: %w", err)
	}
	readyRead, readyWrite, err := os.Pipe()
	if err != nil {
		return application.ActiveRuntime{}, fmt.Errorf("create background readiness pipe: %w", err)
	}
	defer readyRead.Close()
	credentialRead, credentialWrite, err := os.Pipe()
	if err != nil {
		readyWrite.Close()
		return application.ActiveRuntime{}, err
	}
	defer credentialRead.Close()
	data, err := c.credentialBytes()
	if err == nil {
		_ = credentialWrite.SetWriteDeadline(time.Now().Add(3 * time.Second))
		_, err = credentialWrite.Write(data)
	}
	credentialWrite.Close()
	if err != nil {
		readyWrite.Close()
		return application.ActiveRuntime{}, err
	}
	nullInput, err := os.Open(os.DevNull)
	if err != nil {
		readyWrite.Close()
		return application.ActiveRuntime{}, fmt.Errorf("open detached input: %w", err)
	}
	logOutput, err := c.log().openAppend()
	if err != nil {
		readyWrite.Close()
		nullInput.Close()
		return application.ActiveRuntime{}, err
	}
	command := exec.Command(executable, backgroundEntrypoint, string(mode))
	command.Dir = "/"
	command.Stdin = nullInput
	command.Stdout = logOutput
	command.Stderr = logOutput
	command.ExtraFiles = []*os.File{readyWrite, credentialRead}
	command.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := command.Start(); err != nil {
		readyWrite.Close()
		nullInput.Close()
		logOutput.Close()
		return application.ActiveRuntime{}, fmt.Errorf("start background Luch: %w", err)
	}
	readyWrite.Close()
	nullInput.Close()
	logOutput.Close()
	if err := readyRead.SetReadDeadline(time.Now().Add(lifecycleBudget(mode) + controlTransportSlack)); err != nil {
		stopStartedCommand(command)
		return application.ActiveRuntime{}, fmt.Errorf("set background readiness deadline: %w", err)
	}
	var response controlResponse
	decoder := json.NewDecoder(io.LimitReader(readyRead, maxControlMessage))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&response); err != nil {
		stopStartedCommand(command)
		return application.ActiveRuntime{}, fmt.Errorf("wait for background Luch readiness: %w", err)
	}
	if response.Version != controlProtocolVersion {
		stopStartedCommand(command)
		return application.ActiveRuntime{}, fmt.Errorf("unsupported background readiness version %d", response.Version)
	}
	if !response.OK || response.Active == nil {
		_ = command.Wait()
		if response.Error == "" {
			response.Error = "background Luch did not report an active runtime"
		}
		return application.ActiveRuntime{}, errors.New(response.Error)
	}
	if err := command.Process.Release(); err != nil {
		return application.ActiveRuntime{}, fmt.Errorf("release background Luch process: %w", err)
	}
	return *response.Active, nil
}

func (c *Controller) Stop() error {
	active, err := c.Active()
	if err != nil {
		return err
	}
	if active == nil {
		return errors.New("Luch is not running")
	}
	version := controlProtocolVersion
	if active.LegacyRouting {
		version = active.LegacyVersion
	}
	_, err = c.client().callRequest(controlRequest{Version: version, Command: "stop"})
	if isNotRunning(err) {
		return errors.New("Luch is not running")
	}
	return err
}

func (c *Controller) Reload() (application.ActiveRuntime, error) {
	active, err := c.Active()
	if err != nil {
		return application.ActiveRuntime{}, err
	}
	if active != nil && active.LegacyRouting {
		return application.ActiveRuntime{}, errors.New("running Luch uses an older control protocol; explicitly stop it and start the new binary before reloading")
	}
	response, err := c.client().callRequest(controlRequest{Version: controlProtocolVersion, Command: "reload", Credential: c.credential()})
	if isNotRunning(err) {
		return application.ActiveRuntime{}, errors.New("Luch is not running")
	}
	if err != nil {
		return application.ActiveRuntime{}, err
	}
	if response.Active == nil {
		return application.ActiveRuntime{}, errors.New("running Luch returned no active runtime")
	}
	return *response.Active, nil
}

func (c *Controller) ApplySelection(expectedEndpointID string) (*application.ActiveRuntime, error) {
	active, err := c.Active()
	if err != nil {
		return nil, err
	}
	if active == nil {
		return nil, errors.New("Luch stopped before the selected server could be applied")
	}
	if active.LegacyRouting {
		return nil, errors.New("running Luch uses an older control protocol; explicitly stop it and start the new binary before applying")
	}
	target, err := c.service.RuntimeTargetExpected(expectedEndpointID, active.Mode)
	if err != nil {
		return nil, err
	}
	response, err := c.client().callRequest(controlRequest{Version: controlProtocolVersion, Command: "apply", ExpectedEndpointID: expectedEndpointID, ExpectedTarget: target.Fingerprint(), Credential: c.credential()})
	if isNotRunning(err) {
		return nil, errors.New("Luch stopped before the selected server could be applied")
	}
	return response.Active, err
}

func (c *Controller) AcquireRouteGuard() (application.CheckGuard, error) {
	if err := os.MkdirAll(c.paths.RuntimeDir, 0o700); err != nil {
		return nil, err
	}
	return runtimeguard.AcquireRoute(c.paths.RuntimeDir)
}

func (c *Controller) ApplyRoute(expectedTarget string) (*application.ActiveRuntime, error) {
	response, err := c.client().callRequest(controlRequest{Version: controlProtocolVersion, Command: "route", ExpectedTarget: expectedTarget, Credential: c.credential()})
	if isNotRunning(err) {
		return nil, errors.New("Luch stopped before route could be applied")
	}
	return response.Active, err
}

func (c *Controller) Active() (*application.ActiveRuntime, error) {
	return c.ActiveContext(context.Background())
}

func (c *Controller) ActiveContext(ctx context.Context) (*application.ActiveRuntime, error) {
	response, err := c.client().callRequestContext(ctx, controlRequest{Version: controlProtocolVersion, Command: "status"})
	if isNotRunning(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return response.Active, nil
}

func (c *Controller) StoppedTUNStatus() (application.StoppedTUNStatus, error) {
	result := application.StoppedTUNStatus{Kind: application.TUNResidueNone}
	record, err := storage.NewTUNRecoveryStore(c.paths.TUNRecoveryFile).Read()
	if err != nil {
		result.Kind = application.TUNResidueInspectionFailed
		return result, nil
	}
	var evidence *tun.RecoveryEvidence
	if record != nil {
		evidence = &tun.RecoveryEvidence{
			TransactionID: record.TransactionID, InterfaceIndex: record.InterfaceIndex,
			Families: tun.AddressFamilies{IPv4: record.IPv4, IPv6: record.IPv6},
		}
	}
	if c.observer == nil {
		result.Kind = application.TUNResidueInspectionFailed
		return result, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), statusOperationBudget)
	defer cancel()
	observed, err := c.observer.Observe(ctx, evidence)
	if err != nil {
		result.Kind = application.TUNResidueInspectionFailed
		return result, nil
	}
	result.RecordPresent = observed.RecordPresent
	result.InterfacePresent = observed.InterfacePresent
	result.IPv4Routes = observed.IPv4Routes
	result.IPv6Routes = observed.IPv6Routes
	switch observed.Kind {
	case tun.ResidueNone:
		result.Kind = application.TUNResidueNone
	case tun.ResidueStale:
		result.Kind = application.TUNResidueStaleRecord
	case tun.ResidueOwned:
		result.Kind = application.TUNResidueOwned
	case tun.ResidueSuspicious:
		result.Kind = application.TUNResidueSuspicious
	default:
		result.Kind = application.TUNResidueInspectionFailed
	}
	return result, nil
}

func (c *Controller) Logs() (string, error) {
	return c.log().tail()
}

// ServeBackground is called only by the hidden child entrypoint created by Start.
func (c *Controller) ServeBackground(ready io.Writer, mode application.RuntimeMode) error {
	if !mode.Valid() {
		return fmt.Errorf("unsupported background runtime mode %q", mode)
	}
	runtime := xray.NewRuntime(c.paths.RuntimeDir, c.paths.XrayConfig, nil, nil)
	notified := false
	notify := func(response controlResponse) {
		if ready == nil || notified {
			return
		}
		notified = true
		_ = json.NewEncoder(ready).Encode(response)
		if closer, ok := ready.(io.Closer); ok {
			_ = closer.Close()
		}
	}
	return c.newManager(runtime, false, mode).serve(notify)
}

func (c *Controller) newManager(runtime *xray.Runtime, foreground bool, mode application.RuntimeMode) *manager {
	return &manager{
		service: c.service, runtime: runtime, paths: c.paths,
		log: c.log(), output: c.out, foreground: foreground, mode: mode,
		version:          c.version,
		networkSnapshot:  readNetworkSnapshot,
		tunBackend:       tun.NewBackend(tun.NewClient()),
		recovery:         storageTUNRecovery{store: storage.NewTUNRecoveryStore(c.paths.TUNRecoveryFile)},
		verifyTUNTraffic: runtime.VerifyProxyHTTPS,
		resolveTUNServer: xray.ResolveTUNServer,
	}
}

type storageTUNRecovery struct {
	store *storage.TUNRecoveryStore
}

func (r storageTUNRecovery) Write(prepared tun.Prepared, plan tun.Plan) error {
	return r.store.Write(storage.TUNRecoveryRecord{
		TransactionID: prepared.TransactionID, InterfaceIndex: prepared.InterfaceIndex,
		IPv4: plan.Families.IPv4, IPv6: plan.Families.IPv6,
	})
}

func (r storageTUNRecovery) Remove() error {
	return r.store.Remove()
}

func (c *Controller) client() client {
	return client{socketPath: c.paths.ControlSocket}
}

func (c *Controller) log() *logFile {
	return newLogFile(c.paths.LogFile)
}

func stopStartedCommand(command *exec.Cmd) {
	_ = command.Process.Signal(syscall.SIGTERM)
	done := make(chan struct{})
	go func() {
		_ = command.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		_ = command.Process.Kill()
		<-done
	}
}

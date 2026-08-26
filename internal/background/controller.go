package background

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"

	"luch/internal/application"
	"luch/internal/storage"
	"luch/internal/xray"
)

const backgroundEntrypoint = "__background"

const backgroundReadinessTimeout = 20 * time.Second

func IsBackgroundEntrypoint(args []string) bool {
	return len(args) == 1 && args[0] == backgroundEntrypoint
}

type Controller struct {
	paths   storage.Paths
	service *application.Service
	out     io.Writer
	errOut  io.Writer
}

func NewController(paths storage.Paths, service *application.Service, out, errOut io.Writer) *Controller {
	return &Controller{paths: paths, service: service, out: out, errOut: errOut}
}

func (c *Controller) RunForeground() error {
	runtime := xray.NewRuntime(c.paths.RuntimeDir, c.paths.XrayConfig, c.out, c.errOut)
	return c.newManager(runtime, true).serve(nil)
}

func (c *Controller) Start() (application.ActiveRuntime, error) {
	active, err := c.Active()
	if err != nil {
		return application.ActiveRuntime{}, err
	}
	if active != nil {
		return application.ActiveRuntime{}, errors.New("Luch is already running")
	}
	if err := c.log().event("start_requested"); err != nil {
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
	command := exec.Command(executable, backgroundEntrypoint)
	command.Dir = "/"
	command.Stdin = nullInput
	command.Stdout = logOutput
	command.Stderr = logOutput
	command.ExtraFiles = []*os.File{readyWrite}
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
	if err := readyRead.SetReadDeadline(time.Now().Add(backgroundReadinessTimeout)); err != nil {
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
	_, err := c.client().call("stop")
	if isNotRunning(err) {
		return errors.New("Luch is not running")
	}
	return err
}

func (c *Controller) Reload() (application.ActiveRuntime, error) {
	response, err := c.client().call("reload")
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

func (c *Controller) Active() (*application.ActiveRuntime, error) {
	response, err := c.client().call("status")
	if isNotRunning(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return response.Active, nil
}

func (c *Controller) Logs() (string, error) {
	return c.log().tail()
}

// ServeBackground is called only by the hidden child entrypoint created by Start.
func (c *Controller) ServeBackground(ready io.Writer) error {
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
	return c.newManager(runtime, false).serve(notify)
}

func (c *Controller) newManager(runtime *xray.Runtime, foreground bool) *manager {
	return &manager{
		service: c.service, runtime: runtime, paths: c.paths,
		log: c.log(), output: c.out, foreground: foreground,
	}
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

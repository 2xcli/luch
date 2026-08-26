package background

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"luch/internal/application"
	"luch/internal/storage"
	"luch/internal/xray"
)

const (
	proxyReadyTimeout = 5 * time.Second
	proxyStopTimeout  = 5 * time.Second
)

type manager struct {
	service    *application.Service
	runtime    *xray.Runtime
	paths      storage.Paths
	log        *logFile
	output     io.Writer
	foreground bool
}

type acceptResult struct {
	connection net.Conn
	err        error
}

func (m *manager) serve(notify func(controlResponse)) (returnErr error) {
	signals := make(chan os.Signal, 2)
	signal.Notify(signals, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(signals)

	notified := false
	defer func() {
		if notify != nil && !notified {
			message := "background runtime stopped before readiness"
			if returnErr != nil {
				message = returnErr.Error()
			}
			notify(controlResponse{Version: controlProtocolVersion, Error: message})
		}
	}()

	lease, err := m.runtime.Acquire()
	if err != nil {
		return err
	}
	defer lease.Close()

	listener, err := listenControl(m.paths.ControlSocket)
	if err != nil {
		return err
	}
	defer func() {
		_ = listener.Close()
		_ = removeOwnedSocket(m.paths.ControlSocket)
	}()

	if err := m.log.event("manager_starting"); err != nil {
		return err
	}
	target, err := m.service.RuntimeTarget()
	if err != nil {
		_ = m.log.event("manager_start_failed", "error", err.Error())
		return err
	}
	if m.foreground {
		if _, err := fmt.Fprintf(m.output, "Selected [%s] %s.\nStarting Xray on 127.0.0.1:%d.\n",
			target.Selection.Source, target.Selection.Name, target.Settings.Port); err != nil {
			return fmt.Errorf("write foreground startup message: %w", err)
		}
	}
	session, err := m.startTarget(lease, target, signals, false)
	if err != nil {
		_ = m.log.event("manager_start_failed", "error", err.Error())
		return err
	}
	defer func() {
		if session != nil {
			_ = session.Stop(proxyStopTimeout)
		}
	}()
	active := activeRuntime(target)
	if err := m.log.event("manager_started", "source", active.Source, "server", active.Server, "port", fmt.Sprint(active.Port)); err != nil {
		return err
	}
	if notify != nil {
		notify(controlResponse{Version: controlProtocolVersion, OK: true, Active: &active})
		notified = true
	}

	accepts := make(chan acceptResult, 1)
	go acceptConnections(listener, accepts)
	for {
		var sessionDone <-chan struct{}
		if session != nil {
			sessionDone = session.Done()
		}
		select {
		case result := <-accepts:
			if result.err != nil {
				return fmt.Errorf("accept runtime control connection: %w", result.err)
			}
			request, requestErr := readControlRequest(result.connection)
			if requestErr != nil {
				_ = writeControlResponse(result.connection, controlResponse{Version: controlProtocolVersion, Error: requestErr.Error()})
				_ = result.connection.Close()
				continue
			}
			switch request.Command {
			case "status":
				_ = writeControlResponse(result.connection, controlResponse{Version: controlProtocolVersion, OK: true, Active: &active})
			case "reload":
				newSession, newTarget, newActive, reloadErr, fatal := m.reload(lease, session, target, active)
				session, target, active = newSession, newTarget, newActive
				if reloadErr != nil {
					_ = writeControlResponse(result.connection, controlResponse{Version: controlProtocolVersion, Error: reloadErr.Error(), Active: &active})
				} else {
					_ = writeControlResponse(result.connection, controlResponse{Version: controlProtocolVersion, OK: true, Active: &active})
				}
				_ = result.connection.Close()
				if fatal {
					return reloadErr
				}
				continue
			case "stop":
				stopErr := session.Stop(proxyStopTimeout)
				session = nil
				if stopErr != nil {
					_ = writeControlResponse(result.connection, controlResponse{Version: controlProtocolVersion, Error: stopErr.Error()})
					_ = result.connection.Close()
					return stopErr
				}
				_ = m.log.event("manager_stopped", "reason", "control")
				_ = writeControlResponse(result.connection, controlResponse{Version: controlProtocolVersion, OK: true})
				_ = result.connection.Close()
				return nil
			default:
				_ = writeControlResponse(result.connection, controlResponse{Version: controlProtocolVersion, Error: "unknown runtime control command"})
			}
			_ = result.connection.Close()
		case received := <-signals:
			systemSignal, ok := received.(syscall.Signal)
			if !ok {
				continue
			}
			_ = m.log.event("manager_stopping", "reason", systemSignal.String())
			if err := session.Signal(systemSignal); err != nil {
				_ = session.Stop(time.Second)
				return err
			}
			return session.Wait()
		case <-sessionDone:
			result := session.Wait()
			session = nil
			if result != nil {
				_ = m.log.event("xray_exited", "error", result.Error())
			} else {
				_ = m.log.event("xray_exited", "status", "0")
			}
			return result
		}
	}
}

func (m *manager) startTarget(
	lease *xray.Lease,
	target application.RuntimeTarget,
	signals <-chan os.Signal,
	validated bool,
) (*xray.Session, error) {
	var (
		session *xray.Session
		err     error
	)
	if validated {
		session, err = lease.StartValidated(target.Endpoint, target.Settings.Port, target.Settings.XrayPath)
	} else {
		session, err = lease.Start(target.Endpoint, target.Settings.Port, target.Settings.XrayPath, !m.foreground)
	}
	if err != nil {
		return nil, err
	}
	if err := waitProxyReady(session, target.Settings.Port, signals); err != nil {
		_ = session.Stop(time.Second)
		return nil, err
	}
	return session, nil
}

func (m *manager) reload(
	lease *xray.Lease,
	currentSession *xray.Session,
	currentTarget application.RuntimeTarget,
	currentActive application.ActiveRuntime,
) (*xray.Session, application.RuntimeTarget, application.ActiveRuntime, error, bool) {
	candidate, err := m.service.RuntimeTarget()
	if err != nil {
		_ = m.log.event("reload_rejected", "error", err.Error())
		return currentSession, currentTarget, currentActive, err, false
	}
	if targetsEqual(candidate, currentTarget) {
		_ = m.log.event("reload_unchanged")
		return currentSession, currentTarget, currentActive, nil, false
	}
	if err := lease.ValidateCandidate(
		candidate.Endpoint,
		candidate.Settings.Port,
		candidate.Settings.XrayPath,
		currentTarget.Settings.Port,
	); err != nil {
		_ = m.log.event("reload_rejected", "error", err.Error())
		return currentSession, currentTarget, currentActive, err, false
	}
	if err := currentSession.Stop(proxyStopTimeout); err != nil {
		_ = m.log.event("reload_stop_failed", "error", err.Error())
		return currentSession, currentTarget, currentActive, err, false
	}
	newSession, startErr := m.startTarget(lease, candidate, nil, true)
	if startErr == nil {
		newActive := activeRuntime(candidate)
		_ = m.log.event("reload_applied", "source", newActive.Source, "server", newActive.Server, "port", fmt.Sprint(newActive.Port))
		return newSession, candidate, newActive, nil, false
	}
	rollbackSession, rollbackErr := m.startTarget(lease, currentTarget, nil, true)
	if rollbackErr == nil {
		_ = m.log.event("reload_rolled_back", "error", startErr.Error())
		return rollbackSession, currentTarget, currentActive,
			fmt.Errorf("reload failed; previous runtime restored: %w", startErr), false
	}
	combined := fmt.Errorf("reload failed and previous runtime could not be restored: %v; rollback: %w", startErr, rollbackErr)
	_ = m.log.event("reload_rollback_failed", "error", combined.Error())
	return nil, currentTarget, currentActive, combined, true
}

func targetsEqual(left, right application.RuntimeTarget) bool {
	return left.Selection.Source == right.Selection.Source &&
		left.Selection.EndpointID == right.Selection.EndpointID &&
		left.Endpoint.Link == right.Endpoint.Link &&
		left.Settings.Port == right.Settings.Port &&
		left.Settings.XrayPath == right.Settings.XrayPath
}

func activeRuntime(target application.RuntimeTarget) application.ActiveRuntime {
	return application.ActiveRuntime{
		Source:     target.Selection.Source,
		Server:     target.Selection.Name,
		EndpointID: target.Selection.EndpointID,
		Port:       target.Settings.Port,
		XrayPath:   target.Settings.XrayPath,
		StartedAt:  time.Now().UTC(),
	}
}

func waitProxyReady(session *xray.Session, port int, signals <-chan os.Signal) error {
	deadline := time.Now().Add(proxyReadyTimeout)
	address := fmt.Sprintf("127.0.0.1:%d", port)
	for time.Now().Before(deadline) {
		select {
		case received := <-signals:
			systemSignal, ok := received.(syscall.Signal)
			if !ok {
				continue
			}
			if err := session.Signal(systemSignal); err != nil {
				return err
			}
			return session.Wait()
		case <-session.Done():
			if err := session.Wait(); err != nil {
				return err
			}
			return errors.New("Xray exited before the local proxy became ready")
		default:
		}
		connection, err := net.DialTimeout("tcp4", address, 100*time.Millisecond)
		if err == nil {
			_ = connection.Close()
			return nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	return fmt.Errorf("Xray did not open local proxy %s within %s", address, proxyReadyTimeout)
}

func listenControl(path string) (net.Listener, error) {
	if path == "" || !filepath.IsAbs(path) {
		return nil, errors.New("control socket path must be absolute")
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || info.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("control socket path is not a socket")
		}
		if err := os.Remove(path); err != nil {
			return nil, fmt.Errorf("remove stale control socket: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("inspect control socket: %w", err)
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("listen on control socket: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		listener.Close()
		_ = os.Remove(path)
		return nil, fmt.Errorf("secure control socket: %w", err)
	}
	return listener, nil
}

func removeOwnedSocket(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSocket == 0 || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("refuse to remove non-socket control path")
	}
	return os.Remove(path)
}

func acceptConnections(listener net.Listener, results chan<- acceptResult) {
	for {
		connection, err := listener.Accept()
		results <- acceptResult{connection: connection, err: err}
		if err != nil {
			return
		}
	}
}

func readControlRequest(connection net.Conn) (controlRequest, error) {
	if err := connection.SetDeadline(time.Now().Add(controlTimeout)); err != nil {
		return controlRequest{}, fmt.Errorf("set control deadline: %w", err)
	}
	decoder := json.NewDecoder(io.LimitReader(connection, maxControlMessage))
	decoder.DisallowUnknownFields()
	var request controlRequest
	if err := decoder.Decode(&request); err != nil {
		return controlRequest{}, fmt.Errorf("decode control request: %w", err)
	}
	if request.Version != controlProtocolVersion {
		return controlRequest{}, fmt.Errorf("unsupported control protocol version %d", request.Version)
	}
	return request, nil
}

func writeControlResponse(connection net.Conn, response controlResponse) error {
	if err := json.NewEncoder(connection).Encode(response); err != nil {
		return fmt.Errorf("write control response: %w", err)
	}
	return nil
}

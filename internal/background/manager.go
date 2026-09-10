package background

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"luch/internal/application"
	"luch/internal/domain"
	"luch/internal/runtimeguard"
	"luch/internal/storage"
	"luch/internal/tun"
	"luch/internal/xray"
)

const (
	proxyReadyTimeout          = 5 * time.Second
	proxyStopTimeout           = 5 * time.Second
	tunServerResolutionTimeout = 5 * time.Second
)

type manager struct {
	service          *application.Service
	runtime          *xray.Runtime
	paths            storage.Paths
	log              *logFile
	output           io.Writer
	foreground       bool
	mode             application.RuntimeMode
	tunBackend       tunTransactionBackend
	recovery         tunRecoveryRecorder
	verifyTUNTraffic func(context.Context, string, string) error
	resolveTUNServer func(context.Context, domain.Endpoint, xray.TUNIPFamilies) (*xray.TUNServerResolution, error)
}

type acceptResult struct {
	connection net.Conn
	err        error
}

func (m *manager) serve(notify func(controlResponse)) (returnErr error) {
	notified := false
	notifyOnce := func(response controlResponse) {
		if notify == nil || notified {
			return
		}
		notified = true
		notify(response)
	}
	defer func() {
		if notify != nil && !notified {
			message := "background runtime stopped before readiness"
			if returnErr != nil {
				message = returnErr.Error()
			}
			notifyOnce(controlResponse{Version: controlProtocolVersion, Error: message})
		}
	}()

	mode := m.runtimeMode()
	signals := make(chan os.Signal, 2)
	signal.Notify(signals, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(signals)

	lease, err := m.runtime.Acquire()
	if err != nil {
		return err
	}
	defer lease.Close()
	defer lease.CloseTransports()
	defer m.service.RetainSSHSecret("")
	if mode == application.RuntimeModeTUN {
		guard, err := runtimeguard.AcquireTUN(m.paths.RuntimeDir)
		if err != nil {
			return err
		}
		defer guard.Close()
	}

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
	if mode == application.RuntimeModeTUN {
		if err := target.ValidateTUN(); err != nil {
			return err
		}
	}
	if m.foreground && target.Settings.Route.Effective() != domain.RouteProxy {
		if _, err := fmt.Fprintf(m.output, "Route: %s.\nStarting Xray on 127.0.0.1:%d.\n", target.Settings.Route, target.Settings.Port); err != nil {
			return err
		}
	} else if m.foreground {
		if _, err := fmt.Fprintf(m.output, "Selected [%s] %s.\nStarting Xray on 127.0.0.1:%d.\n",
			target.Selection.Source, target.Selection.Name, target.Settings.Port); err != nil {
			return fmt.Errorf("write foreground startup message: %w", err)
		}
	}
	if mode == application.RuntimeModeTUN {
		return m.serveTUN(lease, target, signals, listener, notifyOnce)
	}
	startCtx, cancelStart := operationContext("start", mode)
	session, err := m.startTarget(startCtx, lease, target, signals, false)
	cancelStart()
	if err != nil {
		_ = m.log.event("manager_start_failed", "error", err.Error())
		return err
	}
	defer func() {
		if session != nil {
			ctx, cancel := operationContext("stop", mode)
			_ = session.StopContext(ctx, proxyStopTimeout)
			cancel()
		}
	}()
	active := activeRuntime(target, mode)
	if err := m.log.event("manager_started", "source", active.Source, "server", active.Server, "port", fmt.Sprint(active.Port)); err != nil {
		return err
	}
	notifyOnce(controlResponse{Version: controlProtocolVersion, OK: true, Active: &active})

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
			if err := result.connection.SetDeadline(time.Now().Add(requestBudget(request.Command, mode) + controlTransportSlack)); err != nil {
				_ = result.connection.Close()
				continue
			}
			switch request.Command {
			case "status":
				active.SSHState, active.SSHError = lease.SSHStatus(target.Endpoint)
				_ = writeControlResponse(result.connection, controlResponse{Version: controlProtocolVersion, OK: true, Active: &active})
			case "reload", "apply", "route":
				restoreCredential, credentialErr := m.acceptCredential(request.Credential)
				if credentialErr != nil {
					_ = writeControlResponse(result.connection, controlResponse{Version: controlProtocolVersion, Error: credentialErr.Error(), Active: &active})
					result.connection.Close()
					continue
				}
				ctx, cancel := operationContext(request.Command, mode)
				newSession, newTarget, newActive, reloadErr, fatal := m.reload(
					ctx, lease, session, target, active, request.ExpectedEndpointID, request.ExpectedTarget,
				)
				cancel()
				session, target, active = newSession, newTarget, newActive
				if reloadErr != nil {
					restoreCredential()
					response := controlResponse{Version: controlProtocolVersion, Error: reloadErr.Error(), Active: &active}
					if fatal {
						response.Active = nil
					}
					_ = writeControlResponse(result.connection, response)
				} else {
					_ = writeControlResponse(result.connection, controlResponse{Version: controlProtocolVersion, OK: true, Active: &active})
				}
				_ = result.connection.Close()
				if fatal {
					return reloadErr
				}
				continue
			case "stop":
				ctx, cancel := operationContext("stop", mode)
				stopErr := session.StopContext(ctx, proxyStopTimeout)
				lease.CloseTransports()
				cancel()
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

func (m *manager) serveTUN(
	lease *xray.Lease,
	target application.RuntimeTarget,
	signals <-chan os.Signal,
	listener net.Listener,
	notify func(controlResponse),
) (returnErr error) {
	if m.tunBackend == nil {
		return errors.New("TUN backend is unavailable")
	}
	startCtx, cancelStart := operationContext("start", application.RuntimeModeTUN)
	transaction, session, err := m.startTUNTarget(startCtx, lease, target, signals)
	cancelStart()
	if err != nil {
		_ = m.log.event("tun_start_failed", "error", err.Error())
		return err
	}
	stopped := false
	defer func() {
		if stopped {
			return
		}
		ctx, cancel := operationContext("stop", application.RuntimeModeTUN)
		cleanupErr := transaction.Stop(ctx, proxyStopTimeout)
		cancel()
		returnErr = errors.Join(returnErr, cleanupErr)
	}()
	active := activeTUNRuntime(target, transaction.plan)
	if err := m.log.event(
		"manager_started", "mode", "tun", "source", active.Source,
		"server", active.Server, "port", fmt.Sprint(active.Port),
	); err != nil {
		return err
	}
	notify(controlResponse{Version: controlProtocolVersion, OK: true, Active: &active})

	accepts := make(chan acceptResult, 1)
	go acceptConnections(listener, accepts)
	for {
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
			if err := result.connection.SetDeadline(time.Now().Add(requestBudget(request.Command, application.RuntimeModeTUN) + controlTransportSlack)); err != nil {
				_ = result.connection.Close()
				continue
			}
			switch request.Command {
			case "status":
				ctx, cancel := operationContext("status", application.RuntimeModeTUN)
				status := m.refreshTUNStatus(ctx, transaction, active)
				cancel()
				_ = writeControlResponse(result.connection, controlResponse{Version: controlProtocolVersion, OK: true, Active: &status})
			case "reload", "apply":
				ctx, cancel := operationContext(request.Command, application.RuntimeModeTUN)
				newTransaction, newSession, newTarget, newActive, reloadErr, fatal := m.reloadTUN(
					ctx, lease, transaction, session, target, active, request.ExpectedEndpointID, request.ExpectedTarget,
				)
				cancel()
				transaction, session, target, active = newTransaction, newSession, newTarget, newActive
				if reloadErr != nil {
					response := controlResponse{Version: controlProtocolVersion, Error: reloadErr.Error(), Active: &active}
					if fatal {
						response.Active = nil
					}
					_ = writeControlResponse(result.connection, response)
				} else {
					_ = writeControlResponse(result.connection, controlResponse{Version: controlProtocolVersion, OK: true, Active: &active})
				}
				_ = result.connection.Close()
				if fatal {
					return reloadErr
				}
				continue
			case "stop":
				ctx, cancel := operationContext("stop", application.RuntimeModeTUN)
				stopErr := transaction.Stop(ctx, proxyStopTimeout)
				cancel()
				stopped = true
				if stopErr != nil {
					_ = writeControlResponse(result.connection, controlResponse{Version: controlProtocolVersion, Error: stopErr.Error()})
					_ = result.connection.Close()
					return stopErr
				}
				_ = m.log.event("manager_stopped", "reason", "control", "mode", "tun")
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
			_ = m.log.event("manager_stopping", "reason", systemSignal.String(), "mode", "tun")
			ctx, cancel := operationContext("stop", application.RuntimeModeTUN)
			stopErr := transaction.Stop(ctx, proxyStopTimeout)
			cancel()
			stopped = true
			return stopErr
		case <-session.Done():
			processErr := session.Wait()
			ctx, cancel := operationContext("stop", application.RuntimeModeTUN)
			cleanupErr := transaction.Stop(ctx, proxyStopTimeout)
			cancel()
			stopped = true
			if processErr != nil {
				_ = m.log.event("xray_exited", "error", processErr.Error(), "mode", "tun")
			} else {
				_ = m.log.event("xray_exited", "status", "0", "mode", "tun")
			}
			return errors.Join(processErr, cleanupErr)
		}
	}
}

func (m *manager) startTUNTarget(
	ctx context.Context,
	lease *xray.Lease,
	target application.RuntimeTarget,
	signals <-chan os.Signal,
) (*tunTransaction, *xray.Session, error) {
	if err := target.ValidateTUN(); err != nil {
		return nil, nil, err
	}
	var session *xray.Session
	var renderOptions xray.TUNRenderOptions
	transaction, err := startTUNTransaction(
		ctx,
		m.tunBackend,
		m.recovery,
		func(plan tun.Plan) error {
			var validateErr error
			renderOptions, validateErr = m.validateTUNPlan(ctx, lease, target, plan, 0)
			return validateErr
		},
		func(prepared *tun.Prepared, plan tun.Plan) (tunManagedCore, error) {
			descriptor := prepared.Descriptor
			prepared.Descriptor = nil
			var startErr error
			session, startErr = lease.StartTUNContext(
				ctx,
				target.Endpoint,
				target.Settings.Port,
				target.Settings.XrayPath,
				renderOptions,
				descriptor,
			)
			return session, startErr
		},
		func(tunManagedCore) error {
			return waitProxyReady(ctx, session, target.Settings.Port, signals)
		},
	)
	if err != nil {
		return nil, nil, err
	}
	if m.verifyTUNTraffic == nil {
		err = errors.New("TUN traffic verifier is unavailable")
	} else {
		proxyAddress := net.JoinHostPort("127.0.0.1", strconv.Itoa(target.Settings.Port))
		err = m.verifyTUNTraffic(ctx, proxyAddress, target.Settings.CheckURL)
	}
	if err == nil {
		_ = m.log.event("tun_traffic_ready")
		return transaction, session, nil
	}
	cleanupCtx, cancelCleanup := operationContext("stop", application.RuntimeModeTUN)
	cleanupErr := transaction.Stop(cleanupCtx, proxyStopTimeout)
	cancelCleanup()
	readinessErr := fmt.Errorf("verify active TUN traffic: %w", err)
	if cleanupErr != nil {
		return nil, nil, errors.Join(
			readinessErr,
			fmt.Errorf("rollback failed TUN traffic readiness: %w", cleanupErr),
		)
	}
	return nil, nil, readinessErr
}

func (m *manager) validateTUNPlan(
	ctx context.Context,
	lease *xray.Lease,
	target application.RuntimeTarget,
	plan tun.Plan,
	activePort int,
) (xray.TUNRenderOptions, error) {
	options := xray.TUNRenderOptions{
		InterfaceName: tun.InterfaceName, MTU: tun.InterfaceMTU,
		PhysicalInterface: plan.PhysicalInterface,
	}
	if m.resolveTUNServer == nil {
		return xray.TUNRenderOptions{}, errors.New("TUN server resolver is unavailable")
	}
	resolveCtx, cancel := context.WithTimeout(ctx, tunServerResolutionTimeout)
	resolution, err := m.resolveTUNServer(
		resolveCtx,
		target.Endpoint,
		xray.TUNIPFamilies{IPv4: plan.Families.IPv4, IPv6: plan.Families.IPv6},
	)
	cancel()
	if err != nil {
		return xray.TUNRenderOptions{}, fmt.Errorf("resolve selected TUN server before route activation: %w", err)
	}
	options.ServerResolution = resolution
	if err := lease.ValidateTUNCandidateContext(
		ctx,
		target.Endpoint,
		target.Settings.Port,
		target.Settings.XrayPath,
		options,
		activePort,
	); err != nil {
		return xray.TUNRenderOptions{}, err
	}
	return options, nil
}

func (m *manager) reloadTUN(
	ctx context.Context,
	lease *xray.Lease,
	currentTransaction *tunTransaction,
	currentSession *xray.Session,
	currentTarget application.RuntimeTarget,
	currentActive application.ActiveRuntime,
	expectedEndpointID string,
	expectedTargets ...string,
) (*tunTransaction, *xray.Session, application.RuntimeTarget, application.ActiveRuntime, error, bool) {
	candidate, err := m.runtimeTarget(ctx, expectedEndpointID, expectedTargets...)
	if err != nil {
		_ = m.log.event("reload_rejected", "mode", "tun", "error", err.Error())
		return currentTransaction, currentSession, currentTarget, currentActive, err, false
	}
	if targetsEqual(candidate, currentTarget) {
		_ = m.log.event("reload_unchanged", "mode", "tun")
		return currentTransaction, currentSession, currentTarget, currentActive, nil, false
	}
	candidatePlan, err := m.tunBackend.Preflight(ctx)
	if err == nil {
		err = candidatePlan.Families.Validate()
	}
	if err == nil {
		_, err = m.validateTUNPlan(ctx, lease, candidate, candidatePlan, currentTarget.Settings.Port)
	}
	if err != nil {
		_ = m.log.event("reload_rejected", "mode", "tun", "error", err.Error())
		return currentTransaction, currentSession, currentTarget, currentActive, err, false
	}
	if err := currentTransaction.Stop(ctx, proxyStopTimeout); err != nil {
		_ = m.log.event("reload_stop_failed", "mode", "tun", "error", err.Error())
		failed := currentActive
		failed.Health = application.RuntimeHealthCleanupRequired
		return currentTransaction, currentSession, currentTarget, failed, err, true
	}
	newTransaction, newSession, startErr := m.startTUNTarget(ctx, lease, candidate, nil)
	if startErr == nil {
		newActive := activeTUNRuntime(candidate, newTransaction.plan)
		_ = m.log.event(
			"reload_applied", "mode", "tun", "source", newActive.Source,
			"server", newActive.Server, "port", fmt.Sprint(newActive.Port),
		)
		return newTransaction, newSession, candidate, newActive, nil, false
	}
	rollbackTransaction, rollbackSession, rollbackErr := m.startTUNTarget(ctx, lease, currentTarget, nil)
	if rollbackErr == nil {
		rollbackActive := activeTUNRuntime(currentTarget, rollbackTransaction.plan)
		_ = m.log.event("reload_rolled_back", "mode", "tun", "error", startErr.Error())
		return rollbackTransaction, rollbackSession, currentTarget, rollbackActive,
			fmt.Errorf("reload failed; previous TUN runtime restored: %w", startErr), false
	}
	combined := fmt.Errorf(
		"TUN reload failed and previous runtime could not be restored: %v; rollback: %w",
		startErr, rollbackErr,
	)
	_ = m.log.event("reload_rollback_failed", "mode", "tun", "error", combined.Error())
	failed := currentActive
	failed.Health = application.RuntimeHealthCleanupRequired
	return currentTransaction, currentSession, currentTarget, failed, combined, true
}

func (m *manager) refreshTUNStatus(
	ctx context.Context,
	transaction *tunTransaction,
	active application.ActiveRuntime,
) application.ActiveRuntime {
	result := activeTUNRuntimeFromPlan(active, transaction.plan)
	state, err := transaction.backend.Inspect(ctx, transaction.prepared, transaction.plan)
	if err != nil || verifyReadyTUNState(transaction.plan, state) != nil {
		result.Health = application.RuntimeHealthCleanupRequired
		markTUNRoutingFailed(&result, transaction.plan.Families)
		return result
	}
	currentPlan, err := m.tunBackend.Preflight(ctx)
	if err != nil {
		result.Health = application.RuntimeHealthDegraded
		markTUNRoutingFailed(&result, transaction.plan.Families)
		return result
	}
	if currentPlan.PhysicalIndex != transaction.plan.PhysicalIndex ||
		currentPlan.PhysicalInterface != transaction.plan.PhysicalInterface {
		result.Health = application.RuntimeHealthDegraded
		markTUNRoutingFailed(&result, transaction.plan.Families)
		return result
	}
	if currentPlan.Families != transaction.plan.Families {
		result.Health = application.RuntimeHealthDegraded
		if currentPlan.Families.IPv4 != transaction.plan.Families.IPv4 {
			result.IPv4Routing = application.RoutingFailed
		}
		if currentPlan.Families.IPv6 != transaction.plan.Families.IPv6 {
			result.IPv6Routing = application.RoutingFailed
		}
	}
	return result
}

func activeTUNRuntimeFromPlan(active application.ActiveRuntime, plan tun.Plan) application.ActiveRuntime {
	active.Health = application.RuntimeHealthReady
	active.TUNInterface = tun.InterfaceName
	active.DNSPolicy = application.DNSPolicyUnchangedSystem
	active.IPv4Routing = application.RoutingUnavailable
	if plan.Families.IPv4 {
		active.IPv4Routing = application.RoutingReady
	}
	active.IPv6Routing = application.RoutingUnavailable
	if plan.Families.IPv6 {
		active.IPv6Routing = application.RoutingReady
	}
	return active
}

func markTUNRoutingFailed(active *application.ActiveRuntime, families tun.AddressFamilies) {
	if families.IPv4 {
		active.IPv4Routing = application.RoutingFailed
	}
	if families.IPv6 {
		active.IPv6Routing = application.RoutingFailed
	}
}

func (m *manager) startTarget(
	ctx context.Context,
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
		session, err = lease.StartTargetContext(ctx, target, true, false)
	} else {
		session, err = lease.StartTargetContext(ctx, target, !m.foreground, true)
	}
	if err != nil {
		return nil, err
	}
	if err := waitProxyReady(ctx, session, target.Settings.Port, signals); err != nil {
		_ = session.StopContext(ctx, time.Second)
		return nil, err
	}
	return session, nil
}

func (m *manager) reload(
	ctx context.Context,
	lease *xray.Lease,
	currentSession *xray.Session,
	currentTarget application.RuntimeTarget,
	currentActive application.ActiveRuntime,
	expectedEndpointID string,
	expectedTargets ...string,
) (outSession *xray.Session, outTarget application.RuntimeTarget, outActive application.ActiveRuntime, outErr error, fatal bool) {
	defer func() {
		lease.KeepEndpoint(outTarget.Endpoint)
		if outErr == nil {
			m.service.RetainSSHSecret(outTarget.Endpoint.ID)
		}
	}()
	candidate, err := m.runtimeTarget(ctx, expectedEndpointID, expectedTargets...)
	if err != nil {
		_ = m.log.event("reload_rejected", "error", err.Error())
		return currentSession, currentTarget, currentActive, err, false
	}
	if targetsEqual(candidate, currentTarget) {
		_ = m.log.event("reload_unchanged")
		if expectedEndpointID == "" && (len(expectedTargets) == 0 || expectedTargets[0] == "") {
			if err := lease.RetryBlockedSSH(candidate.Endpoint); err != nil {
				return currentSession, currentTarget, currentActive, err, false
			}
		}
		updated := activeRuntime(candidate, m.runtimeMode())
		updated.StartedAt = currentActive.StartedAt
		return currentSession, candidate, updated, nil, false
	}
	if err := lease.ValidateTargetContext(ctx, candidate, currentTarget.Settings.Port); err != nil {
		_ = m.log.event("reload_rejected", "error", err.Error())
		return currentSession, currentTarget, currentActive, err, false
	}
	if err := currentSession.StopContext(ctx, proxyStopTimeout); err != nil {
		_ = m.log.event("reload_stop_failed", "error", err.Error())
		return currentSession, currentTarget, currentActive, err, false
	}
	newSession, startErr := m.startTarget(ctx, lease, candidate, nil, true)
	if startErr == nil {
		newActive := activeRuntime(candidate, m.runtimeMode())
		_ = m.log.event("reload_applied", "source", newActive.Source, "server", newActive.Server, "port", fmt.Sprint(newActive.Port))
		return newSession, candidate, newActive, nil, false
	}
	rollbackSession, rollbackErr := m.startTarget(ctx, lease, currentTarget, nil, true)
	if rollbackErr == nil {
		_ = m.log.event("reload_rolled_back", "error", startErr.Error())
		return rollbackSession, currentTarget, currentActive,
			fmt.Errorf("reload failed; previous runtime restored: %w", startErr), false
	}
	combined := fmt.Errorf("reload failed and previous runtime could not be restored: %v; rollback: %w", startErr, rollbackErr)
	_ = m.log.event("reload_rollback_failed", "error", combined.Error())
	return nil, currentTarget, currentActive, combined, true
}

func (m *manager) runtimeTarget(ctx context.Context, expectedEndpointID string, expectedTargets ...string) (application.RuntimeTarget, error) {
	target, err := m.service.RuntimeTargetContext(ctx)
	if err != nil {
		return application.RuntimeTarget{}, err
	}
	if expectedEndpointID != "" && target.Selection.EndpointID != expectedEndpointID {
		return application.RuntimeTarget{}, errors.New("selected server changed before runtime apply; retry luch use")
	}
	if len(expectedTargets) > 0 && expectedTargets[0] != "" && target.Fingerprint() != expectedTargets[0] {
		return application.RuntimeTarget{}, errors.New("saved runtime target changed before apply; retry command")
	}
	if m.runtimeMode() == application.RuntimeModeTUN {
		if err := target.ValidateTUN(); err != nil {
			return application.RuntimeTarget{}, err
		}
	}
	return target, nil
}

func targetsEqual(left, right application.RuntimeTarget) bool { return left.EqualEffective(right) }

func activeRuntime(target application.RuntimeTarget, mode application.RuntimeMode) application.ActiveRuntime {
	active := application.ActiveRuntime{
		Route:      target.Settings.GlobalMode(),
		Profile:    target.Settings.Profile,
		Source:     target.Selection.Source,
		Server:     target.Selection.Name,
		EndpointID: target.Selection.EndpointID,
		Port:       target.Settings.Port,
		XrayPath:   target.Settings.XrayPath,
		StartedAt:  time.Now().UTC(),
		Mode:       mode,
		Health:     application.RuntimeHealthReady,
	}
	if target.Endpoint.Protocol == domain.ProtocolSSH {
		active.SSHState = "idle"
	}
	if target.Settings.PolicyEnabled() {
		active.RuleCount = len(target.Settings.Policy.Rules)
		active.DefaultRoute = target.Settings.Policy.Default
		active.PolicyFingerprint = target.Settings.Policy.Fingerprint()
	}
	if target.Endpoint.SSH != nil && (target.Endpoint.SSH.Secret.Password != "" || target.Endpoint.SSH.Secret.Passphrase != "") {
		active.CredentialEndpointID = target.Endpoint.ID
	}
	if !target.Settings.NeedsProxy() {
		active.Source, active.Server, active.EndpointID = "", "", ""
	}
	return active
}

func activeTUNRuntime(target application.RuntimeTarget, plan tun.Plan) application.ActiveRuntime {
	return activeTUNRuntimeFromPlan(activeRuntime(target, application.RuntimeModeTUN), plan)
}

func (m *manager) runtimeMode() application.RuntimeMode {
	if m.mode.Valid() {
		return m.mode
	}
	return application.RuntimeModeNormal
}

func waitProxyReady(ctx context.Context, session *xray.Session, port int, signals <-chan os.Signal) error {
	deadline := time.Now().Add(proxyReadyTimeout)
	address := fmt.Sprintf("127.0.0.1:%d", port)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return ctx.Err()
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
			if err := negotiateSOCKS5(connection); err == nil {
				_ = connection.Close()
				return nil
			}
			_ = connection.Close()
		}
		time.Sleep(25 * time.Millisecond)
	}
	return fmt.Errorf("Xray did not open local proxy %s within %s", address, proxyReadyTimeout)
}

func negotiateSOCKS5(connection net.Conn) error {
	if err := connection.SetDeadline(time.Now().Add(250 * time.Millisecond)); err != nil {
		return err
	}
	if _, err := connection.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return err
	}
	response := make([]byte, 2)
	if _, err := io.ReadFull(connection, response); err != nil {
		return err
	}
	if response[0] != 0x05 || response[1] != 0x00 {
		return errors.New("local proxy did not complete the SOCKS5 no-auth handshake")
	}
	return nil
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
	if err := connection.SetDeadline(time.Now().Add(controlReadTimeout)); err != nil {
		return controlRequest{}, fmt.Errorf("set control deadline: %w", err)
	}
	var request controlRequest
	if err := decodeControl(connection, &request); err != nil {
		return controlRequest{}, fmt.Errorf("decode control request: %w", err)
	}
	if request.Version != controlProtocolVersion {
		return controlRequest{}, fmt.Errorf("unsupported control protocol version %d", request.Version)
	}
	if err := validateControlRequest(request); err != nil {
		return controlRequest{}, err
	}
	return request, nil
}

func writeControlResponse(connection net.Conn, response controlResponse) error {
	if err := json.NewEncoder(connection).Encode(response); err != nil {
		return fmt.Errorf("write control response: %w", err)
	}
	return nil
}

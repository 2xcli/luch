package background

import (
	"context"
	"errors"
	"fmt"
	"time"

	"luch/internal/tun"
)

type tunTransactionBackend interface {
	Preflight(context.Context) (tun.Plan, error)
	Prepare(context.Context, tun.Plan) (tun.Prepared, error)
	Activate(context.Context, tun.Prepared, tun.Plan) error
	Inspect(context.Context, tun.Prepared, tun.Plan) (tun.State, error)
	Cleanup(context.Context, tun.Prepared, tun.Plan) error
}

type tunManagedCore interface {
	Stop(time.Duration) error
}

type tunCandidateValidator func(tun.Plan) error
type tunCoreStarter func(*tun.Prepared, tun.Plan) (tunManagedCore, error)
type tunCoreReadiness func(tunManagedCore) error

type tunRecoveryRecorder interface {
	Write(tun.Prepared, tun.Plan) error
	Remove() error
}

type tunTransaction struct {
	backend  tunTransactionBackend
	plan     tun.Plan
	prepared tun.Prepared
	core     tunManagedCore
	recovery tunRecoveryRecorder
	// A startup HTTPS timeout does not invalidate verified network ownership.
	trafficUnverified bool
}

func startTUNTransaction(
	ctx context.Context,
	backend tunTransactionBackend,
	recovery tunRecoveryRecorder,
	validate tunCandidateValidator,
	startCore tunCoreStarter,
	waitReady tunCoreReadiness,
) (*tunTransaction, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	plan, err := backend.Preflight(ctx)
	if err != nil {
		return nil, fmt.Errorf("preflight TUN transaction: %w", err)
	}
	if err := plan.Families.Validate(); err != nil {
		return nil, fmt.Errorf("validate TUN transaction plan: %w", err)
	}
	if validate != nil {
		if err := validate(plan); err != nil {
			return nil, fmt.Errorf("validate TUN candidate: %w", err)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	prepared, err := backend.Prepare(ctx, plan)
	if err != nil {
		return nil, fmt.Errorf("prepare TUN transaction: %w", err)
	}
	transaction := &tunTransaction{backend: backend, plan: plan, prepared: prepared, recovery: recovery}
	if recovery != nil {
		if err := recovery.Write(prepared, plan); err != nil {
			return nil, transaction.rollback(ctx, fmt.Errorf("write TUN recovery record: %w", err))
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, transaction.rollback(ctx, err)
	}
	core, err := startCore(&transaction.prepared, plan)
	if err != nil {
		return nil, transaction.rollback(ctx, fmt.Errorf("start TUN core: %w", err))
	}
	transaction.core = core
	if err := ctx.Err(); err != nil {
		return nil, transaction.rollback(ctx, err)
	}
	if err := waitReady(core); err != nil {
		return nil, transaction.rollback(ctx, fmt.Errorf("wait for TUN core readiness: %w", err))
	}
	if err := backend.Activate(ctx, prepared, plan); err != nil {
		return nil, transaction.rollback(ctx, fmt.Errorf("activate TUN routes: %w", err))
	}
	state, err := backend.Inspect(ctx, prepared, plan)
	if err != nil {
		return nil, transaction.rollback(ctx, fmt.Errorf("verify active TUN state: %w", err))
	}
	if err := verifyReadyTUNState(plan, state); err != nil {
		return nil, transaction.rollback(ctx, err)
	}
	return transaction, nil
}

func (t *tunTransaction) Stop(ctx context.Context, timeout time.Duration) error {
	var stopErr error
	if t.core != nil {
		if contextual, ok := t.core.(interface {
			StopContext(context.Context, time.Duration) error
		}); ok {
			stopErr = contextual.StopContext(ctx, timeout)
		} else {
			stopErr = t.core.Stop(timeout)
		}
		t.core = nil
	}
	t.prepared.CloseDescriptor()
	state, inspectErr := t.backend.Inspect(ctx, t.prepared, t.plan)
	if inspectErr == nil && state.Clean() {
		return errors.Join(stopErr, t.removeRecovery())
	}
	if inspectErr == nil && !state.Owned {
		return errors.Join(stopErr, errors.New("TUN cleanup refused unowned network state"))
	}
	cleanupErr := t.backend.Cleanup(ctx, t.prepared, t.plan)
	finalState, finalInspectErr := t.backend.Inspect(ctx, t.prepared, t.plan)
	var residueErr error
	if finalInspectErr == nil && !finalState.Clean() {
		residueErr = errors.New("TUN cleanup left interface or route state")
	}
	var recoveryErr error
	if finalInspectErr == nil && finalState.Clean() {
		recoveryErr = t.removeRecovery()
	}
	return errors.Join(stopErr, inspectErr, cleanupErr, finalInspectErr, residueErr, recoveryErr)
}

func (t *tunTransaction) removeRecovery() error {
	if t.recovery == nil {
		return nil
	}
	return t.recovery.Remove()
}

func (t *tunTransaction) rollback(ctx context.Context, cause error) error {
	cleanupErr := t.Stop(ctx, time.Second)
	if cleanupErr == nil {
		return cause
	}
	return errors.Join(cause, fmt.Errorf("rollback TUN transaction: %w", cleanupErr))
}

func verifyReadyTUNState(plan tun.Plan, state tun.State) error {
	if !state.InterfacePresent || !state.Owned {
		return errors.New("TUN activation did not produce the owned interface")
	}
	expectedIPv4 := 0
	if plan.Families.IPv4 {
		expectedIPv4 = 2
	}
	expectedIPv6 := 0
	if plan.Families.IPv6 {
		expectedIPv6 = 2
	}
	if state.IPv4Routes != expectedIPv4 || state.IPv6Routes != expectedIPv6 {
		return fmt.Errorf(
			"TUN route verification failed: IPv4 routes %d/%d, IPv6 routes %d/%d",
			state.IPv4Routes, expectedIPv4, state.IPv6Routes, expectedIPv6,
		)
	}
	return nil
}

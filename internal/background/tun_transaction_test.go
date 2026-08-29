package background

import (
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"luch/internal/tun"
)

type fakeTUNBackend struct {
	fail            string
	calls           []string
	state           tun.State
	prepared        tun.Prepared
	inspectErr      bool
	plan            tun.Plan
	prepareCalls    int
	failPrepareFrom int
}

type fakeTUNCore struct {
	backend *fakeTUNBackend
	stopped bool
}

type fakeRecoveryRecorder struct {
	writes  int
	removes int
	fail    error
}

func (r *fakeRecoveryRecorder) Write(tun.Prepared, tun.Plan) error {
	r.writes++
	return r.fail
}

func (r *fakeRecoveryRecorder) Remove() error {
	r.removes++
	return nil
}

func (f *fakeTUNBackend) Preflight(context.Context) (tun.Plan, error) {
	f.calls = append(f.calls, "preflight")
	if f.fail == "preflight" {
		return tun.Plan{}, errors.New("injected preflight failure")
	}
	if f.plan.Families != (tun.AddressFamilies{}) {
		return f.plan, nil
	}
	return tun.Plan{Families: tun.AddressFamilies{IPv4: true}, PhysicalInterface: "eth0", PhysicalIndex: 2}, nil
}

func (f *fakeTUNBackend) Prepare(context.Context, tun.Plan) (tun.Prepared, error) {
	f.calls = append(f.calls, "prepare")
	f.prepareCalls++
	if f.fail == "prepare" || (f.failPrepareFrom > 0 && f.prepareCalls >= f.failPrepareFrom) {
		return tun.Prepared{}, errors.New("injected prepare failure")
	}
	descriptor, err := os.Open(os.DevNull)
	if err != nil {
		return tun.Prepared{}, err
	}
	f.prepared = tun.Prepared{
		TransactionID: testTUNTransactionID, InterfaceIndex: 7, Descriptor: descriptor,
	}
	f.state = tun.State{InterfacePresent: true, Owned: true}
	return f.prepared, nil
}

func (f *fakeTUNBackend) Activate(context.Context, tun.Prepared, tun.Plan) error {
	f.calls = append(f.calls, "activate")
	if f.fail == "activate" {
		return errors.New("injected activation failure")
	}
	f.state.IPv4Routes = 2
	return nil
}

func (f *fakeTUNBackend) Inspect(context.Context, tun.Prepared, tun.Plan) (tun.State, error) {
	f.calls = append(f.calls, "inspect")
	if f.fail == "inspect" && !f.inspectErr {
		f.inspectErr = true
		return tun.State{}, errors.New("injected inspection failure")
	}
	return f.state, nil
}

func (f *fakeTUNBackend) Cleanup(context.Context, tun.Prepared, tun.Plan) error {
	f.calls = append(f.calls, "cleanup")
	f.state = tun.State{}
	if f.fail == "cleanup" {
		return errors.New("injected cleanup failure")
	}
	return nil
}

func (c *fakeTUNCore) Stop(time.Duration) error {
	c.backend.calls = append(c.backend.calls, "stop-core")
	c.stopped = true
	c.backend.state = tun.State{}
	return nil
}

const testTUNTransactionID = "0123456789abcdef0123456789abcdef"

func TestTUNTransactionOrdersActivationAndVerifiedStop(t *testing.T) {
	backend := &fakeTUNBackend{}
	recovery := &fakeRecoveryRecorder{}
	transaction, err := startTUNTransaction(
		context.Background(), backend, recovery,
		func(tun.Plan) error {
			backend.calls = append(backend.calls, "validate")
			return nil
		},
		func(*tun.Prepared, tun.Plan) (tunManagedCore, error) {
			backend.calls = append(backend.calls, "start-core")
			return &fakeTUNCore{backend: backend}, nil
		},
		func(tunManagedCore) error {
			backend.calls = append(backend.calls, "ready")
			return nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	wantStart := []string{"preflight", "validate", "prepare", "start-core", "ready", "activate", "inspect"}
	if !reflect.DeepEqual(backend.calls, wantStart) {
		t.Fatalf("start calls = %v", backend.calls)
	}
	if err := transaction.Stop(context.Background(), time.Second); err != nil {
		t.Fatal(err)
	}
	wantAll := append(wantStart, "stop-core", "inspect")
	if !reflect.DeepEqual(backend.calls, wantAll) {
		t.Fatalf("all calls = %v", backend.calls)
	}
	if !backend.state.Clean() {
		t.Fatalf("state after stop = %+v", backend.state)
	}
	if recovery.writes != 1 || recovery.removes != 1 {
		t.Fatalf("recovery writes=%d removes=%d", recovery.writes, recovery.removes)
	}
}

func TestTUNTransactionRecoveryWriteFailureRollsBackAndDoesNotLeaveState(t *testing.T) {
	backend := &fakeTUNBackend{}
	recovery := &fakeRecoveryRecorder{fail: errors.New("record failed")}
	_, err := startTUNTransaction(
		context.Background(), backend, recovery,
		nil,
		func(*tun.Prepared, tun.Plan) (tunManagedCore, error) { return &fakeTUNCore{backend: backend}, nil },
		func(tunManagedCore) error { return nil },
	)
	if err == nil || !strings.Contains(err.Error(), "record failed") || !backend.state.Clean() {
		t.Fatalf("recovery failure = %v state=%+v", err, backend.state)
	}
	if recovery.writes != 1 || recovery.removes != 1 {
		t.Fatalf("recovery writes=%d removes=%d", recovery.writes, recovery.removes)
	}
}

func TestTUNTransactionRollsBackEveryInjectedStartFailure(t *testing.T) {
	for _, failure := range []string{"preflight", "validate", "prepare", "start-core", "ready", "activate", "inspect"} {
		t.Run(failure, func(t *testing.T) {
			backend := &fakeTUNBackend{fail: failure}
			_, err := startTUNTransaction(
				context.Background(), backend, nil,
				func(tun.Plan) error {
					backend.calls = append(backend.calls, "validate")
					if failure == "validate" {
						return errors.New("injected validation failure")
					}
					return nil
				},
				func(*tun.Prepared, tun.Plan) (tunManagedCore, error) {
					backend.calls = append(backend.calls, "start-core")
					if failure == "start-core" {
						return nil, errors.New("injected core failure")
					}
					return &fakeTUNCore{backend: backend}, nil
				},
				func(tunManagedCore) error {
					backend.calls = append(backend.calls, "ready")
					if failure == "ready" {
						return errors.New("injected readiness failure")
					}
					return nil
				},
			)
			if err == nil {
				t.Fatal("injected failure returned success")
			}
			if !backend.state.Clean() {
				t.Fatalf("state after failure = %+v; calls=%v", backend.state, backend.calls)
			}
		})
	}
}

func TestTUNStopRefusesUnownedResidue(t *testing.T) {
	backend := &fakeTUNBackend{state: tun.State{InterfacePresent: true}}
	transaction := &tunTransaction{
		backend:  backend,
		plan:     tun.Plan{Families: tun.AddressFamilies{IPv4: true}},
		prepared: tun.Prepared{TransactionID: testTUNTransactionID, InterfaceIndex: 7},
	}
	if err := transaction.Stop(context.Background(), time.Second); err == nil {
		t.Fatal("unowned residue returned success")
	}
	for _, call := range backend.calls {
		if call == "cleanup" {
			t.Fatal("cleanup was attempted for unowned state")
		}
	}
}

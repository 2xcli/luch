package background

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"luch/internal/application"
	"luch/internal/domain"
	"luch/internal/storage"
	"luch/internal/tun"
	"luch/internal/tunhelper"
	"luch/internal/tunproto"
	"luch/internal/xray"
)

const crashTransactionID = "abcdef0123456789abcdef0123456789"

type namespaceTUNBackend struct {
	engine   *tunhelper.Engine
	uid      uint32
	plan     tun.Plan
	sequence uint64
	last     tun.Prepared
}

func (b *namespaceTUNBackend) Preflight(context.Context) (tun.Plan, error) {
	return b.plan, nil
}

func (b *namespaceTUNBackend) Prepare(_ context.Context, plan tun.Plan) (tun.Prepared, error) {
	b.sequence++
	transactionID := fmt.Sprintf("%032x", b.sequence)
	response, descriptor, err := b.engine.Execute(b.uid, tunproto.Request{
		Version: tunproto.ProtocolVersion, Operation: tunproto.OperationPrepare,
		TransactionID: transactionID, Families: plan.Families,
	})
	if err != nil {
		return tun.Prepared{}, err
	}
	b.last = tun.Prepared{
		TransactionID: transactionID, InterfaceIndex: response.InterfaceIndex,
		Descriptor: descriptor,
	}
	return b.last, nil
}

func (b *namespaceTUNBackend) Activate(ctx context.Context, prepared tun.Prepared, plan tun.Plan) error {
	_, err := b.executeState(ctx, tunproto.OperationActivate, prepared, plan)
	return err
}

func (b *namespaceTUNBackend) Inspect(ctx context.Context, prepared tun.Prepared, plan tun.Plan) (tun.State, error) {
	return b.executeState(ctx, tunproto.OperationInspectState, prepared, plan)
}

func (b *namespaceTUNBackend) Cleanup(ctx context.Context, prepared tun.Prepared, plan tun.Plan) error {
	_, err := b.executeState(ctx, tunproto.OperationCleanup, prepared, plan)
	return err
}

func (b *namespaceTUNBackend) executeState(
	_ context.Context,
	operation tunproto.Operation,
	prepared tun.Prepared,
	plan tun.Plan,
) (tun.State, error) {
	response, descriptor, err := b.engine.Execute(b.uid, tunproto.Request{
		Version: tunproto.ProtocolVersion, Operation: operation,
		TransactionID: prepared.TransactionID, InterfaceIndex: prepared.InterfaceIndex,
		Families: plan.Families,
	})
	if descriptor != nil {
		_ = descriptor.Close()
	}
	return response.State, err
}

func TestNamespaceManagerSIGKILLRemovesRealTUNState(t *testing.T) {
	if os.Getenv("LUCH_TUN_CRASH_CHILD") == "1" {
		runCrashXrayChild(t)
		return
	}
	if os.Getenv("LUCH_TUN_CRASH_MANAGER") == "1" {
		runCrashManager(t)
		return
	}
	if os.Getenv("LUCH_TUN_CRASH_NAMESPACE") != "1" {
		t.Skip("run only inside a disposable user and network namespace")
	}
	runCrashHarness(t)
}

func TestNamespaceTUNReloadAndRollbackRealState(t *testing.T) {
	if os.Getenv("LUCH_TUN_MANAGER_NAMESPACE") != "1" {
		t.Skip("run only inside a disposable user and network namespace")
	}
	loopback, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(loopback); err != nil {
		t.Fatal(err)
	}
	fixture := newBackgroundFixture(t, "one.example", freePort(t))
	backend := &namespaceTUNBackend{
		engine: tunhelper.NewEngine(), uid: uint32(os.Getuid()),
		plan: tun.Plan{
			Families:          tun.AddressFamilies{IPv4: true, IPv6: true},
			PhysicalInterface: "lo", PhysicalIndex: loopback.Attrs().Index,
		},
	}
	_, done := startTUNManager(t, fixture, backend)
	if record, err := storage.NewTUNRecoveryStore(fixture.paths.TUNRecoveryFile).Read(); err != nil || record == nil {
		t.Fatalf("active TUN recovery record = %+v error=%v", record, err)
	}
	if _, err := fixture.service.AddManual("two", testLink("two.example", "two")); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.service.Use("manual", 2); err != nil {
		t.Fatal(err)
	}
	if err := fixture.settings.SetPort(freePort(t)); err != nil {
		t.Fatal(err)
	}
	response, err := fixture.client.call("reload")
	if err != nil || response.Active == nil || response.Active.Server != "two" {
		t.Fatalf("real-state TUN reload response=%+v error=%v", response, err)
	}
	state, err := backend.Inspect(context.Background(), backend.last, backend.plan)
	if err != nil || !state.Owned || state.IPv4Routes != 2 || state.IPv6Routes != 2 {
		t.Fatalf("real state after reload=%+v error=%v", state, err)
	}
	if _, err := fixture.service.AddManual("fail", testLink("fail.example", "fail")); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.service.Use("manual", 3); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.client.call("reload"); err == nil || !strings.Contains(err.Error(), "previous TUN runtime restored") {
		t.Fatalf("real-state rollback error=%v", err)
	}
	response, err = fixture.client.call("status")
	if err != nil || response.Active == nil || response.Active.Server != "two" ||
		response.Active.Health != application.RuntimeHealthReady {
		t.Fatalf("real-state status after rollback=%+v error=%v", response, err)
	}
	if _, err := fixture.client.call("stop"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if record, err := storage.NewTUNRecoveryStore(fixture.paths.TUNRecoveryFile).Read(); err != nil || record != nil {
		t.Fatalf("TUN recovery record after stop = %+v error=%v", record, err)
	}
	state, err = backend.Inspect(context.Background(), backend.last, backend.plan)
	if err != nil || !state.Clean() {
		t.Fatalf("real state after stop=%+v error=%v", state, err)
	}
}

func TestNamespaceRealXrayTUNLifecycle(t *testing.T) {
	if os.Getenv("LUCH_REAL_XRAY_NAMESPACE") != "1" {
		t.Skip("run only inside a disposable user and network namespace with Xray installed")
	}
	executable := os.Getenv("LUCH_REAL_XRAY_PATH")
	if executable == "" {
		var err error
		executable, err = exec.LookPath("xray")
		if err != nil {
			t.Skip("xray is not installed in PATH")
		}
	}
	loopback, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(loopback); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	port := freePort(t)
	diagnostic := &bytes.Buffer{}
	runtime := xray.NewRuntime(
		filepath.Join(root, "runtime"), filepath.Join(root, "runtime", "xray.json"), diagnostic, diagnostic,
	)
	lease, err := runtime.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	endpoint := domain.Endpoint{
		Protocol: domain.ProtocolVLESS,
		Link:     testLink("example.test", "real-xray"),
	}
	options := xray.TUNRenderOptions{
		InterfaceName: tunproto.InterfaceName,
		MTU:           tunproto.InterfaceMTU, PhysicalInterface: "lo",
	}
	if err := lease.ValidateTUNCandidate(endpoint, port, executable, options, 0); err != nil {
		t.Fatal(err)
	}
	engine := tunhelper.NewEngine()
	uid := uint32(os.Getuid())
	families := tunproto.AddressFamilies{IPv4: true, IPv6: true}
	prepared, descriptor, err := engine.Execute(uid, tunproto.Request{
		Version: tunproto.ProtocolVersion, Operation: tunproto.OperationPrepare,
		TransactionID: crashTransactionID, Families: families,
	})
	if err != nil {
		t.Fatal(err)
	}
	session, err := lease.StartTUN(endpoint, port, executable, options, descriptor)
	if err != nil {
		t.Fatal(err)
	}
	if err := waitProxyReady(context.Background(), session, port, nil); err != nil {
		_ = session.Stop(time.Second)
		t.Fatalf("%v; Xray diagnostic: %s", err, diagnostic.String())
	}
	request := tunproto.Request{
		Version: tunproto.ProtocolVersion, Operation: tunproto.OperationActivate,
		TransactionID: crashTransactionID, InterfaceIndex: prepared.InterfaceIndex,
		Families: families,
	}
	response, _, err := engine.Execute(uid, request)
	if err != nil {
		_ = session.Stop(time.Second)
		t.Fatal(err)
	}
	if !response.State.Owned || response.State.IPv4Routes != 2 || response.State.IPv6Routes != 2 {
		_ = session.Stop(time.Second)
		t.Fatalf("real Xray active TUN state = %+v", response.State)
	}
	if err := session.Stop(time.Second); err != nil {
		t.Fatal(err)
	}
	request.Operation = tunproto.OperationInspectState
	deadline := time.Now().Add(time.Second)
	for {
		response, _, err = engine.Execute(uid, request)
		if err == nil && response.State.Clean() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("real Xray TUN state after stop = %+v error=%v", response.State, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func runCrashHarness(t *testing.T) {
	loopback, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(loopback); err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	port := freePort(t)
	wrapper := filepath.Join(root, "xray")
	contents := fmt.Sprintf(
		"#!/bin/sh\nLUCH_TUN_CRASH_CHILD=1 exec %q -test.run=TestNamespaceManagerSIGKILLRemovesRealTUNState -- \"$@\"\n",
		executable,
	)
	if err := os.WriteFile(wrapper, []byte(contents), 0o700); err != nil {
		t.Fatal(err)
	}
	command := exec.Command(executable, "-test.run=TestNamespaceManagerSIGKILLRemovesRealTUNState")
	command.Env = append(os.Environ(),
		"LUCH_TUN_CRASH_MANAGER=1",
		"LUCH_TUN_CRASH_ROOT="+root,
		"LUCH_TUN_CRASH_XRAY="+wrapper,
		fmt.Sprintf("LUCH_TUN_CRASH_PORT=%d", port),
	)
	stdout, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	command.Stderr = os.Stderr
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	managerPID := command.Process.Pid
	childPID, interfaceIndex := 0, 0
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		_ = command.Process.Kill()
		t.Fatalf("read crash-manager state: %v", err)
	}
	if _, err := fmt.Sscanf(line, "%d %d", &childPID, &interfaceIndex); err != nil || childPID < 1 || interfaceIndex < 1 {
		_ = command.Process.Kill()
		t.Fatalf("crash-manager state = %q: %v", line, err)
	}
	t.Cleanup(func() {
		_ = syscall.Kill(managerPID, syscall.SIGKILL)
		_ = syscall.Kill(childPID, syscall.SIGKILL)
	})
	engine := tunhelper.NewEngine()
	request := tunproto.Request{
		Version: tunproto.ProtocolVersion, Operation: tunproto.OperationInspectState,
		TransactionID: crashTransactionID, InterfaceIndex: interfaceIndex,
		Families: tunproto.AddressFamilies{IPv4: true, IPv6: true},
	}
	state, _, err := engine.Execute(uint32(os.Getuid()), request)
	if err != nil {
		t.Fatal(err)
	}
	if !state.State.Owned || state.State.IPv4Routes != 2 || state.State.IPv6Routes != 2 {
		t.Fatalf("state before manager SIGKILL = %+v", state.State)
	}
	if err := syscall.Kill(managerPID, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	_ = command.Wait()
	deadline := time.Now().Add(3 * time.Second)
	for {
		response, _, inspectErr := engine.Execute(uint32(os.Getuid()), request)
		childErr := syscall.Kill(childPID, 0)
		if inspectErr == nil && response.State.Clean() && errors.Is(childErr, syscall.ESRCH) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf(
				"state after manager SIGKILL: state=%+v inspect=%v child=%v",
				response.State, inspectErr, childErr,
			)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func runCrashManager(t *testing.T) {
	uid := uint32(os.Getuid())
	engine := tunhelper.NewEngine()
	families := tunproto.AddressFamilies{IPv4: true, IPv6: true}
	prepared, descriptor, err := engine.Execute(uid, tunproto.Request{
		Version: tunproto.ProtocolVersion, Operation: tunproto.OperationPrepare,
		TransactionID: crashTransactionID, Families: families,
	})
	if err != nil {
		t.Fatal(err)
	}
	root := os.Getenv("LUCH_TUN_CRASH_ROOT")
	port := envPort(t, "LUCH_TUN_CRASH_PORT")
	runtime := xray.NewRuntime(
		filepath.Join(root, "runtime"), filepath.Join(root, "runtime", "xray.json"), nil, nil,
	)
	lease, err := runtime.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	session, err := lease.StartTUN(
		domain.Endpoint{
			Protocol: domain.ProtocolVLESS,
			Link:     testLink("example.test", "crash"),
		},
		port, os.Getenv("LUCH_TUN_CRASH_XRAY"),
		xray.TUNRenderOptions{InterfaceName: tunproto.InterfaceName, MTU: tunproto.InterfaceMTU, PhysicalInterface: "lo"},
		descriptor,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := waitProxyReady(context.Background(), session, port, nil); err != nil {
		t.Fatal(err)
	}
	request := tunproto.Request{
		Version: tunproto.ProtocolVersion, Operation: tunproto.OperationActivate,
		TransactionID: crashTransactionID, InterfaceIndex: prepared.InterfaceIndex,
		Families: families,
	}
	if _, _, err := engine.Execute(uid, request); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintf(os.Stdout, "%d %d\n", session.PID(), prepared.InterfaceIndex); err != nil {
		t.Fatal(err)
	}
	_ = os.Stdout.Sync()
	for {
		time.Sleep(time.Hour)
	}
}

func runCrashXrayChild(t *testing.T) {
	if os.Getenv("XRAY_TUN_FD") != "3" {
		t.Fatal("synthetic Xray did not receive fd 3")
	}
	if _, err := os.Stat("/proc/self/fd/3"); err != nil {
		t.Fatal(err)
	}
	request, err := unix.NewIfreq("")
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.IoctlIfreq(3, unix.TUNGETIFF, request); err != nil {
		t.Fatalf("synthetic Xray TUNGETIFF: %v", err)
	}
	listener, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", envPort(t, "LUCH_TUN_CRASH_PORT")))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	for {
		connection, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		go func(connection net.Conn) {
			defer connection.Close()
			_ = connection.SetDeadline(time.Now().Add(time.Second))
			greeting := make([]byte, 3)
			if _, err := io.ReadFull(connection, greeting); err == nil &&
				greeting[0] == 0x05 && greeting[1] == 0x01 && greeting[2] == 0x00 {
				_, _ = connection.Write([]byte{0x05, 0x00})
			}
		}(connection)
	}
}

func envPort(t *testing.T, key string) int {
	t.Helper()
	var port int
	if _, err := fmt.Sscanf(os.Getenv(key), "%d", &port); err != nil || port < 1 || port > 65535 {
		t.Fatalf("invalid %s", key)
	}
	return port
}

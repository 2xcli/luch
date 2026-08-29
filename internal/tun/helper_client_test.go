package tun

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestClientCallStopsHelperThatHangsAfterResponse(t *testing.T) {
	if os.Getenv("LUCH_TUN_HELPER_HANG_AFTER_RESPONSE") == "1" {
		runHangingHelperProcess()
		return
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	pidPath := filepath.Join(root, "helper.pid")
	wrapper := filepath.Join(root, "luch-tun-helper")
	contents := fmt.Sprintf(
		"#!/bin/sh\nprintf '%%s\\n' \"$$\" > %q\nLUCH_TUN_HELPER_HANG_AFTER_RESPONSE=1 exec %q -test.run=TestClientCallStopsHelperThatHangsAfterResponse -- \"$@\"\n",
		pidPath,
		executable,
	)
	if err := os.WriteFile(wrapper, []byte(contents), 0o700); err != nil {
		t.Fatal(err)
	}

	openDescriptors := countOpenDescriptors(t)
	client := &Client{path: wrapper}
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	started := time.Now()
	err = client.Inspect(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Inspect error = %v, want context deadline exceeded", err)
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("Inspect returned after %s, want a bounded helper call", elapsed)
	}

	data, err := os.ReadFile(pidPath)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid < 1 {
		t.Fatalf("helper PID = %q: %v", data, err)
	}
	if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("helper process %d was not reaped: %v", pid, err)
	}
	if current := countOpenDescriptors(t); current != openDescriptors {
		t.Fatalf("open descriptor count = %d, want %d after helper timeout", current, openDescriptors)
	}
}

func runHangingHelperProcess() {
	control := os.NewFile(3, "luch-tun-helper-test-control")
	if control == nil {
		os.Exit(91)
	}
	defer control.Close()
	request := make([]byte, MaxProtocolBytes+1)
	if _, _, _, _, err := unix.Recvmsg(int(control.Fd()), request, nil, 0); err != nil {
		os.Exit(92)
	}
	response, err := MarshalResponse(Response{Version: ProtocolVersion, OK: true})
	if err != nil {
		os.Exit(93)
	}
	descriptor, err := unix.Eventfd(0, unix.EFD_CLOEXEC)
	if err != nil {
		os.Exit(94)
	}
	defer unix.Close(descriptor)
	if written, err := unix.SendmsgN(
		int(control.Fd()), response, unix.UnixRights(descriptor), nil, 0,
	); err != nil || written != len(response) {
		os.Exit(94)
	}
	for {
		time.Sleep(time.Hour)
	}
}

func countOpenDescriptors(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}

func TestReceiveHelperResponseAcceptsOneCloseOnExecDescriptor(t *testing.T) {
	sockets, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(sockets[0])
	defer unix.Close(sockets[1])
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer read.Close()
	defer write.Close()
	data, err := MarshalResponse(Response{Version: ProtocolVersion, OK: true, InterfaceIndex: 7})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unix.SendmsgN(sockets[1], data, unix.UnixRights(int(read.Fd())), nil, 0); err != nil {
		t.Fatal(err)
	}
	response, descriptor, err := receiveHelperResponse(sockets[0])
	if err != nil {
		t.Fatal(err)
	}
	defer descriptor.Close()
	if !response.OK || response.InterfaceIndex != 7 {
		t.Fatalf("response = %+v", response)
	}
	flags, err := unix.FcntlInt(descriptor.Fd(), unix.F_GETFD, 0)
	if err != nil {
		t.Fatal(err)
	}
	if flags&unix.FD_CLOEXEC == 0 {
		t.Fatal("received helper descriptor is not close-on-exec")
	}
}

func TestDecodeHelperResponseRejectsInconsistentOrTrailingData(t *testing.T) {
	for _, data := range [][]byte{
		[]byte(`{"version":1,"ok":true,"error_code":"failed"}`),
		[]byte(`{"version":1,"ok":true}{}`),
		[]byte(`{"version":2,"ok":true}`),
		[]byte(`{"version":1,"ok":true,"unknown":1}`),
	} {
		if _, err := decodeHelperResponse(data); err == nil {
			t.Fatalf("response was accepted: %s", data)
		}
	}
}

func TestReceiveHelperResponseClosesDescriptorOnInvalidResponse(t *testing.T) {
	sockets, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(sockets[0])
	defer unix.Close(sockets[1])
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer write.Close()
	if _, err := unix.SendmsgN(
		sockets[1],
		[]byte(`{"version":1,"ok":true,"unknown":1}`),
		unix.UnixRights(int(read.Fd())), nil, 0,
	); err != nil {
		t.Fatal(err)
	}
	if err := read.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := receiveHelperResponse(sockets[0]); err == nil {
		t.Fatal("invalid response was accepted")
	}
	if _, err := write.Write([]byte{1}); err == nil {
		t.Fatal("descriptor from invalid response remained open")
	}
}

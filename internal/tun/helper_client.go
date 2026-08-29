package tun

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const helperCallTimeout = 5 * time.Second

func (c *Client) Inspect(ctx context.Context) error {
	response, descriptor, err := c.call(ctx, Request{Version: ProtocolVersion, Operation: OperationInspect})
	if descriptor != nil {
		_ = descriptor.Close()
		return errors.New("TUN helper inspect returned an unexpected descriptor")
	}
	if err != nil {
		return err
	}
	if !response.OK {
		return helperResponseError(response)
	}
	return nil
}

func (c *Client) Prepare(
	ctx context.Context,
	transactionID string,
	families AddressFamilies,
) (Prepared, error) {
	response, descriptor, err := c.call(ctx, Request{
		Version: ProtocolVersion, Operation: OperationPrepare,
		TransactionID: transactionID, Families: families,
	})
	if err != nil {
		return Prepared{}, err
	}
	if !response.OK {
		if descriptor != nil {
			_ = descriptor.Close()
		}
		return Prepared{}, helperResponseError(response)
	}
	if descriptor == nil || response.InterfaceIndex < 1 {
		if descriptor != nil {
			_ = descriptor.Close()
		}
		return Prepared{}, errors.New("TUN helper prepare returned no valid descriptor")
	}
	return Prepared{
		TransactionID: transactionID, InterfaceIndex: response.InterfaceIndex,
		Descriptor: descriptor,
	}, nil
}

func (c *Client) Activate(ctx context.Context, prepared Prepared, families AddressFamilies) (State, error) {
	return c.stateOperation(ctx, OperationActivate, prepared, families)
}

func (c *Client) Cleanup(ctx context.Context, prepared Prepared, families AddressFamilies) (State, error) {
	return c.stateOperation(ctx, OperationCleanup, prepared, families)
}

func (c *Client) InspectState(ctx context.Context, prepared Prepared, families AddressFamilies) (State, error) {
	return c.stateOperation(ctx, OperationInspectState, prepared, families)
}

func (c *Client) stateOperation(
	ctx context.Context,
	operation Operation,
	prepared Prepared,
	families AddressFamilies,
) (State, error) {
	response, descriptor, err := c.call(ctx, Request{
		Version: ProtocolVersion, Operation: operation,
		TransactionID:  prepared.TransactionID,
		InterfaceIndex: prepared.InterfaceIndex,
		Families:       families,
	})
	if descriptor != nil {
		_ = descriptor.Close()
		return State{}, errors.New("TUN helper state operation returned an unexpected descriptor")
	}
	if err != nil {
		return State{}, err
	}
	if !response.OK {
		return State{}, helperResponseError(response)
	}
	return response.State, nil
}

func (c *Client) call(ctx context.Context, request Request) (Response, *os.File, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	callCtx, cancel := context.WithTimeout(ctx, helperCallTimeout)
	defer cancel()
	if err := callCtx.Err(); err != nil {
		return Response{}, nil, err
	}
	data, err := MarshalRequest(request)
	if err != nil {
		return Response{}, nil, err
	}
	sockets, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return Response{}, nil, fmt.Errorf("create TUN helper control socket: %w", err)
	}
	parent := os.NewFile(uintptr(sockets[0]), "luch-tun-helper-parent")
	child := os.NewFile(uintptr(sockets[1]), "luch-tun-helper-child")
	defer parent.Close()

	command := exec.CommandContext(callCtx, c.path)
	command.Env = []string{}
	command.Stdin = nil
	command.Stdout = io.Discard
	command.Stderr = io.Discard
	command.ExtraFiles = []*os.File{child}
	command.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if err := command.Start(); err != nil {
		child.Close()
		return Response{}, nil, fmt.Errorf("start TUN helper: %w", err)
	}
	child.Close()
	fail := func(err error) (Response, *os.File, error) {
		_ = command.Process.Kill()
		_ = command.Wait()
		return Response{}, nil, err
	}
	written, err := unix.SendmsgN(int(parent.Fd()), data, nil, nil, 0)
	if err != nil {
		return fail(fmt.Errorf("send TUN helper request: %w", err))
	}
	if written != len(data) {
		return fail(errors.New("short TUN helper request write"))
	}
	if err := waitHelperReadable(callCtx, int(parent.Fd())); err != nil {
		return fail(err)
	}
	response, descriptor, err := receiveHelperResponse(int(parent.Fd()))
	if err != nil {
		return fail(err)
	}
	waitErr := command.Wait()
	if waitErr != nil && callCtx.Err() != nil {
		if descriptor != nil {
			_ = descriptor.Close()
		}
		return Response{}, nil, fmt.Errorf("wait for TUN helper exit: %w", callCtx.Err())
	}
	if response.OK && waitErr != nil {
		if descriptor != nil {
			_ = descriptor.Close()
		}
		return Response{}, nil, fmt.Errorf("TUN helper exited after successful response: %w", waitErr)
	}
	if !response.OK && waitErr == nil {
		if descriptor != nil {
			_ = descriptor.Close()
		}
		return Response{}, nil, errors.New("TUN helper exited successfully after an error response")
	}
	return response, descriptor, nil
}

func waitHelperReadable(ctx context.Context, fd int) error {
	timeout := helperCallTimeout
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return context.DeadlineExceeded
		}
		if remaining < timeout {
			timeout = remaining
		}
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}
	descriptors := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	ready, err := unix.Poll(descriptors, int(timeout.Milliseconds()))
	if err != nil {
		return fmt.Errorf("wait for TUN helper response: %w", err)
	}
	if ready != 1 || descriptors[0].Revents&unix.POLLIN == 0 {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("wait for TUN helper response: %w", err)
		}
		return errors.New("TUN helper response timed out")
	}
	return nil
}

func receiveHelperResponse(fd int) (Response, *os.File, error) {
	data := make([]byte, MaxProtocolBytes+1)
	rights := make([]byte, unix.CmsgSpace(4))
	n, oobn, flags, _, err := unix.Recvmsg(fd, data, rights, unix.MSG_CMSG_CLOEXEC)
	if err != nil {
		return Response{}, nil, fmt.Errorf("receive TUN helper response: %w", err)
	}
	descriptors, err := parseRights(rights[:oobn])
	if err != nil {
		return Response{}, nil, err
	}
	closeDescriptors := func() {
		for _, descriptor := range descriptors {
			_ = unix.Close(descriptor)
		}
	}
	if flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || n > MaxProtocolBytes {
		closeDescriptors()
		return Response{}, nil, errors.New("invalid TUN helper response framing")
	}
	response, err := decodeHelperResponse(data[:n])
	if err != nil {
		closeDescriptors()
		return Response{}, nil, err
	}
	if len(descriptors) > 1 {
		closeDescriptors()
		return Response{}, nil, errors.New("TUN helper returned too many descriptors")
	}
	if len(descriptors) == 0 {
		return response, nil, nil
	}
	return response, os.NewFile(uintptr(descriptors[0]), InterfaceName), nil
}

func decodeHelperResponse(data []byte) (Response, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var response Response
	if err := decoder.Decode(&response); err != nil {
		return Response{}, fmt.Errorf("decode TUN helper response: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return Response{}, errors.New("TUN helper response contains trailing JSON")
		}
		return Response{}, fmt.Errorf("decode trailing TUN helper response: %w", err)
	}
	if response.Version != ProtocolVersion {
		return Response{}, fmt.Errorf("unsupported TUN helper response version %d", response.Version)
	}
	if response.OK == (response.ErrorCode != "") {
		return Response{}, errors.New("TUN helper response has inconsistent result fields")
	}
	return response, nil
}

func parseRights(data []byte) ([]int, error) {
	if len(data) == 0 {
		return nil, nil
	}
	messages, err := unix.ParseSocketControlMessage(data)
	if err != nil {
		return nil, fmt.Errorf("parse TUN helper descriptor message: %w", err)
	}
	var descriptors []int
	for _, message := range messages {
		rights, err := unix.ParseUnixRights(&message)
		if err != nil {
			for _, descriptor := range descriptors {
				_ = unix.Close(descriptor)
			}
			return nil, fmt.Errorf("parse TUN helper descriptor rights: %w", err)
		}
		descriptors = append(descriptors, rights...)
	}
	return descriptors, nil
}

func helperResponseError(response Response) error {
	if response.ErrorCode == "" {
		return errors.New("TUN helper operation failed")
	}
	return fmt.Errorf("TUN helper operation failed: %s", response.ErrorCode)
}

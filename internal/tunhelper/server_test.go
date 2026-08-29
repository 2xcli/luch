package tunhelper

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"golang.org/x/sys/unix"

	tun "luch/internal/tunproto"
)

func TestServeTransfersPreparedDescriptorWithCloseOnExec(t *testing.T) {
	sockets, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(sockets[0])
	defer unix.Close(sockets[1])
	network := newFakeNetwork(uint32(os.Getuid()))
	engine := fakeEngine(network)
	request, err := tun.MarshalRequest(tun.Request{
		Version: tun.ProtocolVersion, Operation: tun.OperationPrepare,
		TransactionID: helperTestTransaction, Families: tun.AddressFamilies{IPv4: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unix.SendmsgN(sockets[0], request, nil, nil, 0); err != nil {
		t.Fatal(err)
	}
	if ok, err := serveOnce(sockets[1], engine); !ok {
		t.Fatalf("helper server returned failure: %v", err)
	}
	response, descriptor, err := receiveTestResponse(sockets[0])
	if err != nil {
		t.Fatal(err)
	}
	defer descriptor.Close()
	if !response.OK || response.InterfaceIndex != 7 {
		t.Fatalf("response=%+v", response)
	}
	flags, err := unix.FcntlInt(descriptor.Fd(), unix.F_GETFD, 0)
	if err != nil {
		t.Fatal(err)
	}
	if flags&unix.FD_CLOEXEC == 0 {
		t.Fatal("received descriptor is not close-on-exec")
	}
}

func TestServeRejectsUnknownRequestField(t *testing.T) {
	sockets, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(sockets[0])
	defer unix.Close(sockets[1])
	if _, err := unix.SendmsgN(sockets[0], []byte(`{"version":1,"operation":"inspect","shell":"ip"}`), nil, nil, 0); err != nil {
		t.Fatal(err)
	}
	if ok, _ := serveOnce(sockets[1], fakeEngine(newFakeNetwork(uint32(os.Getuid())))); ok {
		t.Fatal("invalid request returned success")
	}
	response, descriptor, err := receiveTestResponse(sockets[0])
	if err != nil {
		t.Fatal(err)
	}
	if descriptor != nil {
		descriptor.Close()
		t.Fatal("invalid request returned a descriptor")
	}
	if response.OK || response.ErrorCode != "invalid-request" {
		t.Fatalf("response=%+v", response)
	}
}

func TestVerifyPrivilegesRejectsOrdinaryUnprivilegedProcess(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("ordinary non-root process required")
	}
	if err := verifyPrivileges(); err == nil {
		t.Fatal("ordinary process passed helper capability verification")
	}
}

func receiveTestResponse(fd int) (tun.Response, *os.File, error) {
	data := make([]byte, tun.MaxProtocolBytes+1)
	rights := make([]byte, unix.CmsgSpace(4))
	n, oobn, _, _, err := unix.Recvmsg(fd, data, rights, unix.MSG_CMSG_CLOEXEC)
	if err != nil {
		return tun.Response{}, nil, err
	}
	response, err := decodeTestResponse(data[:n])
	if err != nil {
		return tun.Response{}, nil, err
	}
	descriptors, err := unix.ParseSocketControlMessage(rights[:oobn])
	if err != nil {
		return tun.Response{}, nil, err
	}
	if len(descriptors) == 0 {
		return response, nil, nil
	}
	parsed, err := unix.ParseUnixRights(&descriptors[0])
	if err != nil {
		return tun.Response{}, nil, err
	}
	return response, os.NewFile(uintptr(parsed[0]), "received-tun"), nil
}

func decodeTestResponse(data []byte) (tun.Response, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var response tun.Response
	if err := decoder.Decode(&response); err != nil {
		return tun.Response{}, err
	}
	return response, nil
}

package tunhelper

import (
	"bytes"
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"

	tun "luch/internal/tunproto"
)

const controlFD = 3

func Run() int {
	if len(os.Args) != 1 {
		return 2
	}
	if err := verifyPrivileges(); err != nil {
		return 1
	}
	parentPID := os.Getppid()
	if parentPID < 2 {
		return 1
	}
	if err := unix.Prctl(unix.PR_SET_PDEATHSIG, uintptr(unix.SIGKILL), 0, 0, 0); err != nil {
		return 1
	}
	if os.Getppid() != parentPID {
		return 1
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return 1
	}
	_ = unix.Umask(0o077)
	if ok := Serve(controlFD, NewEngine()); !ok {
		return 1
	}
	return 0
}

func Serve(fd int, engine *Engine) bool {
	ok, _ := serveOnce(fd, engine)
	return ok
}

func serveOnce(fd int, engine *Engine) (bool, error) {
	if engine == nil {
		return false, errors.New("helper engine is unavailable")
	}
	socketType, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
	if err != nil {
		return false, fmt.Errorf("inspect helper control socket: %w", err)
	}
	if socketType != unix.SOCK_SEQPACKET {
		return false, errors.New("helper control descriptor is not a sequenced-packet socket")
	}
	credentials, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		return false, fmt.Errorf("inspect helper peer credentials: %w", err)
	}
	if credentials == nil {
		return false, errors.New("helper peer credentials are unavailable")
	}
	request, err := receiveRequest(fd)
	if err != nil {
		responseErr := sendResponse(fd, tun.Response{
			Version: tun.ProtocolVersion, ErrorCode: "invalid-request",
		}, nil)
		return false, errors.Join(err, responseErr)
	}
	response, descriptor, executeErr := engine.Execute(credentials.Uid, request)
	if descriptor != nil {
		defer descriptor.Close()
	}
	if executeErr != nil {
		response = tun.Response{Version: tun.ProtocolVersion, ErrorCode: classifyError(executeErr)}
	}
	if err := sendResponse(fd, response, descriptor); err != nil {
		return false, err
	}
	if executeErr != nil {
		return false, executeErr
	}
	return response.OK, nil
}

func receiveRequest(fd int) (tun.Request, error) {
	data := make([]byte, tun.MaxProtocolBytes+1)
	rights := make([]byte, unix.CmsgSpace(4))
	n, oobn, flags, _, err := unix.Recvmsg(fd, data, rights, unix.MSG_CMSG_CLOEXEC)
	if err != nil {
		return tun.Request{}, fmt.Errorf("receive helper request: %w", err)
	}
	if err := closeReceivedRights(rights[:oobn]); err != nil {
		return tun.Request{}, err
	}
	if oobn != 0 || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || n > tun.MaxProtocolBytes {
		return tun.Request{}, errors.New("invalid helper request framing")
	}
	return tun.DecodeRequest(bytes.NewReader(data[:n]))
}

func closeReceivedRights(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	messages, err := unix.ParseSocketControlMessage(data)
	if err != nil {
		return fmt.Errorf("parse helper request control message: %w", err)
	}
	for _, message := range messages {
		descriptors, err := unix.ParseUnixRights(&message)
		if err != nil {
			return fmt.Errorf("parse helper request descriptor rights: %w", err)
		}
		for _, descriptor := range descriptors {
			_ = unix.Close(descriptor)
		}
	}
	return nil
}

func sendResponse(fd int, response tun.Response, descriptor *os.File) error {
	data, err := tun.MarshalResponse(response)
	if err != nil {
		return err
	}
	var rights []byte
	if descriptor != nil {
		if !response.OK || response.InterfaceIndex < 1 {
			return errors.New("refuse descriptor in unsuccessful helper response")
		}
		rights = unix.UnixRights(int(descriptor.Fd()))
	}
	written, err := unix.SendmsgN(fd, data, rights, nil, 0)
	if err != nil {
		return fmt.Errorf("send helper response: %w", err)
	}
	if written != len(data) {
		return errors.New("short helper response write")
	}
	return nil
}

func classifyError(err error) string {
	var netlinkError interface{ Timeout() bool }
	switch {
	case errors.As(err, &netlinkError) && netlinkError.Timeout():
		return "kernel-timeout"
	case errors.Is(err, unix.EPERM), errors.Is(err, unix.EACCES):
		return "permission-denied"
	default:
		return "operation-failed"
	}
}

func verifyPrivileges() error {
	if os.Getuid() == 0 || os.Geteuid() == 0 || os.Getuid() != os.Geteuid() {
		return errors.New("helper must run as the authorized non-root user")
	}
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	data := [2]unix.CapUserData{}
	if err := unix.Capget(&header, &data[0]); err != nil {
		return fmt.Errorf("read process capabilities: %w", err)
	}
	expected := uint32(1 << 12)
	if data[0].Effective != expected || data[0].Permitted != expected || data[0].Inheritable != 0 ||
		data[1].Effective != 0 || data[1].Permitted != 0 || data[1].Inheritable != 0 {
		return errors.New("helper process capability must be exactly cap_net_admin=ep")
	}
	return nil
}

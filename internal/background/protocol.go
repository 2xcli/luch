package background

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"syscall"
	"time"

	"luch/internal/application"
)

const (
	controlProtocolVersion = 3
	maxControlMessage      = 4 << 10
	controlReadTimeout     = statusOperationBudget + controlTransportSlack
)

type controlRequest struct {
	Version            int    `json:"version"`
	Command            string `json:"command"`
	ExpectedEndpointID string `json:"expected_endpoint_id,omitempty"`
}

type controlResponse struct {
	Version int                        `json:"version"`
	OK      bool                       `json:"ok"`
	Error   string                     `json:"error,omitempty"`
	Active  *application.ActiveRuntime `json:"active,omitempty"`
}

type client struct {
	socketPath string
}

func (c client) call(command string) (controlResponse, error) {
	return c.callRequest(controlRequest{Version: controlProtocolVersion, Command: command})
}

func (c client) applySelection(expectedEndpointID string) (controlResponse, error) {
	return c.callRequest(controlRequest{
		Version: controlProtocolVersion, Command: "apply", ExpectedEndpointID: expectedEndpointID,
	})
}

func (c client) callRequest(request controlRequest) (controlResponse, error) {
	return c.callRequestContext(context.Background(), request)
}

func (c client) callRequestContext(ctx context.Context, request controlRequest) (controlResponse, error) {
	budget := clientBudget(request.Command)
	connection, err := (&net.Dialer{Timeout: controlReadTimeout}).DialContext(ctx, "unix", c.socketPath)
	if err != nil {
		return controlResponse{}, err
	}
	defer connection.Close()
	stop := context.AfterFunc(ctx, func() { _ = connection.Close() })
	defer stop()
	deadline := time.Now().Add(budget)
	if parentDeadline, ok := ctx.Deadline(); ok && parentDeadline.Before(deadline) {
		deadline = parentDeadline
	}
	if err := connection.SetDeadline(deadline); err != nil {
		return controlResponse{}, fmt.Errorf("set control deadline: %w", err)
	}
	if err := json.NewEncoder(connection).Encode(request); err != nil {
		return controlResponse{}, fmt.Errorf("write control request: %w", err)
	}
	var response controlResponse
	decoder := json.NewDecoder(io.LimitReader(connection, maxControlMessage))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&response); err != nil {
		return controlResponse{}, fmt.Errorf("read control response: %w", err)
	}
	if response.Version != controlProtocolVersion {
		return controlResponse{}, fmt.Errorf("unsupported control protocol version %d", response.Version)
	}
	if !response.OK {
		if response.Error == "" {
			return response, errors.New("runtime control request failed")
		}
		return response, errors.New(response.Error)
	}
	return response, nil
}

func validateControlRequest(request controlRequest) error {
	switch request.Command {
	case "status", "reload", "stop":
		if request.ExpectedEndpointID != "" {
			return errors.New("unexpected endpoint identity for runtime control command")
		}
		return nil
	case "apply":
		decoded, err := hex.DecodeString(request.ExpectedEndpointID)
		if err != nil || len(decoded) != 16 || hex.EncodeToString(decoded) != request.ExpectedEndpointID {
			return errors.New("invalid expected endpoint identity")
		}
		return nil
	default:
		return errors.New("unknown runtime control command")
	}
}

func isNotRunning(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED)
}

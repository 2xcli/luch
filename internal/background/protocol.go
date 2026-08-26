package background

import (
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
	controlProtocolVersion = 1
	maxControlMessage      = 4 << 10
	controlTimeout         = 30 * time.Second
)

type controlRequest struct {
	Version int    `json:"version"`
	Command string `json:"command"`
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
	connection, err := net.DialTimeout("unix", c.socketPath, controlTimeout)
	if err != nil {
		return controlResponse{}, err
	}
	defer connection.Close()
	if err := connection.SetDeadline(time.Now().Add(controlTimeout)); err != nil {
		return controlResponse{}, fmt.Errorf("set control deadline: %w", err)
	}
	request := controlRequest{Version: controlProtocolVersion, Command: command}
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
			return controlResponse{}, errors.New("runtime control request failed")
		}
		return controlResponse{}, errors.New(response.Error)
	}
	return response, nil
}

func isNotRunning(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED)
}

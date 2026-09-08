package background

import (
	"bufio"
	"bytes"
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
	"luch/internal/domain"
)

const (
	controlProtocolVersion = 5
	maxControlMessage      = 4 << 10
	controlReadTimeout     = statusOperationBudget + controlTransportSlack
)

type controlRequest struct {
	Version            int    `json:"version"`
	Command            string `json:"command"`
	ExpectedEndpointID string `json:"expected_endpoint_id,omitempty"`
	ExpectedTarget     string `json:"expected_target,omitempty"`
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

func (c client) applySelection(expectedEndpointID, expectedTarget string) (controlResponse, error) {
	return c.callRequest(controlRequest{
		Version: controlProtocolVersion, Command: "apply", ExpectedEndpointID: expectedEndpointID, ExpectedTarget: expectedTarget,
	})
}

func (c client) callRequest(request controlRequest) (controlResponse, error) {
	return c.callRequestContext(context.Background(), request)
}

func (c client) callRequestContext(ctx context.Context, request controlRequest) (controlResponse, error) {
	budget := clientBudget(request.Command)
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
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
	if err := decodeControl(connection, &response); err != nil {
		return controlResponse{}, fmt.Errorf("read control response: %w", err)
	}
	if (response.Version == 3 || response.Version == 4) && request.Version == controlProtocolVersion && request.Command == "status" {
		return c.callRequestContext(ctx, controlRequest{Version: response.Version, Command: "status"})
	}
	legacy := (response.Version == 3 || response.Version == 4) && request.Version == response.Version && (request.Command == "status" || request.Command == "stop")
	if response.Version != controlProtocolVersion && !legacy {
		return controlResponse{}, fmt.Errorf("unsupported control protocol version %d", response.Version)
	}
	if response.Active != nil {
		response.Active.LegacyRouting = legacy
		if legacy {
			response.Active.LegacyVersion = response.Version
		}
		if !legacy && (!response.Active.Route.Valid() || !response.Active.Mode.Valid()) {
			return controlResponse{}, errors.New("unsupported active route mode")
		}
		if !legacy {
			if err := validateActivePolicy(*response.Active); err != nil {
				return controlResponse{}, err
			}
		}
	}
	if !response.OK {
		if response.Error == "" {
			return response, errors.New("runtime control request failed")
		}
		return response, errors.New(response.Error)
	}
	return response, nil
}

func validateActivePolicy(active application.ActiveRuntime) error {
	if active.Route != domain.RouteRules {
		if active.RuleCount != 0 || active.DefaultRoute != "" || active.PolicyFingerprint != "" {
			return errors.New("unexpected active policy summary")
		}
		return nil
	}
	hash, err := hex.DecodeString(active.PolicyFingerprint)
	if active.Mode != application.RuntimeModeNormal || active.RuleCount < 0 || active.RuleCount > domain.MaxRoutingRules ||
		!active.DefaultRoute.ActionValid() || err != nil || len(hash) != 32 || hex.EncodeToString(hash) != active.PolicyFingerprint {
		return errors.New("invalid active policy summary")
	}
	return nil
}

// The private wire format is one bounded, newline-terminated JSON object.
// Read the entire frame so a valid JSON prefix cannot hide excess input.
func decodeControl(reader io.Reader, value any) error {
	frame, err := bufio.NewReader(io.LimitReader(reader, maxControlMessage+1)).ReadBytes('\n')
	if len(frame) > maxControlMessage {
		return errors.New("control message exceeds 4 KiB")
	}
	if err != nil {
		return fmt.Errorf("read control message: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(frame))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("control message must contain one JSON value")
	}
	return nil
}

func validateControlRequest(request controlRequest) error {
	switch request.Command {
	case "status", "reload", "stop":
		if request.ExpectedEndpointID != "" || request.ExpectedTarget != "" {
			return errors.New("unexpected endpoint identity for runtime control command")
		}
		return nil
	case "apply", "route":
		if request.Command == "apply" {
			decoded, err := hex.DecodeString(request.ExpectedEndpointID)
			if err != nil || len(decoded) != 16 || hex.EncodeToString(decoded) != request.ExpectedEndpointID {
				return errors.New("invalid expected endpoint identity")
			}
		} else if request.ExpectedEndpointID != "" {
			return errors.New("unexpected endpoint identity for route")
		}
		decoded, err := hex.DecodeString(request.ExpectedTarget)
		if err != nil || len(decoded) != 32 || hex.EncodeToString(decoded) != request.ExpectedTarget {
			return errors.New("invalid expected runtime target")
		}
		return nil
	default:
		return errors.New("unknown runtime control command")
	}
}

func isNotRunning(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED)
}

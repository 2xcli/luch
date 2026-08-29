package tunproto

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

type Operation string

const (
	OperationInspect      Operation = "inspect"
	OperationPrepare      Operation = "prepare"
	OperationActivate     Operation = "activate"
	OperationCleanup      Operation = "cleanup"
	OperationInspectState Operation = "inspect-state"
)

type Request struct {
	Version        int             `json:"version"`
	Operation      Operation       `json:"operation"`
	TransactionID  string          `json:"transaction_id,omitempty"`
	InterfaceIndex int             `json:"interface_index,omitempty"`
	Families       AddressFamilies `json:"families,omitempty"`
}

type Response struct {
	Version        int    `json:"version"`
	OK             bool   `json:"ok"`
	ErrorCode      string `json:"error_code,omitempty"`
	InterfaceIndex int    `json:"interface_index,omitempty"`
	State          State  `json:"state,omitempty"`
}

func DecodeRequest(reader io.Reader) (Request, error) {
	data, err := io.ReadAll(io.LimitReader(reader, MaxProtocolBytes+1))
	if err != nil {
		return Request{}, fmt.Errorf("read helper request: %w", err)
	}
	if len(data) > MaxProtocolBytes {
		return Request{}, errors.New("helper request is too large")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var request Request
	if err := decoder.Decode(&request); err != nil {
		return Request{}, fmt.Errorf("decode helper request: %w", err)
	}
	if err := rejectTrailingJSON(decoder); err != nil {
		return Request{}, err
	}
	if err := request.Validate(); err != nil {
		return Request{}, err
	}
	return request, nil
}

func MarshalRequest(request Request) ([]byte, error) {
	if err := request.Validate(); err != nil {
		return nil, err
	}
	data, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("encode helper request: %w", err)
	}
	if len(data) > MaxProtocolBytes {
		return nil, errors.New("helper request is too large")
	}
	return data, nil
}

func EncodeResponse(writer io.Writer, response Response) error {
	data, err := MarshalResponse(response)
	if err != nil {
		return err
	}
	if _, err := writer.Write(data); err != nil {
		return fmt.Errorf("write helper response: %w", err)
	}
	return nil
}

func MarshalResponse(response Response) ([]byte, error) {
	if response.Version != ProtocolVersion {
		return nil, errors.New("helper response has unsupported version")
	}
	data, err := json.Marshal(response)
	if err != nil {
		return nil, fmt.Errorf("encode helper response: %w", err)
	}
	if len(data)+1 > MaxProtocolBytes {
		return nil, errors.New("helper response is too large")
	}
	return append(data, '\n'), nil
}

func (r Request) Validate() error {
	if r.Version != ProtocolVersion {
		return fmt.Errorf("unsupported helper protocol version %d", r.Version)
	}
	switch r.Operation {
	case OperationInspect:
		if r.TransactionID != "" || r.InterfaceIndex != 0 || r.Families != (AddressFamilies{}) {
			return errors.New("inspect request contains operation-specific fields")
		}
		return nil
	case OperationPrepare:
		if err := validateTransactionID(r.TransactionID); err != nil {
			return err
		}
		if r.InterfaceIndex != 0 {
			return errors.New("prepare request cannot contain an interface index")
		}
		return r.Families.Validate()
	case OperationActivate, OperationCleanup, OperationInspectState:
		if err := validateTransactionID(r.TransactionID); err != nil {
			return err
		}
		if r.InterfaceIndex < 1 {
			return errors.New("helper request requires a positive interface index")
		}
		return r.Families.Validate()
	default:
		return fmt.Errorf("unknown helper operation %q", r.Operation)
	}
}

func validateTransactionID(value string) error {
	if len(value) != 32 {
		return errors.New("transaction ID must contain 32 lowercase hexadecimal characters")
	}
	for _, character := range value {
		if (character >= '0' && character <= '9') || (character >= 'a' && character <= 'f') {
			continue
		}
		return errors.New("transaction ID must contain 32 lowercase hexadecimal characters")
	}
	return nil
}

func rejectTrailingJSON(decoder *json.Decoder) error {
	var trailing any
	err := decoder.Decode(&trailing)
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err == nil {
		return errors.New("helper request contains trailing JSON")
	}
	return fmt.Errorf("decode trailing helper request data: %w", err)
}

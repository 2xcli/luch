package tun

import (
	"io"

	"luch/internal/tunproto"
)

type Operation = tunproto.Operation

const (
	OperationInspect      = tunproto.OperationInspect
	OperationPrepare      = tunproto.OperationPrepare
	OperationActivate     = tunproto.OperationActivate
	OperationCleanup      = tunproto.OperationCleanup
	OperationInspectState = tunproto.OperationInspectState
)

type Request = tunproto.Request
type Response = tunproto.Response

func DecodeRequest(reader io.Reader) (Request, error) {
	return tunproto.DecodeRequest(reader)
}

func MarshalRequest(request Request) ([]byte, error) {
	return tunproto.MarshalRequest(request)
}

func EncodeResponse(writer io.Writer, response Response) error {
	return tunproto.EncodeResponse(writer, response)
}

func MarshalResponse(response Response) ([]byte, error) {
	return tunproto.MarshalResponse(response)
}

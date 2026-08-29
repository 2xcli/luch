package tun

import (
	"os"

	"luch/internal/tunproto"
)

const (
	HelperPath       = tunproto.HelperPath
	HelperGroup      = tunproto.HelperGroup
	InterfaceName    = tunproto.InterfaceName
	InterfaceMTU     = tunproto.InterfaceMTU
	RoutePriority    = tunproto.RoutePriority
	ProtocolVersion  = tunproto.ProtocolVersion
	MaxProtocolBytes = tunproto.MaxProtocolBytes
)

type AddressFamilies = tunproto.AddressFamilies
type Plan = tunproto.Plan
type RouteIntent = tunproto.RouteIntent
type State = tunproto.State

type Prepared struct {
	TransactionID  string
	InterfaceIndex int
	Descriptor     *os.File
}

func (p *Prepared) CloseDescriptor() {
	if p == nil || p.Descriptor == nil {
		return
	}
	_ = p.Descriptor.Close()
	p.Descriptor = nil
}

func Routes(families AddressFamilies) []RouteIntent {
	return tunproto.Routes(families)
}

package tunhelper

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	tun "luch/internal/tunproto"
)

const markerPrefix = "luch:tun:v1:"

type Engine struct {
	network network
	openTUN func(uint32) (*os.File, error)
}

func NewEngine() *Engine {
	return &Engine{network: realNetwork{}, openTUN: openTUN}
}

func (e *Engine) Execute(callerUID uint32, request tun.Request) (tun.Response, *os.File, error) {
	response := tun.Response{Version: tun.ProtocolVersion}
	switch request.Operation {
	case tun.OperationInspect:
		response.OK = true
		return response, nil, nil
	case tun.OperationPrepare:
		file, index, err := e.prepare(callerUID, request)
		if err != nil {
			return response, nil, err
		}
		response.OK = true
		response.InterfaceIndex = index
		return response, file, nil
	case tun.OperationActivate:
		if err := e.activate(callerUID, request); err != nil {
			return response, nil, err
		}
		state, err := e.inspect(callerUID, request)
		if err != nil {
			return response, nil, err
		}
		response.OK = true
		response.State = state
		return response, nil, nil
	case tun.OperationCleanup:
		if err := e.cleanup(callerUID, request); err != nil {
			return response, nil, err
		}
		state, err := e.inspect(callerUID, request)
		if err != nil {
			return response, nil, err
		}
		response.OK = true
		response.State = state
		return response, nil, nil
	case tun.OperationInspectState:
		state, err := e.inspect(callerUID, request)
		if err != nil {
			return response, nil, err
		}
		response.OK = true
		response.State = state
		return response, nil, nil
	default:
		return response, nil, errors.New("unsupported helper operation")
	}
}

func (e *Engine) prepare(callerUID uint32, request tun.Request) (_ *os.File, _ int, returnErr error) {
	if err := e.rejectCollisions(request.Families); err != nil {
		return nil, 0, err
	}
	file, err := e.openTUN(callerUID)
	if err != nil {
		return nil, 0, err
	}
	defer func() {
		if returnErr != nil {
			_ = file.Close()
		}
	}()
	link, err := e.network.LinkByName(tun.InterfaceName)
	if err != nil {
		return nil, 0, fmt.Errorf("find prepared TUN: %w", err)
	}
	if link.Type() != "tuntap" || link.Attrs().Name != tun.InterfaceName || link.Attrs().Index < 1 {
		return nil, 0, errors.New("prepared link does not match the fixed TUN contract")
	}
	if err := e.network.LinkSetMTU(link, tun.InterfaceMTU); err != nil {
		return nil, 0, fmt.Errorf("set TUN MTU: %w", err)
	}
	if err := e.network.LinkSetAlias(link, marker(request.TransactionID)); err != nil {
		return nil, 0, fmt.Errorf("mark TUN ownership: %w", err)
	}
	if err := e.network.LinkSetDown(link); err != nil {
		return nil, 0, fmt.Errorf("keep prepared TUN down: %w", err)
	}
	if err := e.verifyLink(callerUID, request.TransactionID, link.Attrs().Index); err != nil {
		return nil, 0, err
	}
	return file, link.Attrs().Index, nil
}

func (e *Engine) activate(callerUID uint32, request tun.Request) (returnErr error) {
	link, err := e.ownedLink(callerUID, request.TransactionID, request.InterfaceIndex)
	if err != nil {
		return err
	}
	if err := e.rejectRouteCollisions(request.Families); err != nil {
		return err
	}
	if err := e.network.LinkSetUp(link); err != nil {
		return fmt.Errorf("raise TUN link: %w", err)
	}
	added := make([]netlink.Route, 0, 4)
	defer func() {
		if returnErr == nil {
			return
		}
		for index := len(added) - 1; index >= 0; index-- {
			_ = e.network.RouteDel(&added[index])
		}
		_ = e.network.LinkSetDown(link)
	}()
	for _, intent := range tun.Routes(request.Families) {
		route := routeFor(link.Attrs().Index, intent.Prefix)
		if err := e.network.RouteAdd(&route); err != nil {
			return fmt.Errorf("add approved TUN route: %w", err)
		}
		added = append(added, route)
	}
	state, err := e.inspect(callerUID, request)
	if err != nil {
		return err
	}
	if err := verifyRouteCounts(request.Families, state); err != nil {
		return err
	}
	return nil
}

func (e *Engine) cleanup(callerUID uint32, request tun.Request) error {
	link, err := e.ownedLink(callerUID, request.TransactionID, request.InterfaceIndex)
	if isLinkNotFound(err) {
		state, inspectErr := e.inspect(callerUID, request)
		if inspectErr != nil {
			return inspectErr
		}
		if state.Clean() {
			return nil
		}
		return errors.New("refuse cleanup because expected TUN identity is absent but conflicting state remains")
	}
	if err != nil {
		return err
	}
	var result error
	for _, intent := range tun.Routes(request.Families) {
		route := routeFor(link.Attrs().Index, intent.Prefix)
		if err := e.network.RouteDel(&route); err != nil && !isRouteNotFound(err) {
			result = errors.Join(result, fmt.Errorf("remove approved TUN route: %w", err))
		}
	}
	if err := e.network.LinkSetDown(link); err != nil {
		result = errors.Join(result, fmt.Errorf("lower TUN link: %w", err))
	}
	return result
}

func (e *Engine) inspect(callerUID uint32, request tun.Request) (tun.State, error) {
	_, err := e.network.LinkByIndex(request.InterfaceIndex)
	if isLinkNotFound(err) {
		return e.inspectWithoutExpectedLink(request.Families)
	}
	if err != nil {
		return tun.State{}, fmt.Errorf("inspect TUN link: %w", err)
	}
	state := tun.State{InterfacePresent: true}
	if err := e.verifyLink(callerUID, request.TransactionID, request.InterfaceIndex); err != nil {
		return state, nil
	}
	state.Owned = true
	routes, err := e.mainRoutes()
	if err != nil {
		return tun.State{}, err
	}
	for _, route := range routes {
		if !isOwnedRoute(route, request.InterfaceIndex) {
			continue
		}
		prefix, ok := prefixFromIPNet(route.Dst)
		if !ok || !isApprovedPrefix(prefix, request.Families) {
			continue
		}
		if prefix.Addr().Is4() {
			state.IPv4Routes++
		} else {
			state.IPv6Routes++
		}
	}
	return state, nil
}

func (e *Engine) inspectWithoutExpectedLink(families tun.AddressFamilies) (tun.State, error) {
	state := tun.State{}
	if link, err := e.network.LinkByName(tun.InterfaceName); err == nil && link != nil {
		state.InterfacePresent = true
	} else if err != nil && !isLinkNotFound(err) {
		return state, fmt.Errorf("inspect fixed TUN name: %w", err)
	}
	routes, err := e.mainRoutes()
	if err != nil {
		return tun.State{}, err
	}
	for _, route := range routes {
		if route.Dst == nil {
			continue
		}
		prefix, ok := prefixFromIPNet(route.Dst)
		if !ok || !isApprovedPrefix(prefix, families) {
			continue
		}
		if prefix.Addr().Is4() {
			state.IPv4Routes++
		} else {
			state.IPv6Routes++
		}
	}
	return state, nil
}

func isOwnedRoute(route netlink.Route, interfaceIndex int) bool {
	if route.Dst == nil {
		return false
	}
	return route.LinkIndex == interfaceIndex &&
		route.Priority == tun.RoutePriority &&
		route.Protocol == netlink.RouteProtocol(unix.RTPROT_STATIC) &&
		route.Table == unix.RT_TABLE_MAIN &&
		route.Type == unix.RTN_UNICAST &&
		route.Scope == routeScope(route.Dst) &&
		route.Gw == nil && route.Src == nil
}

func (e *Engine) rejectCollisions(families tun.AddressFamilies) error {
	if link, err := e.network.LinkByName(tun.InterfaceName); err == nil && link != nil {
		return errors.New("refuse existing luch0 interface")
	} else if err != nil && !isLinkNotFound(err) {
		return fmt.Errorf("inspect existing TUN name: %w", err)
	}
	return e.rejectRouteCollisions(families)
}

func (e *Engine) rejectRouteCollisions(families tun.AddressFamilies) error {
	routes, err := e.mainRoutes()
	if err != nil {
		return err
	}
	for _, route := range routes {
		if route.Dst == nil {
			continue
		}
		prefix, ok := prefixFromIPNet(route.Dst)
		if ok && isApprovedPrefix(prefix, families) {
			return fmt.Errorf("refuse existing route for approved prefix %s", prefix)
		}
	}
	return nil
}

func (e *Engine) ownedLink(callerUID uint32, transactionID string, index int) (netlink.Link, error) {
	if err := e.verifyLink(callerUID, transactionID, index); err != nil {
		return nil, err
	}
	return e.network.LinkByIndex(index)
}

func (e *Engine) verifyLink(callerUID uint32, transactionID string, index int) error {
	link, err := e.network.LinkByIndex(index)
	if err != nil {
		return fmt.Errorf("find owned TUN by index: %w", err)
	}
	attributes := link.Attrs()
	if attributes == nil || attributes.Index != index || attributes.Name != tun.InterfaceName ||
		link.Type() != "tuntap" || attributes.Alias != marker(transactionID) || attributes.MTU != tun.InterfaceMTU {
		return errors.New("TUN link ownership does not match the transaction")
	}
	tuntap, ok := link.(*netlink.Tuntap)
	if !ok || tuntap.Mode != netlink.TUNTAP_MODE_TUN ||
		tuntap.Flags&netlink.TUNTAP_NO_PI == 0 || !tuntap.NonPersist {
		return errors.New("TUN link flags do not match the fixed contract")
	}
	if tuntap.Owner != callerUID {
		return errors.New("TUN link owner does not match the caller")
	}
	return nil
}

func (e *Engine) mainRoutes() ([]netlink.Route, error) {
	routes, err := e.network.RouteListFiltered(
		netlink.FAMILY_ALL,
		&netlink.Route{Table: unix.RT_TABLE_MAIN},
		netlink.RT_FILTER_TABLE,
	)
	if err != nil {
		return nil, fmt.Errorf("inspect main route table: %w", err)
	}
	return routes, nil
}

func routeFor(index int, prefix netip.Prefix) netlink.Route {
	destination := ipNet(prefix)
	return netlink.Route{
		LinkIndex: index,
		Scope:     routeScope(destination),
		Dst:       destination,
		Protocol:  netlink.RouteProtocol(unix.RTPROT_STATIC),
		Priority:  tun.RoutePriority,
		Table:     unix.RT_TABLE_MAIN,
		Type:      unix.RTN_UNICAST,
	}
}

func routeScope(destination *net.IPNet) netlink.Scope {
	if destination != nil && destination.IP.To4() == nil {
		return netlink.SCOPE_UNIVERSE
	}
	return netlink.SCOPE_LINK
}

func ipNet(prefix netip.Prefix) *net.IPNet {
	prefix = prefix.Masked()
	bits := 128
	if prefix.Addr().Is4() {
		bits = 32
	}
	return &net.IPNet{IP: net.IP(prefix.Addr().AsSlice()), Mask: net.CIDRMask(prefix.Bits(), bits)}
}

func prefixFromIPNet(network *net.IPNet) (netip.Prefix, bool) {
	address, ok := netip.AddrFromSlice(network.IP)
	if !ok {
		return netip.Prefix{}, false
	}
	ones, bits := network.Mask.Size()
	if ones < 0 || (bits != 32 && bits != 128) {
		return netip.Prefix{}, false
	}
	if bits == 32 {
		address = address.Unmap()
	}
	return netip.PrefixFrom(address, ones).Masked(), true
}

func isApprovedPrefix(prefix netip.Prefix, families tun.AddressFamilies) bool {
	for _, intent := range tun.Routes(families) {
		if prefix == intent.Prefix {
			return true
		}
	}
	return false
}

func verifyRouteCounts(families tun.AddressFamilies, state tun.State) error {
	expected4, expected6 := 0, 0
	if families.IPv4 {
		expected4 = 2
	}
	if families.IPv6 {
		expected6 = 2
	}
	if state.IPv4Routes != expected4 || state.IPv6Routes != expected6 {
		return errors.New("approved TUN routes are incomplete")
	}
	return nil
}

func marker(transactionID string) string {
	return markerPrefix + transactionID
}

func isLinkNotFound(err error) bool {
	var notFound netlink.LinkNotFoundError
	return errors.As(err, &notFound) || errors.Is(err, unix.ENODEV) || errors.Is(err, unix.ENOENT)
}

func isRouteNotFound(err error) bool {
	return errors.Is(err, unix.ESRCH) || errors.Is(err, unix.ENOENT)
}

func openTUN(ownerUID uint32) (*os.File, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open TUN device: %w", err)
	}
	fail := func(err error) (*os.File, error) {
		_ = unix.Close(fd)
		return nil, err
	}
	request, err := unix.NewIfreq(tun.InterfaceName)
	if err != nil {
		return fail(fmt.Errorf("build TUN request: %w", err))
	}
	request.SetUint16(uint16(unix.IFF_TUN | unix.IFF_NO_PI))
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, request); err != nil {
		return fail(fmt.Errorf("create non-persistent TUN: %w", err))
	}
	if request.Name() != tun.InterfaceName {
		return fail(errors.New("kernel returned an unexpected TUN name"))
	}
	if err := unix.IoctlSetInt(fd, unix.TUNSETOWNER, int(ownerUID)); err != nil {
		return fail(fmt.Errorf("set TUN owner: %w", err))
	}
	return os.NewFile(uintptr(fd), tun.InterfaceName), nil
}

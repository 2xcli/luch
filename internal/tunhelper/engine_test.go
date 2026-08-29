package tunhelper

import (
	"errors"
	"net/netip"
	"os"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	tun "luch/internal/tunproto"
)

const helperTestTransaction = "0123456789abcdef0123456789abcdef"

type fakeNetwork struct {
	link      *netlink.Tuntap
	routes    []netlink.Route
	addCalls  int
	failAddAt int
	linkIsUp  bool
}

func (f *fakeNetwork) LinkByName(name string) (netlink.Link, error) {
	if f.link == nil || f.link.Name != name {
		return nil, unix.ENODEV
	}
	return f.link, nil
}

func (f *fakeNetwork) LinkByIndex(index int) (netlink.Link, error) {
	if f.link == nil || f.link.Index != index {
		return nil, unix.ENODEV
	}
	return f.link, nil
}

func (f *fakeNetwork) LinkSetAlias(link netlink.Link, alias string) error {
	link.Attrs().Alias = alias
	return nil
}

func (f *fakeNetwork) LinkSetMTU(link netlink.Link, mtu int) error {
	link.Attrs().MTU = mtu
	return nil
}

func (f *fakeNetwork) LinkSetDown(netlink.Link) error {
	f.linkIsUp = false
	return nil
}

func (f *fakeNetwork) LinkSetUp(netlink.Link) error {
	f.linkIsUp = true
	return nil
}

func (f *fakeNetwork) RouteListFiltered(int, *netlink.Route, uint64) ([]netlink.Route, error) {
	return append([]netlink.Route(nil), f.routes...), nil
}

func (f *fakeNetwork) RouteAdd(route *netlink.Route) error {
	f.addCalls++
	if f.failAddAt == f.addCalls {
		return errors.New("injected route add failure")
	}
	f.routes = append(f.routes, *route)
	return nil
}

func (f *fakeNetwork) RouteDel(route *netlink.Route) error {
	for index, existing := range f.routes {
		if sameRoute(existing, *route) {
			f.routes = append(f.routes[:index], f.routes[index+1:]...)
			return nil
		}
	}
	return unix.ESRCH
}

func TestEnginePrepareActivateInspectAndCleanup(t *testing.T) {
	uid := uint32(os.Getuid())
	network := newFakeNetwork(uid)
	engine := fakeEngine(network)
	prepare := tun.Request{
		Version: tun.ProtocolVersion, Operation: tun.OperationPrepare,
		TransactionID: helperTestTransaction, Families: tun.AddressFamilies{IPv4: true, IPv6: true},
	}
	response, descriptor, err := engine.Execute(uid, prepare)
	if err != nil {
		t.Fatal(err)
	}
	defer descriptor.Close()
	if !response.OK || response.InterfaceIndex != 7 || network.link.Alias != marker(helperTestTransaction) || network.linkIsUp {
		t.Fatalf("prepare response=%+v link=%+v up=%v", response, network.link, network.linkIsUp)
	}
	request := tun.Request{
		Version: tun.ProtocolVersion, Operation: tun.OperationActivate,
		TransactionID: helperTestTransaction, InterfaceIndex: 7,
		Families: tun.AddressFamilies{IPv4: true, IPv6: true},
	}
	response, _, err = engine.Execute(uid, request)
	if err != nil {
		t.Fatal(err)
	}
	if !response.OK || !response.State.Owned || response.State.IPv4Routes != 2 || response.State.IPv6Routes != 2 || !network.linkIsUp {
		t.Fatalf("activate response=%+v routes=%+v up=%v", response, network.routes, network.linkIsUp)
	}
	request.Operation = tun.OperationCleanup
	response, _, err = engine.Execute(uid, request)
	if err != nil {
		t.Fatal(err)
	}
	if !response.OK || len(network.routes) != 0 || network.linkIsUp {
		t.Fatalf("cleanup response=%+v routes=%+v up=%v", response, network.routes, network.linkIsUp)
	}
}

func TestEngineActivationRollsBackPartialRoutes(t *testing.T) {
	uid := uint32(os.Getuid())
	network := newFakeNetwork(uid)
	engine := fakeEngine(network)
	prepare := tun.Request{
		Version: tun.ProtocolVersion, Operation: tun.OperationPrepare,
		TransactionID: helperTestTransaction, Families: tun.AddressFamilies{IPv4: true},
	}
	_, descriptor, err := engine.Execute(uid, prepare)
	if err != nil {
		t.Fatal(err)
	}
	defer descriptor.Close()
	network.failAddAt = 2
	_, _, err = engine.Execute(uid, tun.Request{
		Version: tun.ProtocolVersion, Operation: tun.OperationActivate,
		TransactionID: helperTestTransaction, InterfaceIndex: 7,
		Families: tun.AddressFamilies{IPv4: true},
	})
	if err == nil {
		t.Fatal("partial route failure returned success")
	}
	if len(network.routes) != 0 || network.linkIsUp {
		t.Fatalf("partial activation left routes=%+v up=%v", network.routes, network.linkIsUp)
	}
}

func TestEngineRefusesCollisionsAndUnownedCleanup(t *testing.T) {
	uid := uint32(os.Getuid())
	network := newFakeNetwork(uid)
	network.routes = append(network.routes, routeFor(99, tun.Routes(tun.AddressFamilies{IPv4: true})[0].Prefix))
	engine := fakeEngine(network)
	_, descriptor, err := engine.Execute(uid, tun.Request{
		Version: tun.ProtocolVersion, Operation: tun.OperationPrepare,
		TransactionID: helperTestTransaction, Families: tun.AddressFamilies{IPv4: true},
	})
	if descriptor != nil {
		descriptor.Close()
	}
	if err == nil {
		t.Fatal("route collision was accepted")
	}

	network.routes = nil
	network.link = preparedLink()
	network.link.Alias = "another-owner"
	_, _, err = engine.Execute(uid, tun.Request{
		Version: tun.ProtocolVersion, Operation: tun.OperationCleanup,
		TransactionID: helperTestTransaction, InterfaceIndex: 7,
		Families: tun.AddressFamilies{IPv4: true},
	})
	if err == nil {
		t.Fatal("unowned cleanup was accepted")
	}
}

func TestEngineRefusesWrongCallerIndexAndFlags(t *testing.T) {
	uid := uint32(os.Getuid())
	tests := map[string]func(*netlink.Tuntap) (uint32, int){
		"caller": func(link *netlink.Tuntap) (uint32, int) {
			link.Owner = uid + 1
			return uid, link.Index
		},
		"index": func(link *netlink.Tuntap) (uint32, int) {
			return uid, link.Index + 1
		},
		"flags": func(link *netlink.Tuntap) (uint32, int) {
			link.Flags = 0
			return uid, link.Index
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			network := newFakeNetwork(uid)
			network.link = preparedLink()
			network.link.Owner = uid
			network.link.MTU = tun.InterfaceMTU
			network.link.Alias = marker(helperTestTransaction)
			caller, index := mutate(network.link)
			_, _, err := fakeEngine(network).Execute(caller, tun.Request{
				Version: tun.ProtocolVersion, Operation: tun.OperationCleanup,
				TransactionID: helperTestTransaction, InterfaceIndex: index,
				Families: tun.AddressFamilies{IPv4: true},
			})
			if err == nil {
				t.Fatal("unowned cleanup was accepted")
			}
		})
	}
}

func TestEngineCleanupPreservesUnrelatedRoutes(t *testing.T) {
	uid := uint32(os.Getuid())
	network := newFakeNetwork(uid)
	engine := fakeEngine(network)
	prepare := tun.Request{
		Version: tun.ProtocolVersion, Operation: tun.OperationPrepare,
		TransactionID: helperTestTransaction, Families: tun.AddressFamilies{IPv4: true},
	}
	response, descriptor, err := engine.Execute(uid, prepare)
	if err != nil {
		t.Fatal(err)
	}
	defer descriptor.Close()
	request := tun.Request{
		Version: tun.ProtocolVersion, Operation: tun.OperationActivate,
		TransactionID: helperTestTransaction, InterfaceIndex: response.InterfaceIndex,
		Families: tun.AddressFamilies{IPv4: true},
	}
	if _, _, err := engine.Execute(uid, request); err != nil {
		t.Fatal(err)
	}
	unrelated := routeFor(99, netip.MustParsePrefix("192.0.2.0/24"))
	network.routes = append(network.routes, unrelated)
	request.Operation = tun.OperationCleanup
	if _, _, err := engine.Execute(uid, request); err != nil {
		t.Fatal(err)
	}
	if len(network.routes) != 1 || !sameRoute(network.routes[0], unrelated) {
		t.Fatalf("cleanup changed unrelated routes: %+v", network.routes)
	}
}

func newFakeNetwork(_ uint32) *fakeNetwork {
	return &fakeNetwork{}
}

func fakeEngine(network *fakeNetwork) *Engine {
	return &Engine{
		network: network,
		openTUN: func(uid uint32) (*os.File, error) {
			read, write, err := os.Pipe()
			if err != nil {
				return nil, err
			}
			_ = write.Close()
			network.link = preparedLink()
			network.link.Owner = uid
			return read, nil
		},
	}
}

func preparedLink() *netlink.Tuntap {
	return &netlink.Tuntap{
		LinkAttrs:  netlink.LinkAttrs{Name: tun.InterfaceName, Index: 7},
		Mode:       netlink.TUNTAP_MODE_TUN,
		Flags:      netlink.TUNTAP_NO_PI,
		NonPersist: true,
	}
}

func sameRoute(left, right netlink.Route) bool {
	if left.LinkIndex != right.LinkIndex || left.Priority != right.Priority || left.Protocol != right.Protocol || left.Table != right.Table {
		return false
	}
	if left.Dst == nil || right.Dst == nil {
		return left.Dst == nil && right.Dst == nil
	}
	return left.Dst.String() == right.Dst.String()
}

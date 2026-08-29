package tunhelper

import (
	"os"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	tun "luch/internal/tunproto"
)

func TestNamespaceTUNLifecycle(t *testing.T) {
	if os.Getenv("LUCH_TUN_NAMESPACE") != "1" {
		t.Skip("run only inside a disposable user and network namespace")
	}
	uid := uint32(os.Getuid())
	engine := NewEngine()
	families := tun.AddressFamilies{IPv4: true, IPv6: true}
	prepare := tun.Request{
		Version: tun.ProtocolVersion, Operation: tun.OperationPrepare,
		TransactionID: helperTestTransaction, Families: families,
	}
	response, descriptor, err := engine.Execute(uid, prepare)
	if err != nil {
		t.Fatal(err)
	}
	if descriptor == nil || !response.OK || response.InterfaceIndex < 1 {
		t.Fatalf("prepare response=%+v descriptor=%v", response, descriptor)
	}
	prepared := tun.Request{
		Version: tun.ProtocolVersion, TransactionID: helperTestTransaction,
		InterfaceIndex: response.InterfaceIndex, Families: families,
	}
	prepared.Operation = tun.OperationActivate
	response, _, err = engine.Execute(uid, prepared)
	if err != nil {
		if routes, inspectErr := engine.mainRoutes(); inspectErr == nil {
			t.Logf("main routes after activation failure: %+v", routes)
		}
		descriptor.Close()
		t.Fatal(err)
	}
	if !response.State.Owned || response.State.IPv4Routes != 2 || response.State.IPv6Routes != 2 {
		descriptor.Close()
		t.Fatalf("active state=%+v", response.State)
	}
	prepared.Operation = tun.OperationCleanup
	response, _, err = engine.Execute(uid, prepared)
	if err != nil {
		descriptor.Close()
		t.Fatal(err)
	}
	if response.State.IPv4Routes != 0 || response.State.IPv6Routes != 0 {
		descriptor.Close()
		t.Fatalf("cleanup state=%+v", response.State)
	}
	if err := descriptor.Close(); err != nil {
		t.Fatal(err)
	}
	prepared.Operation = tun.OperationInspectState
	deadline := time.Now().Add(time.Second)
	for {
		response, _, err = engine.Execute(uid, prepared)
		if err != nil {
			t.Fatal(err)
		}
		if response.State.Clean() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("TUN state remained after descriptor close: %+v", response.State)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestNamespaceRouteOwnershipRoundTrip(t *testing.T) {
	if os.Getenv("LUCH_TUN_NAMESPACE") != "1" {
		t.Skip("run only inside a disposable user and network namespace")
	}
	uid := uint32(os.Getuid())
	engine := NewEngine()
	families := tun.AddressFamilies{IPv4: true, IPv6: true}
	response, descriptor, err := engine.Execute(uid, tun.Request{
		Version: tun.ProtocolVersion, Operation: tun.OperationPrepare,
		TransactionID: helperTestTransaction, Families: families,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer descriptor.Close()
	link, err := engine.network.LinkByIndex(response.InterfaceIndex)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.network.LinkSetUp(link); err != nil {
		t.Fatal(err)
	}
	added := make([]netlink.Route, 0, 4)
	for _, intent := range tun.Routes(families) {
		route := routeFor(response.InterfaceIndex, intent.Prefix)
		if err := engine.network.RouteAdd(&route); err != nil {
			t.Fatal(err)
		}
		added = append(added, route)
	}
	defer func() {
		for index := len(added) - 1; index >= 0; index-- {
			_ = engine.network.RouteDel(&added[index])
		}
	}()
	routes, err := engine.mainRoutes()
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range added {
		found := false
		for _, candidate := range routes {
			if candidate.Dst != nil && candidate.Dst.String() == expected.Dst.String() {
				found = true
				if !isOwnedRoute(candidate, response.InterfaceIndex) {
					t.Fatalf(
						"kernel route does not match ownership contract: index=%d priority=%d protocol=%d table=%d type=%d scope=%d dst=%v gw=%v src=%v",
						candidate.LinkIndex, candidate.Priority, candidate.Protocol, candidate.Table,
						candidate.Type, candidate.Scope, candidate.Dst, candidate.Gw, candidate.Src,
					)
				}
				break
			}
		}
		if !found {
			t.Fatalf("route %s was not returned: %+v", expected.Dst, routes)
		}
	}
}

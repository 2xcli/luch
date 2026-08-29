package tun

import (
	"context"
	"errors"
	"net"
	"reflect"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

type fakeRouteReader struct {
	ipv4  []netlink.Route
	ipv6  []netlink.Route
	links map[int]netlink.Link
}

func (f fakeRouteReader) RouteListFiltered(family int, _ *netlink.Route, _ uint64) ([]netlink.Route, error) {
	if family == netlink.FAMILY_V4 {
		return f.ipv4, nil
	}
	return f.ipv6, nil
}

func (f fakeRouteReader) LinkByIndex(index int) (netlink.Link, error) {
	link, ok := f.links[index]
	if !ok {
		return nil, unix.ENODEV
	}
	return link, nil
}

func TestBackendPreflightDiscoversUsableFamiliesAndBinding(t *testing.T) {
	reader := fakeRouteReader{
		ipv4: []netlink.Route{{LinkIndex: 2, Priority: 100, Type: unix.RTN_UNICAST}},
		ipv6: []netlink.Route{{LinkIndex: 2, Priority: 200, Type: unix.RTN_UNICAST}},
		links: map[int]netlink.Link{2: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{
			Index: 2, Name: "eth0", Flags: net.FlagUp,
		}}},
	}
	var families []int
	backend := &Backend{
		routes: reader,
		bindInterface: func(family int, name string) error {
			if name != "eth0" {
				t.Fatalf("interface = %q", name)
			}
			families = append(families, family)
			return nil
		},
	}
	plan, err := backend.Preflight(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !plan.Families.IPv4 || !plan.Families.IPv6 || plan.PhysicalIndex != 2 || plan.PhysicalInterface != "eth0" {
		t.Fatalf("plan = %+v", plan)
	}
	if !reflect.DeepEqual(families, []int{unix.AF_INET, unix.AF_INET6}) {
		t.Fatalf("binding families = %v", families)
	}
}

func TestDiscoverPlanRejectsAmbiguousOrDifferentDefaultInterfaces(t *testing.T) {
	tests := map[string]fakeRouteReader{
		"ambiguous IPv4": {
			ipv4: []netlink.Route{
				{LinkIndex: 2, Priority: 100, Type: unix.RTN_UNICAST},
				{LinkIndex: 3, Priority: 100, Type: unix.RTN_UNICAST},
			},
		},
		"different families": {
			ipv4: []netlink.Route{{LinkIndex: 2, Type: unix.RTN_UNICAST}},
			ipv6: []netlink.Route{{LinkIndex: 3, Type: unix.RTN_UNICAST}},
		},
	}
	for name, reader := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := discoverPlan(reader); err == nil {
				t.Fatal("unsafe default-route plan was accepted")
			}
		})
	}
}

func TestBackendPreflightPropagatesBindFailure(t *testing.T) {
	reader := fakeRouteReader{
		ipv4: []netlink.Route{{LinkIndex: 2, Type: unix.RTN_UNICAST}},
		links: map[int]netlink.Link{2: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{
			Index: 2, Name: "eth0", Flags: net.FlagUp,
		}}},
	}
	backend := &Backend{routes: reader, bindInterface: func(int, string) error { return unix.EPERM }}
	if _, err := backend.Preflight(context.Background()); !errors.Is(err, unix.EPERM) {
		t.Fatalf("preflight error = %v", err)
	}
}

func TestTransactionIDMatchesProtocolContract(t *testing.T) {
	value, err := newTransactionID()
	if err != nil {
		t.Fatal(err)
	}
	if err := validateTransactionIDForTest(value); err != nil {
		t.Fatal(err)
	}
}

func validateTransactionIDForTest(value string) error {
	request := Request{
		Version: ProtocolVersion, Operation: OperationPrepare,
		TransactionID: value, Families: AddressFamilies{IPv4: true},
	}
	_, err := MarshalRequest(request)
	return err
}

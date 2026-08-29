package tun

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

type fakeResidueReader struct {
	link   netlink.Link
	routes map[int][]netlink.Route
}

type fakeObserverHelper struct {
	state State
	err   error
}

func (h fakeObserverHelper) VerifyInstallation() error     { return h.err }
func (h fakeObserverHelper) Inspect(context.Context) error { return h.err }
func (h fakeObserverHelper) Prepare(context.Context, string, AddressFamilies) (Prepared, error) {
	return Prepared{}, h.err
}
func (h fakeObserverHelper) Activate(context.Context, Prepared, AddressFamilies) (State, error) {
	return h.state, h.err
}
func (h fakeObserverHelper) Cleanup(context.Context, Prepared, AddressFamilies) (State, error) {
	return h.state, h.err
}
func (h fakeObserverHelper) InspectState(context.Context, Prepared, AddressFamilies) (State, error) {
	return h.state, h.err
}

func (r fakeResidueReader) LinkByName(string) (netlink.Link, error) {
	if r.link == nil {
		return nil, netlink.LinkNotFoundError{}
	}
	return r.link, nil
}

func (r fakeResidueReader) RouteListFiltered(family int, _ *netlink.Route, _ uint64) ([]netlink.Route, error) {
	return r.routes[family], nil
}

func TestObserverClassifiesCleanStaleAndSuspiciousStateWithoutMutation(t *testing.T) {
	observer := &Observer{reader: fakeResidueReader{routes: map[int][]netlink.Route{}}}
	clean, err := observer.Observe(context.Background(), nil)
	if err != nil || clean.Kind != ResidueNone {
		t.Fatalf("clean observation = %+v, %v", clean, err)
	}
	evidence := &RecoveryEvidence{
		TransactionID: "00112233445566778899aabbccddeeff", InterfaceIndex: 9,
		Families: AddressFamilies{IPv4: true},
	}
	stale, err := observer.Observe(context.Background(), evidence)
	if err != nil || stale.Kind != ResidueStale || !stale.RecordPresent {
		t.Fatalf("stale observation = %+v, %v", stale, err)
	}
	observer.reader = fakeResidueReader{
		link: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: InterfaceName, Index: 12, Flags: net.FlagUp}},
		routes: map[int][]netlink.Route{
			netlink.FAMILY_V4: {{Dst: prefixIPNet(netip.MustParsePrefix("0.0.0.0/1")), Table: unix.RT_TABLE_MAIN}},
		},
	}
	suspicious, err := observer.Observe(context.Background(), nil)
	if err != nil || suspicious.Kind != ResidueSuspicious || !suspicious.InterfacePresent || suspicious.IPv4Routes != 1 {
		t.Fatalf("suspicious observation = %+v, %v", suspicious, err)
	}
}

func TestObserverReturnsInspectionFailure(t *testing.T) {
	observer := &Observer{reader: failingResidueReader{}}
	if _, err := observer.Observe(context.Background(), nil); err == nil {
		t.Fatal("residue inspection failure was hidden")
	}
}

func TestObserverCallsExactOwnershipValidatorBeforeReportingOwnedResidue(t *testing.T) {
	reader := fakeResidueReader{
		link: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: InterfaceName, Index: 7, Flags: net.FlagUp}},
		routes: map[int][]netlink.Route{
			netlink.FAMILY_V4: {
				{Dst: prefixIPNet(netip.MustParsePrefix("0.0.0.0/1")), Table: unix.RT_TABLE_MAIN},
				{Dst: prefixIPNet(netip.MustParsePrefix("128.0.0.0/1")), Table: unix.RT_TABLE_MAIN},
			},
		},
	}
	observer := &Observer{
		reader: reader,
		client: fakeObserverHelper{state: State{
			InterfacePresent: true, Owned: true, IPv4Routes: 2,
		}},
	}
	result, err := observer.Observe(context.Background(), &RecoveryEvidence{
		TransactionID:  "00112233445566778899aabbccddeeff",
		InterfaceIndex: 7,
		Families:       AddressFamilies{IPv4: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Kind != ResidueOwned || !result.OwnershipVerified {
		t.Fatalf("owned observation = %+v", result)
	}
	observer.client = fakeObserverHelper{err: errors.New("helper unavailable")}
	result, err = observer.Observe(context.Background(), &RecoveryEvidence{
		TransactionID:  "00112233445566778899aabbccddeeff",
		InterfaceIndex: 7,
		Families:       AddressFamilies{IPv4: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Kind != ResidueSuspicious || result.OwnershipVerified {
		t.Fatalf("unverified observation = %+v", result)
	}
}

type failingResidueReader struct{}

func (failingResidueReader) LinkByName(string) (netlink.Link, error) {
	return nil, errors.New("failed")
}
func (failingResidueReader) RouteListFiltered(int, *netlink.Route, uint64) ([]netlink.Route, error) {
	return nil, errors.New("failed")
}

func prefixIPNet(prefix netip.Prefix) *net.IPNet {
	bits := 128
	if prefix.Addr().Is4() {
		bits = 32
	}
	return &net.IPNet{IP: net.IP(prefix.Addr().AsSlice()), Mask: net.CIDRMask(prefix.Bits(), bits)}
}

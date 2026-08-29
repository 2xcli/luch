package tun

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

type ResidueKind string

const (
	ResidueNone       ResidueKind = "none"
	ResidueStale      ResidueKind = "stale-record"
	ResidueOwned      ResidueKind = "owned"
	ResidueSuspicious ResidueKind = "suspicious"
)

type RecoveryEvidence struct {
	TransactionID  string
	InterfaceIndex int
	Families       AddressFamilies
}

type ResidueObservation struct {
	Kind              ResidueKind
	RecordPresent     bool
	InterfacePresent  bool
	IPv4Routes        int
	IPv6Routes        int
	OwnershipVerified bool
}

type residueReader interface {
	LinkByName(string) (netlink.Link, error)
	RouteListFiltered(int, *netlink.Route, uint64) ([]netlink.Route, error)
}

type Observer struct {
	client helperClient
	reader residueReader
}

func NewObserver(client *Client) *Observer {
	return &Observer{client: client, reader: residueSystem{}}
}

// Observe is read-only. Recovery evidence narrows exact ownership inspection,
// but never authorizes cleanup by itself.
func (o *Observer) Observe(ctx context.Context, evidence *RecoveryEvidence) (ResidueObservation, error) {
	if o == nil || o.reader == nil {
		return ResidueObservation{}, errors.New("TUN residue observer is unavailable")
	}
	observation, err := observeFixedState(o.reader)
	if err != nil {
		return ResidueObservation{}, err
	}
	observation.RecordPresent = evidence != nil
	if !observation.InterfacePresent && observation.IPv4Routes == 0 && observation.IPv6Routes == 0 {
		if evidence != nil {
			observation.Kind = ResidueStale
		} else {
			observation.Kind = ResidueNone
		}
		return observation, nil
	}
	observation.Kind = ResidueSuspicious
	if evidence == nil || o.client == nil {
		return observation, nil
	}
	if err := evidence.Families.Validate(); err != nil || evidence.InterfaceIndex < 1 || evidence.TransactionID == "" {
		return observation, nil
	}
	if err := o.client.VerifyInstallation(); err != nil {
		return observation, nil
	}
	exact, err := o.client.InspectState(ctx, Prepared{
		TransactionID: evidence.TransactionID, InterfaceIndex: evidence.InterfaceIndex,
	}, evidence.Families)
	if err != nil {
		return observation, nil
	}
	if exact.InterfacePresent && exact.Owned &&
		exact.IPv4Routes == observation.IPv4Routes && exact.IPv6Routes == observation.IPv6Routes {
		observation.Kind = ResidueOwned
		observation.OwnershipVerified = true
	}
	return observation, nil
}

type residueSystem struct{}

func (residueSystem) LinkByName(name string) (netlink.Link, error) {
	return netlink.LinkByName(name)
}

func (residueSystem) RouteListFiltered(family int, route *netlink.Route, mask uint64) ([]netlink.Route, error) {
	return netlink.RouteListFiltered(family, route, mask)
}

func observeFixedState(reader residueReader) (ResidueObservation, error) {
	result := ResidueObservation{}
	if link, err := reader.LinkByName(InterfaceName); err == nil && link != nil {
		result.InterfacePresent = true
	} else if err != nil && !residueLinkNotFound(err) {
		return ResidueObservation{}, fmt.Errorf("inspect fixed TUN interface: %w", err)
	}
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		routes, err := reader.RouteListFiltered(
			family,
			&netlink.Route{Table: unix.RT_TABLE_MAIN},
			netlink.RT_FILTER_TABLE,
		)
		if err != nil {
			return ResidueObservation{}, fmt.Errorf("inspect main-table TUN route prefixes: %w", err)
		}
		for _, route := range routes {
			if route.Dst == nil {
				continue
			}
			prefix, ok := netipPrefix(route)
			if !ok || !approvedResiduePrefix(prefix) {
				continue
			}
			if prefix.Addr().Is4() {
				result.IPv4Routes++
			} else {
				result.IPv6Routes++
			}
		}
	}
	return result, nil
}

func netipPrefix(route netlink.Route) (netip.Prefix, bool) {
	if route.Dst == nil {
		return netip.Prefix{}, false
	}
	ones, bits := route.Dst.Mask.Size()
	if ones < 0 || (bits != 32 && bits != 128) {
		return netip.Prefix{}, false
	}
	address, ok := netip.AddrFromSlice(route.Dst.IP)
	if !ok {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(address.Unmap(), ones), true
}

func approvedResiduePrefix(prefix netip.Prefix) bool {
	for _, route := range Routes(AddressFamilies{IPv4: true, IPv6: true}) {
		if route.Prefix == prefix {
			return true
		}
	}
	return false
}

func residueLinkNotFound(err error) bool {
	var notFound netlink.LinkNotFoundError
	return errors.As(err, &notFound) || errors.Is(err, unix.ENODEV)
}

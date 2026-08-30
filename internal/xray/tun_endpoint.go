package xray

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sort"

	"luch/internal/domain"
	"luch/internal/protocol/vless"
)

const maxTUNServerAddresses = 32

// TUNIPFamilies describes the physical address families available before TUN
// route activation. It is deliberately independent from the privileged TUN
// protocol.
type TUNIPFamilies struct {
	IPv4 bool
	IPv6 bool
}

// TUNServerResolution is an immutable, pre-route DNS answer for the selected
// VLESS server. The renderer verifies that Domain still matches the decoded
// endpoint before using Addresses.
type TUNServerResolution struct {
	Domain    string
	Addresses []netip.Addr
}

type tunNameResolver interface {
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}

// ResolveTUNServer resolves a domain-form selected VLESS server while the
// original host routes are still active. Literal IP endpoints need no pin.
func ResolveTUNServer(
	ctx context.Context,
	endpoint domain.Endpoint,
	families TUNIPFamilies,
) (*TUNServerResolution, error) {
	return resolveTUNServer(ctx, endpoint, families, net.DefaultResolver)
}

func resolveTUNServer(
	ctx context.Context,
	endpoint domain.Endpoint,
	families TUNIPFamilies,
	resolver tunNameResolver,
) (*TUNServerResolution, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !families.IPv4 && !families.IPv6 {
		return nil, errors.New("TUN server resolution requires an address family")
	}
	if endpoint.Protocol != domain.ProtocolVLESS {
		return nil, errors.New("selected protocol cannot be resolved for TUN")
	}
	config, err := vless.Decode(endpoint.Link)
	if err != nil {
		return nil, errors.New("decode selected VLESS endpoint for TUN resolution")
	}
	if address, parseErr := netip.ParseAddr(config.Address); parseErr == nil {
		address = address.Unmap()
		if !tunFamilyAllows(families, address) {
			return nil, errors.New("selected TUN server IP has no usable physical address family")
		}
		return nil, nil
	}
	if resolver == nil {
		return nil, errors.New("TUN server name resolver is unavailable")
	}

	network := "ip"
	if families.IPv4 && !families.IPv6 {
		network = "ip4"
	} else if families.IPv6 && !families.IPv4 {
		network = "ip6"
	}
	addresses, err := resolver.LookupNetIP(ctx, network, config.Address)
	if err != nil {
		if contextErr := ctx.Err(); contextErr != nil {
			return nil, contextErr
		}
		return nil, errors.New("selected TUN server name lookup failed")
	}
	addresses = normalizeTUNServerAddresses(addresses, families)
	if len(addresses) == 0 {
		return nil, errors.New("selected TUN server name returned no usable addresses")
	}
	if len(addresses) > maxTUNServerAddresses {
		return nil, errors.New("selected TUN server name returned too many addresses")
	}
	return &TUNServerResolution{Domain: config.Address, Addresses: addresses}, nil
}

func normalizeTUNServerAddresses(addresses []netip.Addr, families TUNIPFamilies) []netip.Addr {
	result := make([]netip.Addr, 0, len(addresses))
	for _, address := range addresses {
		if !address.IsValid() || address.Zone() != "" {
			continue
		}
		address = address.Unmap()
		if tunFamilyAllows(families, address) {
			result = append(result, address)
		}
	}
	sort.Slice(result, func(left, right int) bool {
		return result[left].Compare(result[right]) < 0
	})
	unique := result[:0]
	for _, address := range result {
		if len(unique) == 0 || unique[len(unique)-1] != address {
			unique = append(unique, address)
		}
	}
	return unique
}

func tunFamilyAllows(families TUNIPFamilies, address netip.Addr) bool {
	return address.Is4() && families.IPv4 || address.Is6() && families.IPv6
}

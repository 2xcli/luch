package tun

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

type helperClient interface {
	VerifyInstallation() error
	Inspect(context.Context) error
	Prepare(context.Context, string, AddressFamilies) (Prepared, error)
	Activate(context.Context, Prepared, AddressFamilies) (State, error)
	Cleanup(context.Context, Prepared, AddressFamilies) (State, error)
	InspectState(context.Context, Prepared, AddressFamilies) (State, error)
}

type routeReader interface {
	RouteListFiltered(int, *netlink.Route, uint64) ([]netlink.Route, error)
	LinkByIndex(int) (netlink.Link, error)
}

type Backend struct {
	client        helperClient
	routes        routeReader
	bindInterface func(int, string) error
	transactionID func() (string, error)
}

func NewBackend(client *Client) *Backend {
	return &Backend{
		client: client, routes: systemRoutes{}, bindInterface: preflightBindInterface,
		transactionID: newTransactionID,
	}
}

func (b *Backend) Preflight(ctx context.Context) (Plan, error) {
	if b == nil || b.routes == nil || b.bindInterface == nil {
		return Plan{}, errors.New("TUN backend is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return Plan{}, err
	}
	plan, err := discoverPlan(b.routes)
	if err != nil {
		return Plan{}, err
	}
	if plan.Families.IPv4 {
		if err := ctx.Err(); err != nil {
			return Plan{}, err
		}
		if err := b.bindInterface(unix.AF_INET, plan.PhysicalInterface); err != nil {
			return Plan{}, fmt.Errorf("preflight IPv4 physical-interface binding: %w", err)
		}
	}
	if plan.Families.IPv6 {
		if err := ctx.Err(); err != nil {
			return Plan{}, err
		}
		if err := b.bindInterface(unix.AF_INET6, plan.PhysicalInterface); err != nil {
			return Plan{}, fmt.Errorf("preflight IPv6 physical-interface binding: %w", err)
		}
	}
	return plan, nil
}

func (b *Backend) Prepare(ctx context.Context, plan Plan) (Prepared, error) {
	if b == nil || b.client == nil || b.transactionID == nil {
		return Prepared{}, errors.New("TUN helper client is unavailable")
	}
	if err := b.client.VerifyInstallation(); err != nil {
		return Prepared{}, err
	}
	if err := b.client.Inspect(ctx); err != nil {
		return Prepared{}, err
	}
	transactionID, err := b.transactionID()
	if err != nil {
		return Prepared{}, err
	}
	return b.client.Prepare(ctx, transactionID, plan.Families)
}

func (b *Backend) Activate(ctx context.Context, prepared Prepared, plan Plan) error {
	_, err := b.client.Activate(ctx, prepared, plan.Families)
	return err
}

func (b *Backend) Inspect(ctx context.Context, prepared Prepared, plan Plan) (State, error) {
	return b.client.InspectState(ctx, prepared, plan.Families)
}

func (b *Backend) Cleanup(ctx context.Context, prepared Prepared, plan Plan) error {
	_, err := b.client.Cleanup(ctx, prepared, plan.Families)
	return err
}

type systemRoutes struct{}

func (systemRoutes) RouteListFiltered(family int, route *netlink.Route, mask uint64) ([]netlink.Route, error) {
	return netlink.RouteListFiltered(family, route, mask)
}

func (systemRoutes) LinkByIndex(index int) (netlink.Link, error) {
	return netlink.LinkByIndex(index)
}

func discoverPlan(reader routeReader) (Plan, error) {
	ipv4Index, ipv4, err := defaultInterfaceIndex(reader, netlink.FAMILY_V4)
	if err != nil {
		return Plan{}, fmt.Errorf("discover IPv4 default route: %w", err)
	}
	ipv6Index, ipv6, err := defaultInterfaceIndex(reader, netlink.FAMILY_V6)
	if err != nil {
		return Plan{}, fmt.Errorf("discover IPv6 default route: %w", err)
	}
	if !ipv4 && !ipv6 {
		return Plan{}, errors.New("no usable IPv4 or IPv6 default route is available")
	}
	index := ipv4Index
	if !ipv4 {
		index = ipv6Index
	}
	if ipv4 && ipv6 && ipv4Index != ipv6Index {
		return Plan{}, errors.New("IPv4 and IPv6 default routes use different physical interfaces")
	}
	link, err := reader.LinkByIndex(index)
	if err != nil {
		return Plan{}, fmt.Errorf("inspect physical default interface: %w", err)
	}
	attributes := link.Attrs()
	if attributes == nil || attributes.Index != index || attributes.Name == "" ||
		attributes.Name == InterfaceName || attributes.Flags&net.FlagUp == 0 ||
		attributes.Flags&net.FlagLoopback != 0 {
		return Plan{}, errors.New("physical default interface is not a usable active link")
	}
	return Plan{
		Families:          AddressFamilies{IPv4: ipv4, IPv6: ipv6},
		PhysicalInterface: attributes.Name,
		PhysicalIndex:     index,
	}, nil
}

func defaultInterfaceIndex(reader routeReader, family int) (int, bool, error) {
	routes, err := reader.RouteListFiltered(
		family,
		&netlink.Route{Table: unix.RT_TABLE_MAIN},
		netlink.RT_FILTER_TABLE,
	)
	if err != nil {
		return 0, false, err
	}
	bestPriority := int(^uint(0) >> 1)
	bestIndex := 0
	for _, route := range routes {
		if !isDefaultRoute(route) || route.LinkIndex < 1 ||
			(route.Type != 0 && route.Type != unix.RTN_UNICAST) || route.Priority < 0 {
			continue
		}
		if route.Priority < bestPriority {
			bestPriority = route.Priority
			bestIndex = route.LinkIndex
			continue
		}
		if route.Priority == bestPriority && route.LinkIndex != bestIndex {
			return 0, false, errors.New("multiple equal-priority default interfaces are ambiguous")
		}
	}
	return bestIndex, bestIndex > 0, nil
}

func isDefaultRoute(route netlink.Route) bool {
	if route.Dst == nil {
		return true
	}
	ones, bits := route.Dst.Mask.Size()
	return ones == 0 && (bits == 32 || bits == 128)
}

func preflightBindInterface(family int, interfaceName string) error {
	descriptor, err := unix.Socket(family, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(descriptor)
	if err := unix.SetsockoptString(descriptor, unix.SOL_SOCKET, unix.SO_BINDTODEVICE, interfaceName); err != nil {
		return err
	}
	return nil
}

func newTransactionID() (string, error) {
	data := make([]byte, 16)
	if _, err := rand.Read(data); err != nil {
		return "", fmt.Errorf("generate TUN transaction identity: %w", err)
	}
	return hex.EncodeToString(data), nil
}

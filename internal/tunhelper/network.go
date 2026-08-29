package tunhelper

import (
	"github.com/vishvananda/netlink"
)

type network interface {
	LinkByName(string) (netlink.Link, error)
	LinkByIndex(int) (netlink.Link, error)
	LinkSetAlias(netlink.Link, string) error
	LinkSetMTU(netlink.Link, int) error
	LinkSetDown(netlink.Link) error
	LinkSetUp(netlink.Link) error
	RouteListFiltered(int, *netlink.Route, uint64) ([]netlink.Route, error)
	RouteAdd(*netlink.Route) error
	RouteDel(*netlink.Route) error
}

type realNetwork struct{}

func (realNetwork) LinkByName(name string) (netlink.Link, error) {
	return netlink.LinkByName(name)
}

func (realNetwork) LinkByIndex(index int) (netlink.Link, error) {
	return netlink.LinkByIndex(index)
}

func (realNetwork) LinkSetAlias(link netlink.Link, alias string) error {
	return netlink.LinkSetAlias(link, alias)
}

func (realNetwork) LinkSetMTU(link netlink.Link, mtu int) error {
	return netlink.LinkSetMTU(link, mtu)
}

func (realNetwork) LinkSetDown(link netlink.Link) error {
	return netlink.LinkSetDown(link)
}

func (realNetwork) LinkSetUp(link netlink.Link) error {
	return netlink.LinkSetUp(link)
}

func (realNetwork) RouteListFiltered(family int, route *netlink.Route, mask uint64) ([]netlink.Route, error) {
	return netlink.RouteListFiltered(family, route, mask)
}

func (realNetwork) RouteAdd(route *netlink.Route) error {
	return netlink.RouteAdd(route)
}

func (realNetwork) RouteDel(route *netlink.Route) error {
	return netlink.RouteDel(route)
}

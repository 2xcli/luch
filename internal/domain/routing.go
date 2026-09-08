package domain

// RouteMode selects egress inside the local proxy, independently of capture.
type RouteMode string

const (
	RouteProxy  RouteMode = "proxy"
	RouteDirect RouteMode = "direct"
)

func (m RouteMode) Valid() bool { return m == RouteProxy || m == RouteDirect }

// Effective preserves the proxy default for configurations without routing.
func (m RouteMode) Effective() RouteMode {
	if m == "" {
		return RouteProxy
	}
	return m
}

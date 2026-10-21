package background

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"luch/internal/diagnostic"
)

const networkObservationInterval = 5 * time.Second

type networkSnapshot struct {
	interfaces       [32]byte
	defaults         [32]byte
	interfaceCount   int
	upCount          int
	defaultIPv4Count int
	defaultIPv6Count int
}

// readNetworkSnapshot opens a read-only netlink handle with bounded I/O. Raw
// addresses are used only for in-memory comparison, never diagnostic fields.
func readNetworkSnapshot() (networkSnapshot, error) {
	var snapshot networkSnapshot
	interfaces, err := net.Interfaces()
	if err != nil {
		return snapshot, err
	}
	interfaceRows := make([]string, 0, len(interfaces))
	for _, iface := range interfaces {
		addresses, err := iface.Addrs()
		if err != nil {
			return snapshot, err
		}
		values := make([]string, 0, len(addresses))
		for _, address := range addresses {
			values = append(values, address.String())
		}
		sort.Strings(values)
		interfaceRows = append(interfaceRows, fmt.Sprintf("%d:%s:%d:%d:%s", iface.Index, iface.Name, iface.Flags, iface.MTU, strings.Join(values, ",")))
		if iface.Flags&net.FlagUp != 0 {
			snapshot.upCount++
		}
	}
	sort.Strings(interfaceRows)
	snapshot.interfaces = sha256.Sum256([]byte(strings.Join(interfaceRows, "\n")))
	snapshot.interfaceCount = len(interfaces)
	handle, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return snapshot, err
	}
	defer handle.Close()
	if err := handle.SetSocketTimeout(time.Second); err != nil {
		return snapshot, err
	}
	defaultRows := []string{}
	err = handle.RouteListFilteredIter(netlink.FAMILY_ALL, &netlink.Route{Table: unix.RT_TABLE_UNSPEC}, netlink.RT_FILTER_TABLE, func(route netlink.Route) bool {
		if route.Dst != nil {
			prefix, _ := route.Dst.Mask.Size()
			if prefix != 0 {
				return true
			}
		}
		defaultRows = append(defaultRows, route.String())
		if route.Family == unix.AF_INET6 {
			snapshot.defaultIPv6Count++
		} else if route.Family == unix.AF_INET {
			snapshot.defaultIPv4Count++
		}
		return true
	})
	if err != nil {
		return snapshot, err
	}
	sort.Strings(defaultRows)
	snapshot.defaults = sha256.Sum256([]byte(strings.Join(defaultRows, "\n")))
	return snapshot, nil
}

type observationClock struct {
	wall time.Time
	boot time.Duration
	mono time.Duration
}

func readObservationClock() (observationClock, error) {
	var boot, mono unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &boot); err != nil {
		return observationClock{}, err
	}
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &mono); err != nil {
		return observationClock{}, err
	}
	return observationClock{wall: time.Now(), boot: time.Duration(boot.Nano()), mono: time.Duration(mono.Nano())}, nil
}

type networkObservation struct {
	sink     diagnostic.Sink
	previous networkSnapshot
	clock    observationClock
	ready    bool
	failed   bool
	elapsed  time.Duration
}

func (o *networkObservation) sample(clock observationClock, current networkSnapshot, err error) {
	if !o.clock.wall.IsZero() && !clock.wall.IsZero() {
		bootElapsed := clock.boot - o.clock.boot
		monoElapsed := clock.mono - o.clock.mono
		suspendElapsed := bootElapsed - monoElapsed
		if bootElapsed > 30*time.Second || suspendElapsed > time.Second {
			reason := "execution_gap"
			if suspendElapsed > time.Second {
				reason = "suspend_time"
			}
			diagnostic.Emit(o.sink, "manager_execution_pause", "elapsed_ms", diagnostic.Milliseconds(bootElapsed),
				"active_elapsed_ms", diagnostic.Milliseconds(monoElapsed),
				"suspend_elapsed_ms", diagnostic.Milliseconds(suspendElapsed), "reason", reason, "result", "observed")
		}
		// time.Time.Sub uses monotonic time; wall UnixNano detects wall changes.
		wallElapsed := time.Duration(clock.wall.UnixNano() - o.clock.wall.UnixNano())
		if drift := wallElapsed - bootElapsed; drift > 30*time.Second || drift < -30*time.Second {
			diagnostic.Emit(o.sink, "clock_change", "delta_ms", fmt.Sprint(drift.Milliseconds()), "result", "observed")
		}
	}
	if !clock.wall.IsZero() {
		o.clock = clock
	}
	if err != nil {
		o.failed = true
		diagnostic.Repeat(o.sink, "network_observation", "result", "error", "error", diagnostic.Error(err), "elapsed_ms", diagnostic.Milliseconds(o.elapsed))
		return
	}
	interfaceChanged := o.ready && current.interfaces != o.previous.interfaces
	defaultChanged := o.ready && current.defaults != o.previous.defaults
	if !o.ready || interfaceChanged || defaultChanged || o.failed {
		diagnostic.Emit(o.sink, "network_observation", "result", "ok", "elapsed_ms", diagnostic.Milliseconds(o.elapsed), "interfaces_changed", fmt.Sprint(interfaceChanged),
			"default_routes_changed", fmt.Sprint(defaultChanged), "recovered", fmt.Sprint(o.failed),
			"interface_count", fmt.Sprint(current.interfaceCount), "up_count", fmt.Sprint(current.upCount),
			"ipv4_defaults", fmt.Sprint(current.defaultIPv4Count), "ipv6_defaults", fmt.Sprint(current.defaultIPv6Count))
	}
	o.previous, o.ready, o.failed = current, true, false
}

func observeNetwork(ctx context.Context, sink diagnostic.Sink, snapshot func() (networkSnapshot, error)) {
	observer := &networkObservation{sink: diagnostic.With(sink, "observer_id", diagnostic.ID(), "op_id", diagnostic.ID())}
	ticker := time.NewTicker(networkObservationInterval)
	defer ticker.Stop()
	for ctx.Err() == nil {
		clock, clockErr := readObservationClock()
		started := time.Now()
		current, err := snapshot()
		observer.elapsed = time.Since(started)
		if clockErr != nil {
			diagnostic.Repeat(observer.sink, "clock_observation", "result", "error", "error", diagnostic.Error(clockErr))
		}
		observer.sample(clock, current, err)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

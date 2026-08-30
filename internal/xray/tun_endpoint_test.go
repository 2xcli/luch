package xray

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"luch/internal/domain"
)

type fakeTUNNameResolver struct {
	addresses []netip.Addr
	err       error
	calls     int
	network   string
	host      string
}

func (r *fakeTUNNameResolver) LookupNetIP(
	_ context.Context,
	network, host string,
) ([]netip.Addr, error) {
	r.calls++
	r.network = network
	r.host = host
	return append([]netip.Addr(nil), r.addresses...), r.err
}

func TestResolveTUNServerFiltersSortsAndDeduplicates(t *testing.T) {
	resolver := &fakeTUNNameResolver{addresses: []netip.Addr{
		netip.MustParseAddr("2001:db8::2"),
		netip.MustParseAddr("192.0.2.20"),
		netip.MustParseAddr("::ffff:192.0.2.10"),
		netip.MustParseAddr("192.0.2.20"),
		{},
	}}
	resolution, err := resolveTUNServer(
		context.Background(),
		endpoint("vless://"+testUUID+"@bootstrap.example:443"),
		TUNIPFamilies{IPv4: true},
		resolver,
	)
	if err != nil {
		t.Fatal(err)
	}
	if resolver.calls != 1 || resolver.network != "ip4" || resolver.host != "bootstrap.example" {
		t.Fatalf("resolver call = calls:%d network:%q host:%q", resolver.calls, resolver.network, resolver.host)
	}
	if resolution.Domain != "bootstrap.example" {
		t.Fatalf("resolution domain = %q", resolution.Domain)
	}
	want := []netip.Addr{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("192.0.2.20")}
	if len(resolution.Addresses) != len(want) {
		t.Fatalf("resolved addresses = %v", resolution.Addresses)
	}
	for index := range want {
		if resolution.Addresses[index] != want[index] {
			t.Fatalf("resolved addresses = %v; want %v", resolution.Addresses, want)
		}
	}
}

func TestResolveTUNServerLiteralIPSkipsDNSAndChecksFamily(t *testing.T) {
	resolver := &fakeTUNNameResolver{err: errors.New("must not run")}
	ipEndpoint := endpoint("vless://" + testUUID + "@192.0.2.10:443")
	resolution, err := resolveTUNServer(
		context.Background(), ipEndpoint, TUNIPFamilies{IPv4: true}, resolver,
	)
	if err != nil || resolution != nil || resolver.calls != 0 {
		t.Fatalf("literal IP resolution=%+v error=%v calls=%d", resolution, err, resolver.calls)
	}
	if _, err := resolveTUNServer(
		context.Background(), ipEndpoint, TUNIPFamilies{IPv6: true}, resolver,
	); err == nil || !strings.Contains(err.Error(), "no usable physical address family") {
		t.Fatalf("literal family mismatch error = %v", err)
	}
}

func TestResolveTUNServerLookupFailureIsRedacted(t *testing.T) {
	const secretHost = "private-upstream.example"
	resolver := &fakeTUNNameResolver{err: errors.New("lookup " + secretHost + ": resolver detail")}
	_, err := resolveTUNServer(
		context.Background(),
		endpoint("vless://"+testUUID+"@"+secretHost+":443"),
		TUNIPFamilies{IPv4: true},
		resolver,
	)
	if err == nil || !strings.Contains(err.Error(), "lookup failed") || strings.Contains(err.Error(), secretHost) {
		t.Fatalf("redacted lookup error = %v", err)
	}
}

func TestResolveTUNServerRejectsEmptyAndOversizedAnswers(t *testing.T) {
	selected := domain.Endpoint{
		Protocol: domain.ProtocolVLESS,
		Link:     "vless://" + testUUID + "@bootstrap.example:443",
	}
	resolver := &fakeTUNNameResolver{}
	if _, err := resolveTUNServer(
		context.Background(), selected, TUNIPFamilies{IPv4: true}, resolver,
	); err == nil || !strings.Contains(err.Error(), "no usable addresses") {
		t.Fatalf("empty answer error = %v", err)
	}
	for index := 1; index <= maxTUNServerAddresses+1; index++ {
		resolver.addresses = append(resolver.addresses, netip.AddrFrom4([4]byte{192, 0, 2, byte(index)}))
	}
	if _, err := resolveTUNServer(
		context.Background(), selected, TUNIPFamilies{IPv4: true}, resolver,
	); err == nil || !strings.Contains(err.Error(), "too many addresses") {
		t.Fatalf("oversized answer error = %v", err)
	}
}

func TestResolveTUNServerHonorsCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	resolver := &fakeTUNNameResolver{}
	_, err := resolveTUNServer(
		ctx,
		endpoint("vless://"+testUUID+"@bootstrap.example:443"),
		TUNIPFamilies{IPv4: true},
		resolver,
	)
	if !errors.Is(err, context.Canceled) || resolver.calls != 0 {
		t.Fatalf("canceled resolution error=%v calls=%d", err, resolver.calls)
	}
}

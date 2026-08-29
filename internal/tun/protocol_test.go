package tun

import (
	"bytes"
	"strings"
	"testing"
)

const testTransactionID = "0123456789abcdef0123456789abcdef"

func TestDecodeRequestAcceptsBoundedTypedOperations(t *testing.T) {
	request, err := DecodeRequest(strings.NewReader(`{
  "version": 1,
  "operation": "activate",
  "transaction_id": "0123456789abcdef0123456789abcdef",
  "interface_index": 7,
  "families": {"ipv4": true, "ipv6": true}
}`))
	if err != nil {
		t.Fatal(err)
	}
	if request.Operation != OperationActivate || request.InterfaceIndex != 7 || !request.Families.IPv6 {
		t.Fatalf("request = %+v", request)
	}
}

func TestDecodeRequestRejectsUnboundedOrUnknownInput(t *testing.T) {
	tests := map[string]string{
		"unknown field":     `{"version":1,"operation":"inspect","command":"ip route"}`,
		"unknown operation": `{"version":1,"operation":"shell"}`,
		"bad transaction":   `{"version":1,"operation":"prepare","transaction_id":"UPPER","families":{"ipv4":true}}`,
		"missing family":    `{"version":1,"operation":"prepare","transaction_id":"` + testTransactionID + `"}`,
		"trailing JSON":     `{"version":1,"operation":"inspect"}{}`,
	}
	for name, input := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodeRequest(strings.NewReader(input)); err == nil {
				t.Fatalf("input was accepted: %s", input)
			}
		})
	}
	if _, err := DecodeRequest(strings.NewReader(strings.Repeat("x", MaxProtocolBytes+1))); err == nil {
		t.Fatal("oversized request was accepted")
	}
}

func TestEncodeResponseIsBounded(t *testing.T) {
	var output bytes.Buffer
	err := EncodeResponse(&output, Response{
		Version: ProtocolVersion, OK: true, InterfaceIndex: 7,
		State: State{InterfacePresent: true, Owned: true, IPv4Routes: 2},
	})
	if err != nil {
		t.Fatal(err)
	}
	if output.Len() > MaxProtocolBytes || !strings.HasSuffix(output.String(), "\n") {
		t.Fatalf("encoded response = %q", output.String())
	}
}

func TestRoutesAreFixedSplitDefaults(t *testing.T) {
	routes := Routes(AddressFamilies{IPv4: true, IPv6: true})
	want := []string{"0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"}
	if len(routes) != len(want) {
		t.Fatalf("routes = %+v", routes)
	}
	for index, route := range routes {
		if route.Prefix.String() != want[index] || route.Priority != RoutePriority {
			t.Fatalf("route %d = %+v", index, route)
		}
	}
}

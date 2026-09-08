package xray

import (
	"bytes"
	"encoding/json"
	"testing"

	"luch/internal/application"
	"luch/internal/domain"
	"luch/internal/protocol/vless"
)

func TestNormalRouteRendererPreservesProxyAndSeparatesDirect(t *testing.T) {
	ep, err := vless.Parse("one", "vless://123e4567-e89b-42d3-a456-426614174000@example.com:443?encryption=none&security=none&type=tcp")
	if err != nil {
		t.Fatal(err)
	}
	baseline, err := Render(ep, 10808)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []domain.RouteMode{"", domain.RouteProxy} {
		got, err := RenderTarget(application.RuntimeTarget{Endpoint: ep, Settings: application.Settings{Port: 10808, Route: mode}})
		if err != nil || !bytes.Equal(got, baseline) {
			t.Fatalf("proxy rendering changed: %v", err)
		}
	}
	got, err := RenderTarget(application.RuntimeTarget{Endpoint: ep, Settings: application.Settings{Port: 10808, Route: domain.RouteDirect}})
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"vless", "streamSettings", "123e4567", "example.com", "routing"} {
		if bytes.Contains(got, []byte(secret)) {
			t.Fatalf("direct contains %s", secret)
		}
	}
	var config struct {
		Inbounds []struct {
			Listen   string
			Port     int
			Settings struct{ UDP bool }
		}
		Outbounds []struct {
			Protocol string
			Settings map[string]any
		}
	}
	if err := json.Unmarshal(got, &config); err != nil {
		t.Fatal(err)
	}
	if len(config.Outbounds) != 1 || config.Outbounds[0].Protocol != "freedom" || len(config.Outbounds[0].Settings) != 0 || len(config.Inbounds) != 1 || config.Inbounds[0].Listen != "127.0.0.1" || config.Inbounds[0].Port != 10808 || !config.Inbounds[0].Settings.UDP {
		t.Fatalf("bad direct config: %s", got)
	}
	if _, err := RenderTarget(application.RuntimeTarget{Settings: application.Settings{Port: 10808, Route: "rules"}}); err == nil {
		t.Fatal("accepted stage 2 mode")
	}
}

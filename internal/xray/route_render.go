package xray

import (
	"encoding/json"
	"errors"

	"luch/internal/application"
	"luch/internal/domain"
)

type freedomSettings struct{}

// RenderTarget is the normal user-traffic boundary. Endpoint checks continue
// to use Render/renderDocument and never inherit the saved route.
func RenderTarget(target application.RuntimeTarget) ([]byte, error) {
	switch target.Settings.Route.Effective() {
	case domain.RouteProxy:
		return Render(target.Endpoint, target.Settings.Port)
	case domain.RouteDirect:
		if target.Settings.Port < 1 || target.Settings.Port > 65535 {
			return nil, errors.New("local proxy port must be between 1 and 65535")
		}
		result := document{
			Log: logConfig{LogLevel: "warning"},
			Inbounds: []inbound{{Tag: "local", Listen: loopbackAddress, Port: target.Settings.Port,
				Protocol: "socks", Settings: socksInboundSettings{Auth: "noauth", UDP: true, IP: loopbackAddress}}},
			Outbounds: []outbound{{Tag: "direct", Protocol: "freedom", Settings: freedomSettings{}}},
		}
		data, err := json.MarshalIndent(result, "", "  ")
		if err != nil {
			return nil, err
		}
		return append(data, '\n'), nil
	default:
		return nil, errors.New("unsupported route mode")
	}
}

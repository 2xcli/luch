package xray

import (
	"encoding/json"
	"errors"

	"luch/internal/application"
	"luch/internal/domain"
)

type freedomSettings struct{}

type routedDocument struct {
	document
	Routing userRouting `json:"routing"`
}

type userRouting struct {
	DomainStrategy string     `json:"domainStrategy"`
	Rules          []userRule `json:"rules"`
}

type userRule struct {
	InboundTags []string `json:"inboundTag"`
	Domains     []string `json:"domain,omitempty"`
	IPs         []string `json:"ip,omitempty"`
	OutboundTag string   `json:"outboundTag"`
}

// RenderTarget is the normal user-traffic boundary. Endpoint checks continue
// to use Render/renderDocument and never inherit the saved route.
func RenderTarget(target application.RuntimeTarget) ([]byte, error) {
	policy, err := target.Settings.Policy.Normalize()
	if err != nil {
		return nil, err
	}
	mode := target.Settings.GlobalMode()
	if target.Settings.PolicyEnabled() {
		mode = domain.RouteRules
	}
	switch mode {
	case domain.RouteProxy:
		return render(target.Endpoint, target.Settings.Port, nil, target.ProxyBridge)
	case domain.RouteDirect, domain.RouteRules:
		if target.Settings.Port < 1 || target.Settings.Port > 65535 {
			return nil, errors.New("local proxy port must be between 1 and 65535")
		}
		result := document{
			Log: logConfig{LogLevel: "warning"},
			Inbounds: []inbound{{Tag: "local", Listen: loopbackAddress, Port: target.Settings.Port,
				Protocol: "socks", Settings: socksInboundSettings{Auth: "noauth", UDP: true, IP: loopbackAddress}}},
			Outbounds: []outbound{{Tag: "direct", Protocol: "freedom", Settings: freedomSettings{}}},
		}
		var rendered any = result
		if mode == domain.RouteRules {
			if policy == nil {
				return nil, errors.New("rules routing requires a complete policy")
			}
			result.Outbounds = nil
			udp := !(policy.UsesAction(domain.RouteDirect) && policy.UsesAction(domain.RouteProxy)) && !(policy.UsesAction(domain.RouteProxy) && target.Endpoint.Protocol == domain.ProtocolSSH)
			result.Inbounds[0].Settings = socksInboundSettings{Auth: "noauth", UDP: udp, IP: loopbackAddress}
			if policy.UsesAction(domain.RouteProxy) {
				proxy, err := renderDocument(target.Endpoint, target.Settings.Port, nil, target.ProxyBridge)
				if err != nil {
					return nil, err
				}
				result.Outbounds = append(result.Outbounds, proxy.Outbounds[0])
			}
			if policy.UsesAction(domain.RouteDirect) {
				result.Outbounds = append(result.Outbounds, outbound{Tag: "direct", Protocol: "freedom", Settings: freedomSettings{}})
			}
			routing := userRouting{DomainStrategy: "AsIs"}
			for _, rule := range policy.Rules {
				renderedRule := userRule{InboundTags: []string{"local"}, OutboundTag: string(rule.Action)}
				// Xray folds case but retains the client's final DNS dot. Both
				// spellings belong to the same literal selector and rule priority.
				for _, value := range rule.Match.Domains {
					renderedRule.Domains = append(renderedRule.Domains, "full:"+value, "full:"+value+".")
				}
				for _, value := range rule.Match.DomainSuffixes {
					renderedRule.Domains = append(renderedRule.Domains, "domain:"+value, "domain:"+value+".")
				}
				renderedRule.IPs = append(renderedRule.IPs, rule.Match.IPs...)
				renderedRule.IPs = append(renderedRule.IPs, rule.Match.CIDRs...)
				routing.Rules = append(routing.Rules, renderedRule)
			}
			routing.Rules = append(routing.Rules, userRule{InboundTags: []string{"local"}, OutboundTag: string(policy.Default)})
			rendered = routedDocument{document: result, Routing: routing}
		}
		data, err := json.MarshalIndent(rendered, "", "  ")
		if err != nil {
			return nil, err
		}
		return append(data, '\n'), nil
	default:
		return nil, errors.New("unsupported route mode")
	}
}

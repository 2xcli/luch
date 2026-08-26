package xray

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"

	"luch/internal/domain"
	"luch/internal/protocol/vless"
)

type document struct {
	Log       logConfig  `json:"log"`
	Inbounds  []inbound  `json:"inbounds"`
	Outbounds []outbound `json:"outbounds"`
}

type logConfig struct {
	LogLevel string `json:"loglevel"`
}

type inbound struct {
	Tag      string          `json:"tag"`
	Listen   string          `json:"listen"`
	Port     int             `json:"port"`
	Protocol string          `json:"protocol"`
	Settings inboundSettings `json:"settings"`
}

type inboundSettings struct {
	Auth string `json:"auth"`
	UDP  bool   `json:"udp"`
	IP   string `json:"ip"`
}

type outbound struct {
	Tag            string                `json:"tag"`
	Protocol       string                `json:"protocol"`
	Settings       vlessOutboundSettings `json:"settings"`
	StreamSettings streamSettings        `json:"streamSettings"`
}

type vlessOutboundSettings struct {
	Address    string `json:"address"`
	Port       int    `json:"port"`
	ID         string `json:"id"`
	Encryption string `json:"encryption"`
	Flow       string `json:"flow,omitempty"`
}

type streamSettings struct {
	Network             string             `json:"network"`
	Security            string             `json:"security"`
	TLSSettings         *tlsSettings       `json:"tlsSettings,omitempty"`
	RealitySettings     *realitySettings   `json:"realitySettings,omitempty"`
	KCPSettings         *kcpSettings       `json:"kcpSettings,omitempty"`
	GRPCSettings        *grpcSettings      `json:"grpcSettings,omitempty"`
	WSSettings          *webSocketSettings `json:"wsSettings,omitempty"`
	HTTPUpgradeSettings *httpSettings      `json:"httpupgradeSettings,omitempty"`
	XHTTPSettings       *xhttpSettings     `json:"xhttpSettings,omitempty"`
}

type tlsSettings struct {
	ServerName           string   `json:"serverName"`
	Fingerprint          string   `json:"fingerprint,omitempty"`
	ALPN                 []string `json:"alpn,omitempty"`
	ECHConfigList        string   `json:"echConfigList,omitempty"`
	PinnedPeerCertSHA256 string   `json:"pinnedPeerCertSha256,omitempty"`
	VerifyPeerCertByName string   `json:"verifyPeerCertByName,omitempty"`
}

type realitySettings struct {
	ServerName    string `json:"serverName"`
	Fingerprint   string `json:"fingerprint"`
	Password      string `json:"password"`
	ShortID       string `json:"shortId,omitempty"`
	MLDSA65Verify string `json:"mldsa65Verify,omitempty"`
	SpiderX       string `json:"spiderX,omitempty"`
}

type kcpSettings struct {
	MTU *uint32 `json:"mtu,omitempty"`
	TTI *uint32 `json:"tti,omitempty"`
}

type grpcSettings struct {
	ServiceName string `json:"serviceName,omitempty"`
	Authority   string `json:"authority,omitempty"`
	MultiMode   bool   `json:"multiMode,omitempty"`
}

type webSocketSettings struct {
	Path string `json:"path"`
	Host string `json:"host,omitempty"`
}

type httpSettings struct {
	Path string `json:"path"`
	Host string `json:"host,omitempty"`
}

type xhttpSettings struct {
	Path string `json:"path"`
	Host string `json:"host,omitempty"`
	Mode string `json:"mode"`
}

// Render produces the complete minimal Xray configuration for one endpoint.
func Render(endpoint domain.Endpoint, localPort int) ([]byte, error) {
	if localPort < 1 || localPort > 65535 {
		return nil, errors.New("local proxy port must be between 1 and 65535")
	}
	if endpoint.Protocol != domain.ProtocolVLESS {
		return nil, fmt.Errorf("protocol %q cannot be rendered yet", endpoint.Protocol)
	}
	config, err := vless.Decode(endpoint.Link)
	if err != nil {
		return nil, fmt.Errorf("decode selected VLESS endpoint: %w", err)
	}
	stream, err := renderStream(config)
	if err != nil {
		return nil, err
	}

	result := document{
		Log: logConfig{LogLevel: "warning"},
		Inbounds: []inbound{{
			Tag:      "local",
			Listen:   "127.0.0.1",
			Port:     localPort,
			Protocol: "socks",
			Settings: inboundSettings{Auth: "noauth", UDP: true, IP: "127.0.0.1"},
		}},
		Outbounds: []outbound{{
			Tag:      "proxy",
			Protocol: "vless",
			Settings: vlessOutboundSettings{
				Address: config.Address, Port: config.Port, ID: config.UUID,
				Encryption: config.Encryption, Flow: config.Flow,
			},
			StreamSettings: stream,
		}},
	}
	data, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode Xray configuration: %w", err)
	}
	return append(data, '\n'), nil
}

func renderStream(config vless.Config) (streamSettings, error) {
	stream := streamSettings{
		Network:  config.Transport,
		Security: config.Security,
	}
	switch config.Security {
	case "none":
	case "tls":
		stream.TLSSettings = &tlsSettings{
			ServerName: config.ServerName, Fingerprint: config.Fingerprint, ALPN: config.ALPN,
			ECHConfigList: config.ECHConfigList, PinnedPeerCertSHA256: config.PinnedPeerCertSHA256,
			VerifyPeerCertByName: config.VerifyPeerCertByName,
		}
	case "reality":
		stream.RealitySettings = &realitySettings{
			ServerName: config.ServerName, Fingerprint: config.Fingerprint,
			Password: config.RealityPassword, ShortID: config.ShortID,
			MLDSA65Verify: config.MLDSA65Verify, SpiderX: config.SpiderX,
		}
	default:
		return streamSettings{}, fmt.Errorf("VLESS security %q cannot be rendered", config.Security)
	}

	switch config.Transport {
	case "tcp":
	case "kcp":
		stream.KCPSettings = &kcpSettings{MTU: config.KCPMTU, TTI: config.KCPTTI}
	case "grpc":
		stream.GRPCSettings = &grpcSettings{
			ServiceName: config.ServiceName,
			Authority:   config.Authority,
			MultiMode:   config.Mode == "multi",
		}
	case "ws":
		stream.WSSettings = &webSocketSettings{Path: withEarlyData(config.Path, config.EarlyData), Host: config.Host}
	case "httpupgrade":
		stream.HTTPUpgradeSettings = &httpSettings{Path: withEarlyData(config.Path, config.EarlyData), Host: config.Host}
	case "xhttp":
		stream.XHTTPSettings = &xhttpSettings{
			Path: config.Path, Host: config.Host, Mode: config.Mode,
		}
	default:
		return streamSettings{}, fmt.Errorf("VLESS transport %q cannot be rendered", config.Transport)
	}
	return stream, nil
}

func withEarlyData(path string, earlyData int) string {
	if earlyData == 0 {
		return path
	}
	u, err := url.Parse(path)
	if err != nil {
		return path
	}
	query := u.Query()
	query.Set("ed", strconv.Itoa(earlyData))
	u.RawQuery = query.Encode()
	return u.String()
}

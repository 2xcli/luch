package xray

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"luch/internal/domain"
	"luch/internal/protocol/vless"
)

type document struct {
	Log       logConfig  `json:"log"`
	DNS       *dnsConfig `json:"dns,omitempty"`
	Inbounds  []inbound  `json:"inbounds"`
	Outbounds []outbound `json:"outbounds"`
}

type logConfig struct {
	LogLevel string `json:"loglevel"`
}

type dnsConfig struct {
	Hosts map[string][]string `json:"hosts"`
}

type inbound struct {
	Tag      string `json:"tag"`
	Listen   string `json:"listen,omitempty"`
	Port     int    `json:"port,omitempty"`
	Protocol string `json:"protocol"`
	Settings any    `json:"settings"`
}

type socksInboundSettings struct {
	Auth string `json:"auth"`
	UDP  bool   `json:"udp"`
	IP   string `json:"ip"`
}

type tunInboundSettings struct {
	Name                   string `json:"name"`
	MTU                    int    `json:"mtu"`
	AutoOutboundsInterface string `json:"autoOutboundsInterface"`
}

type TUNRenderOptions struct {
	InterfaceName     string
	MTU               int
	PhysicalInterface string
	ServerResolution  *TUNServerResolution
}

type outbound struct {
	Tag            string          `json:"tag"`
	Protocol       string          `json:"protocol"`
	Settings       any             `json:"settings"`
	StreamSettings *streamSettings `json:"streamSettings,omitempty"`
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
	SocketOptions       *socketOptions     `json:"sockopt,omitempty"`
	TLSSettings         *tlsSettings       `json:"tlsSettings,omitempty"`
	RealitySettings     *realitySettings   `json:"realitySettings,omitempty"`
	KCPSettings         *kcpSettings       `json:"kcpSettings,omitempty"`
	GRPCSettings        *grpcSettings      `json:"grpcSettings,omitempty"`
	WSSettings          *webSocketSettings `json:"wsSettings,omitempty"`
	HTTPUpgradeSettings *httpSettings      `json:"httpupgradeSettings,omitempty"`
	XHTTPSettings       *xhttpSettings     `json:"xhttpSettings,omitempty"`
}

type socketOptions struct {
	Interface      string `json:"interface"`
	DomainStrategy string `json:"domainStrategy,omitempty"`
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
	return render(endpoint, localPort, nil)
}

// RenderTUN produces the normal loopback proxy plus one externally managed TUN
// inbound. It renders no system routes, interface addresses, or DNS mutation.
func RenderTUN(endpoint domain.Endpoint, localPort int, options TUNRenderOptions) ([]byte, error) {
	if err := validateTUNRenderOptions(options); err != nil {
		return nil, err
	}
	return render(endpoint, localPort, &options)
}

func render(endpoint domain.Endpoint, localPort int, tunOptions *TUNRenderOptions, bridge ...string) ([]byte, error) {
	result, err := renderDocument(endpoint, localPort, tunOptions, bridge...)
	if err != nil {
		return nil, err
	}
	data, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode Xray configuration: %w", err)
	}
	return append(data, '\n'), nil
}

func renderDocument(endpoint domain.Endpoint, localPort int, tunOptions *TUNRenderOptions, bridge ...string) (document, error) {
	if localPort < 1 || localPort > 65535 {
		return document{}, errors.New("local proxy port must be between 1 and 65535")
	}
	if endpoint.Protocol == domain.ProtocolSSH {
		if tunOptions != nil {
			return document{}, errors.New("TUN is not supported with SSH")
		}
		if endpoint.SSH == nil || len(bridge) != 1 {
			return document{}, errors.New("SSH requires a managed TCP bridge")
		}
		host, port, err := net.SplitHostPort(bridge[0])
		number, portErr := strconv.Atoi(port)
		if err != nil || host != loopbackAddress || portErr != nil || number < 1 || number > 65535 {
			return document{}, errors.New("invalid SSH loopback bridge")
		}
		return document{Log: logConfig{LogLevel: "warning"}, Inbounds: []inbound{{Tag: "local", Listen: loopbackAddress, Port: localPort, Protocol: "socks", Settings: socksInboundSettings{Auth: "noauth", UDP: false, IP: loopbackAddress}}},
			Outbounds: []outbound{{Tag: "proxy", Protocol: "socks", Settings: socksOutboundSettings{Servers: []socksServer{{Address: host, Port: number}}}}}}, nil
	}
	if endpoint.Protocol != domain.ProtocolVLESS {
		return document{}, fmt.Errorf("protocol %q cannot be rendered yet", endpoint.Protocol)
	}
	config, err := vless.Decode(endpoint.Link)
	if err != nil {
		return document{}, fmt.Errorf("decode selected VLESS endpoint: %w", err)
	}
	stream, err := renderStream(config)
	if err != nil {
		return document{}, err
	}
	var dns *dnsConfig
	if tunOptions != nil {
		var domainStrategy string
		dns, domainStrategy, err = renderTUNServerResolution(config.Address, tunOptions.ServerResolution)
		if err != nil {
			return document{}, err
		}
		stream.SocketOptions = &socketOptions{
			Interface: tunOptions.PhysicalInterface, DomainStrategy: domainStrategy,
		}
	}

	inbounds := []inbound{{
		Tag:      "local",
		Listen:   "127.0.0.1",
		Port:     localPort,
		Protocol: "socks",
		Settings: socksInboundSettings{Auth: "noauth", UDP: true, IP: "127.0.0.1"},
	}}
	if tunOptions != nil {
		inbounds = append(inbounds, inbound{
			Tag:      "tun",
			Protocol: "tun",
			Settings: tunInboundSettings{
				Name: tunOptions.InterfaceName, MTU: tunOptions.MTU,
				AutoOutboundsInterface: tunOptions.PhysicalInterface,
			},
		})
	}

	result := document{
		Log:      logConfig{LogLevel: "warning"},
		DNS:      dns,
		Inbounds: inbounds,
		Outbounds: []outbound{{
			Tag:      "proxy",
			Protocol: "vless",
			Settings: vlessOutboundSettings{
				Address: config.Address, Port: config.Port, ID: config.UUID,
				Encryption: config.Encryption, Flow: config.Flow,
			},
			StreamSettings: &stream,
		}},
	}
	return result, nil
}

type socksServer struct {
	Address string `json:"address"`
	Port    int    `json:"port"`
}
type socksOutboundSettings struct {
	Servers []socksServer `json:"servers"`
}

func renderTUNServerResolution(
	serverAddress string,
	resolution *TUNServerResolution,
) (*dnsConfig, string, error) {
	if address, err := netip.ParseAddr(serverAddress); err == nil {
		if resolution != nil {
			return nil, "", errors.New("literal TUN server IP cannot have a DNS resolution pin")
		}
		if !address.IsValid() || address.Zone() != "" {
			return nil, "", errors.New("literal TUN server IP is invalid")
		}
		return nil, "", nil
	}
	if resolution == nil {
		return nil, "", errors.New("domain-form TUN server requires a pre-route DNS resolution")
	}
	if resolution.Domain != serverAddress {
		return nil, "", errors.New("TUN server DNS resolution does not match the selected endpoint")
	}
	addresses := normalizeTUNServerAddresses(
		resolution.Addresses,
		TUNIPFamilies{IPv4: true, IPv6: true},
	)
	if len(addresses) == 0 {
		return nil, "", errors.New("TUN server DNS resolution contains no usable addresses")
	}
	if len(addresses) > maxTUNServerAddresses {
		return nil, "", errors.New("TUN server DNS resolution contains too many addresses")
	}
	values := make([]string, 0, len(addresses))
	hasIPv4 := false
	hasIPv6 := false
	for _, address := range addresses {
		values = append(values, address.String())
		hasIPv4 = hasIPv4 || address.Is4()
		hasIPv6 = hasIPv6 || address.Is6()
	}
	domainStrategy := "ForceIP"
	if hasIPv4 && !hasIPv6 {
		domainStrategy = "ForceIPv4"
	} else if hasIPv6 && !hasIPv4 {
		domainStrategy = "ForceIPv6"
	}
	return &dnsConfig{Hosts: map[string][]string{"full:" + serverAddress: values}}, domainStrategy, nil
}

func validateTUNRenderOptions(options TUNRenderOptions) error {
	if err := validateInterfaceName(options.InterfaceName, "TUN interface"); err != nil {
		return err
	}
	if err := validateInterfaceName(options.PhysicalInterface, "physical outbound interface"); err != nil {
		return err
	}
	if options.InterfaceName == options.PhysicalInterface {
		return errors.New("physical outbound interface cannot be the TUN interface")
	}
	if options.MTU < 576 || options.MTU > 9000 {
		return errors.New("TUN MTU must be between 576 and 9000")
	}
	return nil
}

func validateInterfaceName(name, label string) error {
	if name == "" || name != strings.TrimSpace(name) {
		return fmt.Errorf("%s is required", label)
	}
	if len(name) > 15 {
		return fmt.Errorf("%s name is too long", label)
	}
	for _, character := range name {
		if (character >= 'a' && character <= 'z') ||
			(character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') ||
			character == '_' || character == '-' || character == '.' {
			continue
		}
		return fmt.Errorf("%s name contains unsupported characters", label)
	}
	return nil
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

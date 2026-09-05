package xray

import "strconv"

// Check-only wiring. Normal and TUN documents have no routing field.
type checkDocument struct {
	document
	Routing checkRouting `json:"routing"`
}

type checkRouting struct {
	Rules []checkRule `json:"rules"`
}

type checkRule struct {
	InboundTags []string `json:"inboundTag"`
	OutboundTag string   `json:"outboundTag"`
}

func (d *checkDocument) add(index int, endpointDocument document) {
	suffix := strconv.Itoa(index)
	in := endpointDocument.Inbounds[0]
	out := endpointDocument.Outbounds[0]
	in.Tag = "check-in-" + suffix
	out.Tag = "check-out-" + suffix
	// HTTPS checks need TCP only. Avoid an unused UDP listener per row.
	in.Settings = socksInboundSettings{Auth: "noauth", IP: loopbackAddress}
	d.Inbounds = append(d.Inbounds, in)
	d.Outbounds = append(d.Outbounds, out)
	d.Routing.Rules = append(d.Routing.Rules, checkRule{
		InboundTags: []string{in.Tag}, OutboundTag: out.Tag,
	})
}

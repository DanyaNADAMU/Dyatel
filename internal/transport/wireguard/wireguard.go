package wireguard

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"text/template"

	"nadamu/dyatel/internal/config"
	"nadamu/dyatel/internal/store"
)

// Placeholder filled in locally by dyatelctl or the ansible role;
// the core never holds a user private key (RFC §3.4b).
const PrivateKeyPlaceholder = "{{PRIVATE_KEY}}"

// WG renders wireguard / amneziawg configs.
// Topology per host (RFC §4a): one proxer-side wg interface per host
// (kernel ifname limit 15), ListenPort = host's pool port; two peers —
// client and consumer — both dialing in with BYOK keys; the proxer routes
// between them and NATs public ports to the client's tunnel IP.
//
// Roles (AGENTS.md): the Client is the NAT-behind machine the traffic is
// proxied to; the Consumer is an optional invited peer dialing the tunnel.
type WG struct {
	cfg *config.Config
}

func New(cfg *config.Config) *WG { return &WG{cfg: cfg} }

// IFLen is the kernel's interface-name limit (IFNAMSIZ-1). Anything longer is
// rejected by `ip link add`, so the name has to fit before it is allocated.
const IFLen = 15

// InterfaceName returns the per-host berg-side wg interface name.
// Transport-tagged prefix (awd- for amneziawg) so the two families
// never collide in the 15-char kernel namespace and prune can tell
// them apart by prefix alone.
func InterfaceName(h store.Host) string {
	return InterfaceNameFor(h.Name, h.Transport)
}

// MaxNameFor is how many characters of a host name survive next to a prefix.
func MaxNameFor(prefix string) int { return IFLen - len(prefix) }

// InterfaceNameFor is InterfaceName for a name that does not exist yet: the
// API needs to know the interface before the host row is created, and it must
// ask the transport package rather than re-implement the prefix rules.
func InterfaceNameFor(name, transport string) string {
	prefix := "wgd-"
	if transport == "amneziawg" {
		prefix = "awd-"
	}
	n := name
	if max := MaxNameFor(prefix); len(n) > max {
		n = n[:max]
	}
	return prefix + n
}

// RenderClientConfig renders the client-side wg-quick config: the machine
// behind NAT that the proxer forwards public ports to.
func (w *WG) RenderClientConfig(h store.Host) ([]byte, error) {
	return w.render(h, clientTpl)
}

// RenderConsumerConfig renders the consumer-side wg-quick config.
// Requires the consumer to have registered their BYOK public key
// (POST /hosts/{id}/consumer-key) so their tunnel IPs are allocated.
func (w *WG) RenderConsumerConfig(h store.Host) ([]byte, error) {
	if h.ConsumerWGPublicKey == nil || *h.ConsumerWGPublicKey == "" {
		return nil, fmt.Errorf("consumer key not registered")
	}
	if h.ConsumerTunnelIPv4 == nil || h.ConsumerTunnelIPv6 == nil {
		return nil, fmt.Errorf("consumer tunnel IPs not allocated")
	}
	return w.render(h, consumerTpl)
}

func (w *WG) render(h store.Host, tpl *template.Template) ([]byte, error) {
	if len(h.Params) > 0 && !json.Valid(h.Params) {
		return nil, fmt.Errorf("bad params json")
	}
	var awg string
	if h.Transport == "amneziawg" {
		p, err := ParseAWGParams(h.Params)
		if err != nil {
			return nil, err
		}
		awg = p.Render()
	}
	data := struct {
		Host       store.Host
		Endpoint   string
		ListenIP   string
		GWIPv6     string
		Keepalive  int
		IsAWG      bool
		AWG        string
		MTU        int
		PrivateKey string
	}{
		Host:      h,
		Endpoint:  w.cfg.TunnelEndpointHost(),
		ListenIP:  w.cfg.GatewayIP(h.Transport),
		GWIPv6:    w.cfg.GatewayIPv6(h.Transport),
		Keepalive: h.Keepalive,
		// AWG obfuscation eats headroom and IPv6 has a hard 1280-byte floor,
		// so the inner MTU is pinned for it instead of guessed from the underlay.
		MTU:        w.cfg.AWGMTU,
		IsAWG:      h.Transport == "amneziawg",
		AWG:        awg,
		PrivateKey: PrivateKeyPlaceholder,
	}
	var buf bytes.Buffer
	if err := tpl.Execute(&buf, data); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

const clientTplStr = `[Interface]
Address = {{.Host.TunnelIPv4}}, {{.Host.TunnelIPv6}}
PrivateKey = {{.PrivateKey}}
{{- if .IsAWG }}
MTU = {{.MTU}}
{{- end }}
{{- if .IsAWG }}
{{.AWG}}
{{- end }}

# proxer (public gateway) — dial in; this side never listens
[Peer]
PublicKey = {{.Host.GWPublicKey}}
PresharedKey = {{.Host.WGPreSharedKey}}
Endpoint = {{.Endpoint}}:{{.Host.ListenPort}}
AllowedIPs = {{.ListenIP}}/32, {{.GWIPv6}}/128
PersistentKeepalive = {{.Keepalive}}
`

const consumerTplStr = `[Interface]
Address = {{.Host.ConsumerTunnelIPv4}}, {{.Host.ConsumerTunnelIPv6}}
PrivateKey = {{.PrivateKey}}
{{- if .IsAWG }}
MTU = {{.MTU}}
{{- end }}
{{- if .IsAWG }}
{{.AWG}}
{{- end }}

# client host {{.Host.Name}} (routed via the proxer)
[Peer]
PublicKey = {{.Host.GWPublicKey}}
PresharedKey = {{.Host.WGPreSharedKey}}
Endpoint = {{.Endpoint}}:{{.Host.ListenPort}}
AllowedIPs = {{.Host.TunnelIPv4}}, {{.Host.TunnelIPv6}}
PersistentKeepalive = {{.Keepalive}}
`

var (
	clientTpl   = template.Must(template.New("client").Parse(clientTplStr))
	consumerTpl = template.Must(template.New("consumer").Parse(consumerTplStr))
)

// RenderGWConfig renders the proxer-side config for one host.
func (w *WG) RenderGWConfig(h store.Host) ([]byte, error) {
	if h.State != "active" {
		return nil, nil // suspended hosts: interface absent (reconcile removes)
	}
	// Defence in depth: the API refuses a consumer key equal to the client's,
	// but a row written before that guard (or by hand) must not turn into a
	// silently broken interface. Two peers sharing a PublicKey means one of
	// them loses its AllowedIPs, and the tunnel handshakes while carrying
	// nothing — an error is far cheaper to diagnose.
	if h.ConsumerWGPublicKey != nil && *h.ConsumerWGPublicKey != "" && *h.ConsumerWGPublicKey == h.WGPublicKey {
		return nil, fmt.Errorf("host %q: consumer key equals the client key; one key cannot be two peers", h.Name)
	}
	var b strings.Builder
	b.WriteString("# Managed by dyatel-core. Do not edit.\n")
	b.WriteString("[Interface]\n")
	b.WriteString(fmt.Sprintf("Address = %s/32, %s/128\n", w.cfg.GatewayIP(h.Transport), w.cfg.GatewayIPv6(h.Transport)))
	b.WriteString(fmt.Sprintf("ListenPort = %d\n", h.ListenPort))
	b.WriteString(fmt.Sprintf("PrivateKey = %s\n", h.GWPrivateKey))
	if h.Transport == "amneziawg" {
		b.WriteString(fmt.Sprintf("MTU = %d\n", w.cfg.AWGMTU))
		// same obfuscation as the peers: the proxer must junk-pad identically
		p, err := ParseAWGParams(h.Params)
		if err != nil {
			return nil, err
		}
		b.WriteString(p.Render())
	}
	b.WriteString("Table = off\n")
	b.WriteString(fmt.Sprintf("# client %s (%s)\n", h.Name, h.Transport))
	// The client peer exists only when its BYOK key is registered; a
	// consumer-only host renders a valid peerless config until then.
	if h.WGPublicKey != "" {
		b.WriteString(fmt.Sprintf("[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = %s, %s\n\n",
			h.WGPublicKey, h.WGPreSharedKey,
			strings.TrimSuffix(h.TunnelIPv4, "/32"), strings.TrimSuffix(h.TunnelIPv6, "/128")))
	}
	if h.ConsumerWGPublicKey != nil && *h.ConsumerWGPublicKey != "" && h.ConsumerTunnelIPv4 != nil {
		b.WriteString("# consumer\n")
		b.WriteString(fmt.Sprintf("[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = %s, %s\n\n",
			*h.ConsumerWGPublicKey, h.WGPreSharedKey,
			strings.TrimSuffix(*h.ConsumerTunnelIPv4, "/32"),
			strings.TrimSuffix(deref(h.ConsumerTunnelIPv6), "/128")))
	}
	return []byte(b.String()), nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

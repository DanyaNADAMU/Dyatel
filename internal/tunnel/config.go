package tunnel

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"

	"nadamu/dyatel/internal/transport/wireguard"
)

// DefaultMTU matches wg-quick's wireguard default; AmneziaWG pins 1280
// (obfuscation headroom plus the IPv6 minimum, RFC 8200).
const (
	DefaultMTU    = 1420
	AmneziaWGMTU  = 1280
	PlaceholderPK = "{{PRIVATE_KEY}}"
)

// Config is the parsed client-side tunnel config: the same material the
// daemon renders for wg-quick, in a form the embedded device can consume.
type Config struct {
	PrivateKey string
	Addresses  []string // "10.66.66.25" / "fd66:66::19", suffixes stripped
	MTU        int
	// AWG carries the AmneziaWG obfuscation knobs (lower-case UAPI names).
	// Empty means plain WireGuard: the same engine then speaks stock WG.
	AWG           map[string]string
	PeerPublicKey string
	PeerPSK       string
	Endpoint      string
	AllowedIPs    []string
	Keepalive     int
	// ListenPort pins the local UDP port (0 = ephemeral). Only the side that
	// is dialed needs it; clients always leave it at 0.
	ListenPort int
}

// awgKeys lists the UAPI knobs of the obfuscated fork in render order.
var awgKeys = []string{"jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5"}

// Header marks a config that carries dyatel directives. wg-quick ignores it
// as a comment, so one file serves both the userspace `up --config` path and
// a plain `wg-quick up` on a rootful machine.
const Header = "# dyatel-config: v1"

// ForwardDirective embeds one published port in a config comment. Exporting
// forwards next to the tunnel parameters turns a single .conf file into the
// whole Tier-0 contract: no daemon, no API and no extra flags are needed to
// bring the tunnel up.
const ForwardDirective = "# dyatel-forward:"

// ParseWGQuick reads a wg-quick/awg-quick config (what GET /config/client
// returns) and, when privateKey is non-empty, substitutes it for the
// placeholder — the private key never comes from the daemon.
func ParseWGQuick(raw []byte, privateKey string) (*Config, error) {
	c, _, err := ParseWGQuickWithForwards(raw, privateKey)
	return c, err
}

// ParseWGQuickWithForwards is ParseWGQuick plus the embedded
// `# dyatel-forward:` directives, deduplicated in file order.
func ParseWGQuickWithForwards(raw []byte, privateKey string) (*Config, []Forward, error) {
	c := &Config{AWG: map[string]string{}}
	var embedded []Forward
	seen := map[Forward]bool{}
	section := ""
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToLower(line), ForwardDirective) {
			spec := strings.TrimSpace(line[len(ForwardDirective):])
			f, err := ParseForward(spec)
			if err != nil {
				return nil, nil, fmt.Errorf("config directive: %w", err)
			}
			if !seen[f] {
				seen[f] = true
				embedded = append(embedded, f)
			}
			continue
		}
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			section = strings.ToLower(strings.Trim(line, "[]"))
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch section {
		case "interface":
			switch strings.ToLower(k) {
			case "address":
				for _, a := range strings.Split(v, ",") {
					addr, _, err := net.ParseCIDR(strings.TrimSpace(a))
					if err != nil || addr == nil {
						return nil, nil, fmt.Errorf("bad Address entry %q", strings.TrimSpace(a))
					}
					c.Addresses = append(c.Addresses, addr.String())
				}
			case "privatekey":
				c.PrivateKey = v
			case "mtu":
				n, err := strconv.Atoi(v)
				if err != nil || n <= 0 {
					return nil, nil, fmt.Errorf("bad MTU %q", v)
				}
				c.MTU = n
			default:
				if isAWGKey(strings.ToLower(k)) {
					c.AWG[strings.ToLower(k)] = v
				}
			}
		case "peer":
			switch strings.ToLower(k) {
			case "publickey":
				c.PeerPublicKey = v
			case "presharedkey":
				c.PeerPSK = v
			case "endpoint":
				c.Endpoint = v
			case "allowedips":
				for _, a := range strings.Split(v, ",") {
					c.AllowedIPs = append(c.AllowedIPs, strings.TrimSpace(a))
				}
			case "persistentkeepalive":
				n, err := strconv.Atoi(v)
				if err != nil {
					return nil, nil, fmt.Errorf("bad PersistentKeepalive %q", v)
				}
				c.Keepalive = n
			}
		}
	}
	if privateKey != "" {
		c.PrivateKey = privateKey
	}
	if c.PrivateKey == "" || c.PrivateKey == PlaceholderPK {
		return nil, nil, fmt.Errorf("no private key: pass --key FILE (the daemon never holds it)")
	}
	if len(c.Addresses) == 0 {
		return nil, nil, fmt.Errorf("config has no Address")
	}
	if c.PeerPublicKey == "" || c.Endpoint == "" {
		return nil, nil, fmt.Errorf("config has no [Peer] with PublicKey and Endpoint")
	}
	if c.MTU == 0 {
		c.MTU = DefaultMTU
		if len(c.AWG) > 0 {
			c.MTU = AmneziaWGMTU
		}
	}
	if c.Keepalive == 0 {
		c.Keepalive = 25
	}
	return c, embedded, nil
}

func isAWGKey(k string) bool {
	for _, want := range awgKeys {
		if k == want {
			return true
		}
	}
	return false
}

// OverrideEndpoint rewrites the dial target (the fake-IP DNS trap on client
// machines makes the rendered name unreliable).
func (c *Config) OverrideEndpoint(hostPort string) error {
	if hostPort == "" {
		return nil
	}
	if _, _, err := net.SplitHostPort(hostPort); err != nil {
		return fmt.Errorf("bad --endpoint %q: want host:port", hostPort)
	}
	c.Endpoint = hostPort
	return nil
}

// ToUAPI renders the device configuration the wireguard-go/amneziawg-go
// IpcSet parser accepts. The endpoint is resolved: the parser rejects names.
func (c *Config) ToUAPI() (string, error) {
	priv, err := keyHex(c.PrivateKey)
	if err != nil {
		return "", fmt.Errorf("private key: %w", err)
	}
	peer, err := keyHex(c.PeerPublicKey)
	if err != nil {
		return "", fmt.Errorf("peer public key: %w", err)
	}
	ep, err := net.ResolveUDPAddr("udp", c.Endpoint)
	if err != nil {
		return "", fmt.Errorf("resolve endpoint %q: %w", c.Endpoint, err)
	}
	var b strings.Builder
	b.WriteString("private_key=" + priv + "\n")
	for _, k := range awgKeys {
		if v, ok := c.AWG[k]; ok {
			b.WriteString(k + "=" + v + "\n")
		}
	}
	b.WriteString("replace_peers=true\n")
	b.WriteString("public_key=" + peer + "\n")
	if c.PeerPSK != "" {
		psk, err := keyHex(c.PeerPSK)
		if err != nil {
			return "", fmt.Errorf("preshared key: %w", err)
		}
		b.WriteString("preshared_key=" + psk + "\n")
	}
	b.WriteString(fmt.Sprintf("endpoint=%s\n", ep.String()))
	b.WriteString(fmt.Sprintf("persistent_keepalive_interval=%d\n", c.Keepalive))
	b.WriteString("replace_allowed_ips=true\n")
	for _, a := range c.AllowedIPs {
		b.WriteString("allowed_ip=" + a + "\n")
	}
	return b.String(), nil
}

func keyHex(b64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", err
	}
	if len(raw) != 32 {
		return "", fmt.Errorf("not a 32-byte wg key")
	}
	return hex.EncodeToString(raw), nil
}

// PublicKeyOf derives the base64 public key of a private key, so the CLI can
// print what the daemon will register without shelling out to `wg`. The curve
// math needs the decoded 32 bytes, not their hex form.
func PublicKeyOf(privateB64 string) (string, error) {
	if _, err := keyHex(privateB64); err != nil {
		return "", err
	}
	return wireguard.PublicKey(privateB64)
}

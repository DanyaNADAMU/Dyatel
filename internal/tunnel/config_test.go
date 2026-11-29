package tunnel

import (
	"strings"
	"testing"

	"nadamu/dyatel/internal/config"
	"nadamu/dyatel/internal/store"
	"nadamu/dyatel/internal/transport/wireguard"
)

func renderClient(t *testing.T, transport string) []byte {
	t.Helper()
	cfg := &config.Config{
		PublicEndpointHost: "dyatel.test.nada.mu",
		PublicIPv4:         "195.58.153.219",
		AWGMTU:             1280,
		TunnelIPv4NetWG:    "10.66.66.0/24",
		TunnelIPv6NetWG:    "fd66:66::/64",
		TunnelIPv4NetAWG:   "10.77.77.0/24",
		TunnelIPv6NetAWG:   "fd77:77::/64",
	}
	v4, v6 := "10.66.66.25/32", "fd66:66::19/128"
	if transport == "amneziawg" {
		v4, v6 = "10.77.77.25/32", "fd77:77::19/128"
	}
	h := store.Host{
		Name: "danya", Transport: transport, TunnelIPv4: v4, TunnelIPv6: v6,
		ListenPort: 51826, Keepalive: 25, State: "active",
		WGPublicKey:    "I5ppjgq3jcpX5E4UaCGAxNiyqimKpdqcvkz5fJzEg1Q=",
		WGPreSharedKey: "B7GmejcOfk3dz0xD3wiD6E/SdfioM01vWBuKjLaTqzY=",
		GWPublicKey:    "iSw4vOnWok9ZpJpvqTb5bQKmW2GVxjRSy9IGqHJ2uXM=",
		GWPrivateKey:   "unused",
		Params:         []byte(`{"jc":4}`),
	}
	raw, err := wireguard.New(cfg).RenderClientConfig(h)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	return raw
}

func TestParseWireGuardRendersPlainUAPI(t *testing.T) {
	key := "yEIQmZzSZBPF/pV/oQ3OATXK/clzpe3tUDfkJ1xEZ2A="
	c, err := ParseWGQuick(renderClient(t, "wireguard"), key)
	if err != nil {
		t.Fatal(err)
	}
	if c.MTU != DefaultMTU {
		t.Fatalf("mtu = %d, want %d", c.MTU, DefaultMTU)
	}
	if len(c.AWG) != 0 {
		t.Fatalf("plain wireguard carried awg knobs: %v", c.AWG)
	}
	if len(c.Addresses) != 2 || c.Addresses[0] != "10.66.66.25" || c.Addresses[1] != "fd66:66::19" {
		t.Fatalf("addresses = %v", c.Addresses)
	}
	uapi, err := c.ToUAPI()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(uapi, "jc=") || strings.Contains(uapi, "h1=") {
		t.Fatalf("plain wireguard UAPI carries awg knobs:\n%s", uapi)
	}
	for _, want := range []string{"private_key=", "public_key=", "preshared_key=",
		"endpoint=195.58.153.219:51826", "persistent_keepalive_interval=25", "allowed_ip=10.66.66.1/32"} {
		if !strings.Contains(uapi, want) {
			t.Errorf("uapi missing %q:\n%s", want, uapi)
		}
	}
}

func TestParseAmneziaWGRendersKnobs(t *testing.T) {
	c, err := ParseWGQuick(renderClient(t, "amneziawg"), "yEIQmZzSZBPF/pV/oQ3OATXK/clzpe3tUDfkJ1xEZ2A=")
	if err != nil {
		t.Fatal(err)
	}
	if c.MTU != AmneziaWGMTU {
		t.Fatalf("mtu = %d, want %d", c.MTU, AmneziaWGMTU)
	}
	if c.AWG["jc"] != "4" || c.AWG["h1"] != "5325" || c.AWG["s1"] != "88" {
		t.Fatalf("awg knobs not parsed: %v", c.AWG)
	}
	uapi, err := c.ToUAPI()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"jc=4", "jmin=40", "s1=88", "h1=5325", "h4=41"} {
		if !strings.Contains(uapi, want) {
			t.Errorf("uapi missing %q:\n%s", want, uapi)
		}
	}
}

func TestParseRejectsPlaceholderKey(t *testing.T) {
	if _, err := ParseWGQuick(renderClient(t, "wireguard"), ""); err == nil {
		t.Fatal("expected error without a private key")
	}
}

func TestOverrideEndpointRequiresHostPort(t *testing.T) {
	c, err := ParseWGQuick(renderClient(t, "wireguard"), "yEIQmZzSZBPF/pV/oQ3OATXK/clzpe3tUDfkJ1xEZ2A=")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.OverrideEndpoint("nonsense"); err == nil {
		t.Fatal("bad endpoint accepted")
	}
	if err := c.OverrideEndpoint("10.0.40.21:51826"); err != nil {
		t.Fatal(err)
	}
	if c.Endpoint != "10.0.40.21:51826" {
		t.Fatalf("endpoint = %q", c.Endpoint)
	}
}

// TestToUAPIPutsAllowedIPsAfterReplace guards the one ordering the wireguard-go
// / amneziawg-go IpcSet parser is strict about: each replace_allowed_ips=true
// clears the peer's allowed-IP list, so any allowed_ip= emitted before it is
// silently dropped and the peer ends up with no routes at all — a tunnel that
// handshakes but never passes traffic. Both engines share the parser, so both
// transports are pinned here.
func TestToUAPIPutsAllowedIPsAfterReplace(t *testing.T) {
	for _, transport := range []string{"wireguard", "amneziawg"} {
		t.Run(transport, func(t *testing.T) {
			c, err := ParseWGQuick(renderClient(t, transport), "yEIQmZzSZBPF/pV/oQ3OATXK/clzpe3tUDfkJ1xEZ2A=")
			if err != nil {
				t.Fatal(err)
			}
			// Several allowed IPs make a truncated list detectable.
			c.AllowedIPs = []string{"10.66.66.1/32", "fd66:66::1/128"}
			uapi, err := c.ToUAPI()
			if err != nil {
				t.Fatal(err)
			}
			lastReplace, allowed := -1, 0
			for i, line := range strings.Split(uapi, "\n") {
				switch {
				case line == "replace_allowed_ips=true":
					lastReplace = i
				case strings.HasPrefix(line, "allowed_ip="):
					allowed++
					if lastReplace < 0 {
						t.Errorf("allowed_ip before any replace_allowed_ips=true at line %d:\n%s", i, uapi)
					} else if i < lastReplace {
						t.Errorf("allowed_ip at line %d precedes replace_allowed_ips=true at line %d:\n%s", i, lastReplace, uapi)
					}
				}
			}
			if lastReplace < 0 {
				t.Fatalf("uapi has no replace_allowed_ips=true:\n%s", uapi)
			}
			if allowed != len(c.AllowedIPs) {
				t.Fatalf("uapi carries %d allowed_ip lines, want %d:\n%s", allowed, len(c.AllowedIPs), uapi)
			}
			// The device-level list is replaced once, not per line.
			if n := strings.Count(uapi, "replace_allowed_ips=true"); n != 1 {
				t.Fatalf("replace_allowed_ips=true appears %d times, want 1:\n%s", n, uapi)
			}
		})
	}
}

// TestParseWGQuickWithForwards pins the Tier-0 contract: one exported file
// carries both the tunnel parameters and the published ports, deduplicated.
func TestParseWGQuickWithForwards(t *testing.T) {
	raw := append([]byte(Header+"\n"+
		ForwardDirective+" 25565/tcp\n"+
		ForwardDirective+" 19132/udp\n"+
		ForwardDirective+" 25565/tcp\n\n"), renderClient(t, "amneziawg")...)
	c, fwds, err := ParseWGQuickWithForwards(raw, "yEIQmZzSZBPF/pV/oQ3OATXK/clzpe3tUDfkJ1xEZ2A=")
	if err != nil {
		t.Fatal(err)
	}
	if c.Endpoint == "" || c.PeerPSK == "" {
		t.Fatalf("config not parsed from an exported file: %+v", c)
	}
	want := []Forward{{"tcp", 25565}, {"udp", 19132}}
	if len(fwds) != len(want) || fwds[0] != want[0] || fwds[1] != want[1] {
		t.Fatalf("forwards = %v, want %v", fwds, want)
	}

	// A malformed directive must fail loudly instead of silently dropping a
	// published port.
	bad := append([]byte(ForwardDirective+" nope\n"), renderClient(t, "wireguard")...)
	if _, _, err := ParseWGQuickWithForwards(bad, "yEIQmZzSZBPF/pV/oQ3OATXK/clzpe3tUDfkJ1xEZ2A="); err == nil {
		t.Fatal("bad forward directive accepted")
	}
}

func TestParseForward(t *testing.T) {
	cases := map[string]Forward{"8080": {"tcp", 8080}, "8080/udp": {"udp", 8080}, "53/UDP": {"udp", 53}}
	for in, want := range cases {
		got, err := ParseForward(in)
		if err != nil || got != want {
			t.Fatalf("ParseForward(%q) = %+v, %v; want %+v", in, got, err, want)
		}
	}
	for _, bad := range []string{"0", "70000", "80/sctp", "x"} {
		if _, err := ParseForward(bad); err == nil {
			t.Fatalf("ParseForward(%q) accepted", bad)
		}
	}
}

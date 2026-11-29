package wireguard

import (
	"strings"
	"testing"

	"nadamu/dyatel/internal/store"
)

// TestRenderGWConfigRejectsDuplicatePeerKeys is the last line of defence: a row
// whose consumer key equals the client key produces two [Peer] blocks with one
// PublicKey, and WireGuard silently keeps a single peer — a tunnel that
// handshakes and carries nothing. Rendering must fail instead, so the reconcile
// loop reports it rather than shipping a broken interface.
func TestRenderGWConfigRejectsDuplicatePeerKeys(t *testing.T) {
	w := testWG()
	const k = "I5ppjgq3jcpX5E4UaCGAxNiyqimKpdqcvkz5fJzEg1Q="

	h := store.Host{
		Name: "dup", Transport: "wireguard", State: "active",
		ListenPort: 51820, Keepalive: 25,
		WGPublicKey:         k,
		ConsumerWGPublicKey: ptr(k),
		TunnelIPv4:          "10.66.66.2/32", TunnelIPv6: "fd66:66::2/128",
		ConsumerTunnelIPv4: ptr("10.66.66.3/32"), ConsumerTunnelIPv6: ptr("fd66:66::3/128"),
		GWPrivateKey: "unused", GWPublicKey: "iSw4vOnWok9ZpJpvqTb5bQKmW2GVxjRSy9IGqHJ2uXM=",
		WGPreSharedKey: "B7GmejcOfk3dz0xD3wiD6E/SdfioM01vWBuKjLaTqzY=",
	}
	if _, err := w.RenderGWConfig(h); err == nil {
		t.Fatal("duplicate peer key rendered without an error")
	}
}

// TestRenderGWConfigTwoPeersWhenKeysDiffer keeps the legitimate two-peer shape:
// a different device of the same person is a separate peer with its own
// AllowedIPs, and both must survive rendering.
func TestRenderGWConfigTwoPeersWhenKeysDiffer(t *testing.T) {
	w := testWG()
	h := store.Host{
		Name: "two", Transport: "wireguard", State: "active",
		ListenPort: 51821, Keepalive: 25,
		WGPublicKey:         "I5ppjgq3jcpX5E4UaCGAxNiyqimKpdqcvkz5fJzEg1Q=",
		ConsumerWGPublicKey: ptr("kM3nZb0kBpBsYQXbq9v0Vi0mXWfHfjHfJpQ0kq7vZTo="),
		TunnelIPv4:          "10.66.66.4/32", TunnelIPv6: "fd66:66::4/128",
		ConsumerTunnelIPv4: ptr("10.66.66.5/32"), ConsumerTunnelIPv6: ptr("fd66:66::5/128"),
		GWPrivateKey: "unused", GWPublicKey: "iSw4vOnWok9ZpJpvqTb5bQKmW2GVxjRSy9IGqHJ2uXM=",
		WGPreSharedKey: "B7GmejcOfk3dz0xD3wiD6E/SdfioM01vWBuKjLaTqzY=",
	}
	raw, err := w.RenderGWConfig(h)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	conf := string(raw)
	if n := strings.Count(conf, "[Peer]"); n != 2 {
		t.Fatalf("expected 2 peers, got %d:\n%s", n, conf)
	}
	if !strings.Contains(conf, "10.66.66.4") || !strings.Contains(conf, "10.66.66.5") {
		t.Fatalf("peer addresses missing:\n%s", conf)
	}
}

func ptr(s string) *string { return &s }

package wireguard

import (
	"strings"
	"testing"
)

// TestRenderGWConfigSinglePeer pins the one-peer topology: a host has exactly
// one client peer, and rendering must never invent a second one.
func TestRenderGWConfigSinglePeer(t *testing.T) {
	w := testWG()
	h := testHost("one", "wireguard")
	raw, err := w.RenderGWConfig(h)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if n := strings.Count(string(raw), "[Peer]"); n != 1 {
		t.Fatalf("expected 1 peer, got %d:\n%s", n, raw)
	}
}

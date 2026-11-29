package api

import (
	"encoding/json"
	"strconv"
	"testing"
	"time"

	"nadamu/dyatel/internal/store"
)

// TestConsumerKeyMustDifferFromClientKey pins the defect that made tunnels
// handshake but carry nothing: registering the client's own key as the
// consumer's produced two [Peer] blocks with one PublicKey and two different
// AllowedIPs, so WireGuard kept one peer and dropped the other's traffic.
func TestConsumerKeyMustDifferFromClientKey(t *testing.T) {
	s := testServer(t)

	const clientKey = "a2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2s="
	name := "dup-" + strconv.FormatInt(time.Now().UnixNano(), 36)

	rec := do(t, s, "POST", "/api/v1/hosts", "dup@example.test", "", map[string]any{
		"name":          name,
		"wg_public_key": clientKey,
		"transport":     "wireguard",
	})
	if rec.Code != 200 && rec.Code != 201 {
		t.Fatalf("create host: %d %s", rec.Code, rec.Body)
	}
	var h store.Host
	if err := json.Unmarshal(rec.Body.Bytes(), &h); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = do(t, s, "DELETE", "/api/v1/hosts/"+h.ID.String(), "dup@example.test", "", nil) })

	// The client's own key must be refused as a consumer key.
	dup := do(t, s, "POST", "/api/v1/hosts/"+h.ID.String()+"/consumer-key", "dup@example.test", "",
		map[string]string{"wg_public_key": clientKey})
	if dup.Code != 409 {
		t.Fatalf("consumer key equal to the client key: got %d %s, want 409", dup.Code, dup.Body)
	}

	// Nothing may have been allocated or written on the way to the refusal.
	after := do(t, s, "GET", "/api/v1/hosts/"+h.ID.String(), "dup@example.test", "", nil)
	var got store.Host
	if err := json.Unmarshal(after.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.ConsumerWGPublicKey != nil || got.ConsumerTunnelIPv4 != nil {
		t.Fatalf("refused request left consumer state behind: %+v", got)
	}

	// A genuinely different device of the same person is still allowed.
	const secondDevice = "d29ybGQgaGVsbG8gOTg3NjU0MzIxRkVQQ0JBREVGSA=="
	ok := do(t, s, "POST", "/api/v1/hosts/"+h.ID.String()+"/consumer-key", "dup@example.test", "",
		map[string]string{"wg_public_key": secondDevice})
	if ok.Code != 204 {
		t.Fatalf("distinct consumer key: got %d %s, want 204", ok.Code, ok.Body)
	}
}

// TestConsumerKeyIdempotent keeps a repeated registration from moving the
// peer's address: the allocator hands out the next free slot, so a retry would
// silently renumber a live peer.
func TestConsumerKeyIdempotent(t *testing.T) {
	s := testServer(t)

	name := "idem-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	rec := do(t, s, "POST", "/api/v1/hosts", "idem@example.test", "", map[string]any{
		"name":          name,
		"wg_public_key": "a2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2s=",
		"transport":     "wireguard",
	})
	if rec.Code != 200 && rec.Code != 201 {
		t.Fatalf("create host: %d %s", rec.Code, rec.Body)
	}
	var h store.Host
	if err := json.Unmarshal(rec.Body.Bytes(), &h); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = do(t, s, "DELETE", "/api/v1/hosts/"+h.ID.String(), "idem@example.test", "", nil) })

	const device = "d29ybGQgaGVsbG8gOTg3NjU0MzIxRkVQQ0JBREVGSA=="
	if r := do(t, s, "POST", "/api/v1/hosts/"+h.ID.String()+"/consumer-key", "idem@example.test", "",
		map[string]string{"wg_public_key": device}); r.Code != 204 {
		t.Fatalf("first registration: %d %s", r.Code, r.Body)
	}
	first := do(t, s, "GET", "/api/v1/hosts/"+h.ID.String(), "idem@example.test", "", nil)
	var a store.Host
	_ = json.Unmarshal(first.Body.Bytes(), &a)

	if r := do(t, s, "POST", "/api/v1/hosts/"+h.ID.String()+"/consumer-key", "idem@example.test", "",
		map[string]string{"wg_public_key": device}); r.Code != 204 {
		t.Fatalf("repeated registration: %d %s, want 204", r.Code, r.Body)
	}
	second := do(t, s, "GET", "/api/v1/hosts/"+h.ID.String(), "idem@example.test", "", nil)
	var b store.Host
	_ = json.Unmarshal(second.Body.Bytes(), &b)

	if a.ConsumerTunnelIPv4 == nil || b.ConsumerTunnelIPv4 == nil {
		t.Fatal("consumer address missing after registration")
	}
	if *a.ConsumerTunnelIPv4 != *b.ConsumerTunnelIPv4 {
		t.Fatalf("idempotent re-registration moved the peer from %s to %s",
			*a.ConsumerTunnelIPv4, *b.ConsumerTunnelIPv4)
	}
}

package api

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestHostNameCollisionAfterTruncation pins the interface-name guard: the host
// name is up to 32 characters, the interface name is 15, so two long names can
// collapse onto one interface. The second one must be refused before any
// port/IP allocation happens, not fail later inside `ip link add`.
func TestHostNameCollisionAfterTruncation(t *testing.T) {
	s := testServer(t)

	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	// 12 characters: one past the 11 available after "awd-".
	long1 := ("moscow-game-" + suffix)[:12]
	long2 := ("moscow-gamer" + suffix)[:12]
	if long1 == long2 {
		t.Fatalf("test names must differ: %q", long1)
	}

	first := do(t, s, "POST", "/api/v1/hosts", "coll@example.test", "", map[string]any{
		"name":          long1,
		"wg_public_key": "aGVsbG8gd29ybGQgMTIzNDU2Nzg5MEFCQ0RFRg==",
		"transport":     "amneziawg",
	})
	if first.Code != 200 && first.Code != 201 {
		t.Fatalf("create first: %d %s", first.Code, first.Body)
	}
	var created struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(first.Body.Bytes(), &created)
	t.Cleanup(func() { _ = do(t, s, "DELETE", "/api/v1/hosts/"+created.ID, "coll@example.test", "", nil) })

	second := do(t, s, "POST", "/api/v1/hosts", "coll@example.test", "", map[string]any{
		"name":          long2,
		"wg_public_key": "aGVsbG8gd29ybGQgMTIzNDU2Nzg5MEFCQ0RFRg==",
		"transport":     "amneziawg",
	})
	if second.Code != 409 {
		t.Fatalf("colliding interface: got %d %s, want 409", second.Code, second.Body)
	}
	if body := second.Body.String(); !strings.Contains(body, "collides with host") {
		t.Fatalf("refusal should name the clash: %s", body)
	}

	// A short name is fine, and the other transport has its own namespace.
	short := ("ok-" + suffix)[:11]
	if rec := do(t, s, "POST", "/api/v1/hosts", "coll@example.test", "", map[string]any{
		"name":          short,
		"wg_public_key": "aGVsbG8gd29ybGQgMTIzNDU2Nzg5MEFCQ0RFRg==",
		"transport":     "wireguard",
	}); rec.Code != 200 && rec.Code != 201 {
		t.Fatalf("short name on wireguard: %d %s", rec.Code, rec.Body)
	} else {
		var made struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &made)
		t.Cleanup(func() { _ = do(t, s, "DELETE", "/api/v1/hosts/"+made.ID, "coll@example.test", "", nil) })
	}

	// The same long name on the other transport keeps its own interface
	// namespace ("wgd-…"), but hosts.name is globally unique, so the database
	// refuses it outright. The guard must not mask that as a 200 and then fail
	// with a raw SQL error somewhere else.
	if rec := do(t, s, "POST", "/api/v1/hosts", "coll@example.test", "", map[string]any{
		"name":          long1,
		"wg_public_key": "aGVsbG8gd29ybGQgMTIzNDU2Nzg5MEFCQ0RFRg==",
		"transport":     "wireguard",
	}); rec.Code != 409 && rec.Code != 400 {
		t.Fatalf("duplicate host name: got %d %s, want a client error", rec.Code, rec.Body)
	}
}

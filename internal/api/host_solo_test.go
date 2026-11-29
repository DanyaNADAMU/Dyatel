package api

import (
	"encoding/json"
	"strconv"
	"testing"
	"time"

	"nadamu/dyatel/internal/store"
)

// TestHostWithoutConsumer pins the single-owner path (migration 0005): an
// owner who invites nobody must still be able to register a host, see it
// once, and be told there is no consumer config to fetch.
func TestHostWithoutConsumer(t *testing.T) {
	s := testServer(t)

	name := "solo-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	rec := do(t, s, "POST", "/api/v1/hosts", "solo@example.test", "", map[string]any{
		"name":          name,
		"wg_public_key": "aGVsbG8gd29ybGQgMTIzNDU2Nzg5MEFCQ0RFRg==",
		"transport":     "wireguard",
		// consumer_id deliberately absent: no invitation
	})
	if rec.Code != 200 && rec.Code != 201 {
		t.Fatalf("create single-owner host: %d %s", rec.Code, rec.Body)
	}
	var h store.Host
	if err := json.Unmarshal(rec.Body.Bytes(), &h); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = do(t, s, "DELETE", "/api/v1/hosts/"+h.ID.String(), "solo@example.test", "", nil) })

	if h.ConsumerID != h.OwnerID {
		t.Fatalf("consumer_id = %s, want the owner %s", h.ConsumerID, h.OwnerID)
	}

	// The host must appear exactly once in its owner's list, not twice because
	// owner_id and consumer_id are equal.
	list := do(t, s, "GET", "/api/v1/hosts/", "solo@example.test", "", nil)
	if list.Code != 200 {
		t.Fatalf("list: %d %s", list.Code, list.Body)
	}
	var hosts []store.Host
	if err := json.Unmarshal(list.Body.Bytes(), &hosts); err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, x := range hosts {
		if x.ID == h.ID {
			seen++
		}
	}
	if seen != 1 {
		t.Fatalf("host listed %d times, want 1", seen)
	}

	// No consumer key was registered, so the consumer config must be refused
	// with the precondition the CLI already understands.
	if cc := do(t, s, "GET", "/api/v1/hosts/"+h.ID.String()+"/config/consumer", "solo@example.test", "", nil); cc.Code != 412 {
		t.Fatalf("consumer config without key: %d %s, want 412", cc.Code, cc.Body)
	}

	// Inviting a real person and then dropping the invitation must both work.
	inv := do(t, s, "POST", "/api/v1/hosts", "guest@example.test", "", nil)
	_ = inv
	u := do(t, s, "GET", "/api/v1/me", "guest@example.test", "", nil)
	var guest struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(u.Body.Bytes(), &guest); err != nil || guest.ID == "" {
		t.Fatalf("provision guest: %v %s", err, u.Body)
	}
	patch := do(t, s, "PATCH", "/api/v1/hosts/"+h.ID.String(), "solo@example.test", "", map[string]any{
		"consumer_id": guest.ID,
	})
	if patch.Code != 200 {
		t.Fatalf("invite consumer: %d %s", patch.Code, patch.Body)
	}
	drop := do(t, s, "PATCH", "/api/v1/hosts/"+h.ID.String(), "solo@example.test", "", map[string]any{
		"consumer_id": "",
	})
	if drop.Code != 200 {
		t.Fatalf("drop invitation: %d %s", drop.Code, drop.Body)
	}
	var after store.Host
	if err := json.Unmarshal(drop.Body.Bytes(), &after); err != nil {
		t.Fatal(err)
	}
	if after.ConsumerID != after.OwnerID {
		t.Fatalf("drop invitation left consumer %s, want owner %s", after.ConsumerID, after.OwnerID)
	}
}

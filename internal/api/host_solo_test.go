package api

import (
	"encoding/json"
	"strconv"
	"testing"
	"time"

	"nadamu/dyatel/internal/store"
)

// TestHostIsSingleOwner pins the only host shape left after v3: a host has one
// owner, no invited peer, is listed exactly once for that owner, and its
// client config renders without any extra key registration.
func TestHostIsSingleOwner(t *testing.T) {
	s := testServer(t)

	name := "solo-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	rec := do(t, s, "POST", "/api/v1/hosts", "solo@example.test", "", map[string]any{
		"name":          name,
		"wg_public_key": "aGVsbG8gd29ybGQgMTIzNDU2Nzg5MEFCQ0RFRg==",
		"transport":     "wireguard",
	})
	if rec.Code != 200 && rec.Code != 201 {
		t.Fatalf("create host: %d %s", rec.Code, rec.Body)
	}
	var h store.Host
	if err := json.Unmarshal(rec.Body.Bytes(), &h); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = do(t, s, "DELETE", "/api/v1/hosts/"+h.ID.String(), "solo@example.test", "", nil) })

	// The host must appear exactly once in its owner's list: the removed
	// consumer branch used to risk listing a host twice.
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

	// The client config renders straight away; there is no second side.
	if cfg := do(t, s, "GET", "/api/v1/hosts/"+h.ID.String()+"/config/client", "solo@example.test", "", nil); cfg.Code != 200 {
		t.Fatalf("client config: %d %s", cfg.Code, cfg.Body)
	}
}

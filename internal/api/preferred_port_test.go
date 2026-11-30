package api

import (
	"net/http"
	"strconv"
	"testing"
	"time"
)

// TestPreferredPortConflictAnswers409 pins the status a duplicate pin must
// produce. It used to answer 500 with the allocator's text, which reads like a
// daemon failure; an operator pinning the same 6666/7777 on a second host is a
// client conflict on a valid number.
func TestPreferredPortConflictAnswers409(t *testing.T) {
	s := testServer(t)
	sub := "pin-409-" + strconv.FormatInt(time.Now().UnixNano(), 36) + "@example.test"
	do(t, s, http.MethodGet, "/api/v1/me", sub, "", nil)

	first := map[string]any{
		"name":           "pin-409-a-" + strconv.FormatInt(time.Now().UnixNano(), 36),
		"transport":      "wireguard",
		"preferred_port": 7777,
		"wg_public_key":  "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
	}
	if rec := do(t, s, http.MethodPost, "/api/v1/hosts/", sub, "", first); rec.Code != http.StatusOK {
		t.Fatalf("first pinned host: %d %s", rec.Code, rec.Body)
	}

	second := map[string]any{
		"name":           "pin-409-b-" + strconv.FormatInt(time.Now().UnixNano()+1, 36),
		"transport":      "wireguard",
		"preferred_port": 7777,
		"wg_public_key":  "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
	}
	if rec := do(t, s, http.MethodPost, "/api/v1/hosts/", sub, "", second); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate preferred port: got %d %s, want 409", rec.Code, rec.Body)
	}

	bad := map[string]any{
		"name":           "pin-409-c-" + strconv.FormatInt(time.Now().UnixNano()+2, 36),
		"transport":      "wireguard",
		"preferred_port": 80,
		"wg_public_key":  "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=",
	}
	if rec := do(t, s, http.MethodPost, "/api/v1/hosts/", sub, "", bad); rec.Code != http.StatusBadRequest {
		t.Fatalf("impossible preferred port: got %d %s, want 400", rec.Code, rec.Body)
	}
}

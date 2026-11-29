package api

import (
	"encoding/json"
	"testing"
	"time"
)

// TestTokenListHidesRevoked pins the listing contract: a revoked token is
// history, not inventory. The API used to keep returning it, so an already
// revoked credential looked live — the cleanup of three revoked tokens on
// production appeared to have failed when it had in fact succeeded, and the
// audit trail of the revoke lives in events, not in this list.
func TestTokenListHidesRevoked(t *testing.T) {
	s := testServer(t)
	sub := "revoked-list@example.test"
	suffix := time.Now().Format("150405.000000")

	mint := func(label string) (id, secret string) {
		t.Helper()
		rec := do(t, s, "POST", "/api/v1/tokens", sub, "", map[string]string{"label": label + "-" + suffix})
		if rec.Code != 200 {
			t.Fatalf("create %s: %d %s", label, rec.Code, rec.Body)
		}
		var out struct {
			ID    string `json:"id"`
			Token string `json:"token"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out.ID, out.Token
	}

	keepID, keepSecret := mint("keep")
	goneID, _ := mint("gone")

	if rec := tokenReq(t, s, "DELETE", "/api/v1/tokens/"+goneID, keepSecret, nil); rec.Code != 204 {
		t.Fatalf("revoke: %d %s", rec.Code, rec.Body)
	}

	rec := tokenReq(t, s, "GET", "/api/v1/tokens", keepSecret, nil)
	if rec.Code != 200 {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}
	var listed []struct {
		ID    string `json:"id"`
		Label string `json:"label"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, tok := range listed {
		seen[tok.ID] = true
		if tok.ID == goneID {
			t.Fatalf("revoked token %q is still listed", tok.Label)
		}
	}
	if !seen[keepID] {
		t.Fatal("live token disappeared from the list")
	}
}

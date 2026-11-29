package api

import (
	"encoding/json"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"nadamu/dyatel/internal/store"
)

// hostRef is the part of a host the scope tests need; keeping the id as a
// string avoids sprinkling uuid.String() through every URL.
type hostRef struct{ ID string }

func newHostFor(t *testing.T, s *Server, sub, consumerID string) hostRef {
	t.Helper()
	// Host names are capped at 11 characters by the interface namespace
	// (wgd-/awd- prefix), so the unique part is short.
	name := "s" + strconvBase36()
	in := map[string]any{
		"name":          name,
		"wg_public_key": "aGVsbG8gd29ybGQgMTIzNDU2Nzg5MEFCQ0RFRg==",
		"transport":     "wireguard",
	}
	if consumerID != "" {
		in["consumer_id"] = consumerID
	}
	rec := do(t, s, "POST", "/api/v1/hosts", sub, "", in)
	if rec.Code != 200 && rec.Code != 201 {
		t.Fatalf("create host: %d %s", rec.Code, rec.Body)
	}
	var h store.Host
	if err := json.Unmarshal(rec.Body.Bytes(), &h); err != nil {
		t.Fatal(err)
	}
	return hostRef{ID: h.ID.String()}
}

func strconvBase36() string {
	return strconv.FormatInt(time.Now().UnixNano()%1000000000, 36)
}

type minted struct {
	ID     string `json:"id"`
	Scope  string `json:"scope"`
	HostID string `json:"host_id"`
	Token  string `json:"token"`
}

func mintToken(t *testing.T, s *Server, sub string, body map[string]any) (*httptest.ResponseRecorder, minted) {
	t.Helper()
	rec := do(t, s, "POST", "/api/v1/tokens", sub, "", body)
	var out minted
	if rec.Code == 200 {
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
	}
	return rec, out
}

// TestCreateScopedTokenValidation pins the request contract: the scope/host
// pairing is enforced by the API (the CHECK constraint is the last line of
// defence, not the user-facing error).
func TestCreateScopedTokenValidation(t *testing.T) {
	s := testServer(t)
	owner := "scope-owner@example.test"
	h := newHostFor(t, s, owner, "")

	cases := []struct {
		name string
		body map[string]any
		code int
	}{
		{"unknown scope", map[string]any{"label": "x", "scope": "root"}, 400},
		{"host_read without host", map[string]any{"label": "x", "scope": "host_read"}, 400},
		{"host_read with bad uuid", map[string]any{"label": "x", "scope": "host_read", "host_id": "nope"}, 400},
		{"full with host", map[string]any{"label": "x", "scope": "full", "host_id": h.ID}, 400},
		{"missing label", map[string]any{"scope": "host_read", "host_id": h.ID}, 400},
		{"unknown host", map[string]any{"label": "x", "scope": "host_read", "host_id": "11111111-1111-1111-1111-111111111111"}, 404},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if rec, _ := mintToken(t, s, owner, c.body); rec.Code != c.code {
				t.Fatalf("got %d, want %d: %s", rec.Code, c.code, rec.Body)
			}
		})
	}

	// A stranger may not narrow to someone else's host...
	stranger := "scope-stranger@example.test"
	if rec, _ := mintToken(t, s, stranger, map[string]any{"label": "x", "scope": "host_read", "host_id": h.ID}); rec.Code != 403 {
		t.Fatalf("stranger scope: got %d, want 403", rec.Code)
	}
	// ...while the owner may.
	rec, ok := mintToken(t, s, owner, map[string]any{"label": "mine", "scope": "host_read", "host_id": h.ID})
	if rec.Code != 200 {
		t.Fatalf("owner scope: %d %s", rec.Code, rec.Body)
	}
	if ok.Scope != "host_read" || ok.HostID != h.ID || ok.Token == "" {
		t.Fatalf("minted scoped token = %+v", ok)
	}
}

// TestHostReadTokenIsCaged covers the whole contract of the runtime
// credential: it reads exactly one host, read-only, and nothing else.
func TestHostReadTokenIsCaged(t *testing.T) {
	s := testServer(t)
	owner := "cage-owner@example.test"
	mine := newHostFor(t, s, owner, "")
	other := newHostFor(t, s, owner, "")

	rec, tok := mintToken(t, s, owner, map[string]any{"label": "runtime", "scope": "host_read", "host_id": mine.ID})
	if rec.Code != 200 {
		t.Fatalf("mint: %d %s", rec.Code, rec.Body)
	}

	allowed := []struct{ method, path string }{
		{"GET", "/api/v1/me"},
		{"GET", "/api/v1/hosts"},
		{"GET", "/api/v1/hosts/"},
		{"GET", "/api/v1/hosts/" + mine.ID},
		{"GET", "/api/v1/hosts/" + mine.ID + "/"},
		{"GET", "/api/v1/hosts/" + mine.ID + "/config/client"},
		{"GET", "/api/v1/hosts/" + mine.ID + "/config/consumer"},
		{"GET", "/api/v1/hosts/" + mine.ID + "/forwards"},
		{"GET", "/api/v1/hosts/" + mine.ID + "/forwards/"},
	}
	for _, a := range allowed {
		// /config/consumer answers 412 until the consumer key is registered;
		// the point here is that the scope guard let the request through.
		rec := tokenReq(t, s, a.method, a.path, tok.Token, nil)
		if rec.Code != 200 && (rec.Code != 412 || !strings.HasSuffix(a.path, "/config/consumer")) {
			t.Errorf("%s %s: got %d: %s", a.method, a.path, rec.Code, rec.Body)
		}
	}

	denied := []struct{ method, path string }{
		{"GET", "/api/v1/status"},
		{"GET", "/api/v1/users"},
		{"GET", "/api/v1/events"},
		{"GET", "/api/v1/tokens"},
		{"POST", "/api/v1/tokens"},
		{"POST", "/api/v1/reconcile"},
		{"POST", "/api/v1/hosts"},
		{"PATCH", "/api/v1/hosts/" + mine.ID},
		{"DELETE", "/api/v1/hosts/" + mine.ID},
		{"GET", "/api/v1/hosts/" + other.ID},
		{"GET", "/api/v1/hosts/" + other.ID + "/config/client"},
		{"GET", "/api/v1/hosts/" + other.ID + "/forwards"},
		{"POST", "/api/v1/hosts/" + mine.ID + "/forwards"},
		{"GET", "/api/v1/hosts/" + mine.ID + "/dns"},
		{"POST", "/api/v1/hosts/" + mine.ID + "/dns"},
		{"GET", "/api/v1/hosts/" + mine.ID + "/dns/extra"},
	}
	for _, d := range denied {
		if rec := tokenReq(t, s, d.method, d.path, tok.Token, nil); rec.Code != 403 {
			t.Errorf("%s %s: got %d, want 403: %s", d.method, d.path, rec.Code, rec.Body)
		}
	}

	// /me reports the scope so `setup` can tell whether it must exchange.
	rec = tokenReq(t, s, "GET", "/api/v1/me", tok.Token, nil)
	var me struct {
		Scope  string `json:"scope"`
		HostID string `json:"host_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &me); err != nil {
		t.Fatal(err)
	}
	if me.Scope != "host_read" || me.HostID != mine.ID {
		t.Fatalf("me = %+v", me)
	}

	// The list is filtered to the binding: name resolution must work without
	// leaking a sibling host.
	rec = tokenReq(t, s, "GET", "/api/v1/hosts", tok.Token, nil)
	var hosts []store.Host
	if err := json.Unmarshal(rec.Body.Bytes(), &hosts); err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 1 || hosts[0].ID.String() != mine.ID {
		t.Fatalf("scoped host list = %+v", hosts)
	}
}

// TestAdminScopedTokenStaysBound proves scope is a property of the credential:
// an admin who mints a host_read token does not get admin reach through it.
func TestAdminScopedTokenStaysBound(t *testing.T) {
	s := testServer(t)
	owner := "admin-scope-owner@example.test"
	h := newHostFor(t, s, owner, "")

	// Break-glass admin (Basic) mints the scoped token for that host.
	rec := do(t, s, "POST", "/api/v1/tokens", "", "correcthorse", map[string]any{
		"label": "admin-runtime", "scope": "host_read", "host_id": h.ID,
	})
	if rec.Code != 200 {
		t.Fatalf("admin mint: %d %s", rec.Code, rec.Body)
	}
	var tok minted
	if err := json.Unmarshal(rec.Body.Bytes(), &tok); err != nil {
		t.Fatal(err)
	}
	if rec := tokenReq(t, s, "GET", "/api/v1/status", tok.Token, nil); rec.Code != 403 {
		t.Fatalf("admin scoped token reached /status: %d", rec.Code)
	}
	rec = tokenReq(t, s, "GET", "/api/v1/hosts", tok.Token, nil)
	if rec.Code != 200 {
		t.Fatalf("admin scoped list: %d", rec.Code)
	}
	var hosts []store.Host
	_ = json.Unmarshal(rec.Body.Bytes(), &hosts)
	if len(hosts) != 1 || hosts[0].ID.String() != h.ID {
		t.Fatalf("admin scoped list = %+v", hosts)
	}
}

// TestHostDeleteCascadesScopedToken: the binding is part of the credential's
// identity, so deleting the host must invalidate its runtime token.
func TestHostDeleteCascadesScopedToken(t *testing.T) {
	s := testServer(t)
	owner := "cascade-owner@example.test"
	h := newHostFor(t, s, owner, "")
	rec, tok := mintToken(t, s, owner, map[string]any{"label": "runtime", "scope": "host_read", "host_id": h.ID})
	if rec.Code != 200 {
		t.Fatalf("mint: %d %s", rec.Code, rec.Body)
	}
	if rec := do(t, s, "DELETE", "/api/v1/hosts/"+h.ID, owner, "", nil); rec.Code != 204 {
		t.Fatalf("delete host: %d %s", rec.Code, rec.Body)
	}
	if rec := tokenReq(t, s, "GET", "/api/v1/me", tok.Token, nil); rec.Code != 401 {
		t.Fatalf("token of deleted host still authenticates: %d", rec.Code)
	}
}

// TestConsumerCanMintScopedToken: the consumer side of a tunnel also runs
// `dyatelctl up`, so it needs a runtime token for the host it consumes.
func TestConsumerCanMintScopedToken(t *testing.T) {
	s := testServer(t)
	owner := "cons-owner@example.test"
	consumerSub := "cons-user@example.test"
	rec := do(t, s, "GET", "/api/v1/me", consumerSub, "", nil)
	var cu struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &cu); err != nil {
		t.Fatal(err)
	}
	h := newHostFor(t, s, owner, cu.ID)

	rec, tok := mintToken(t, s, consumerSub, map[string]any{"label": "runtime", "scope": "host_read", "host_id": h.ID})
	if rec.Code != 200 {
		t.Fatalf("consumer mint: %d %s", rec.Code, rec.Body)
	}
	// Scope passes the guard; the payload itself is still 412 until the
	// consumer key is registered (that is the tunnel's own precondition).
	if rec := tokenReq(t, s, "GET", "/api/v1/hosts/"+h.ID+"/config/consumer", tok.Token, nil); rec.Code != 200 && rec.Code != 412 {
		t.Fatalf("consumer config via scoped token: %d %s", rec.Code, rec.Body)
	}
}

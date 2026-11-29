package api

import (
	"encoding/json"
	"strconv"
	"testing"
	"time"

	"nadamu/dyatel/internal/store"
)

// TestHostDNSRecordCoversEveryPort pins RFC §3.5 after migration 0006: a name
// bound to the host is stored once, without a forward, and resolves for the
// whole machine; a name already taken by a forward is a 409.
func TestHostDNSRecordCoversEveryPort(t *testing.T) {
	s := testServer(t)
	s.cfg.DNSZone = "test.nada.mu"

	name := "dnsh-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	rec := do(t, s, "POST", "/api/v1/hosts", "dnsowner@example.test", "", map[string]any{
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
	t.Cleanup(func() { _ = do(t, s, "DELETE", "/api/v1/hosts/"+h.ID.String(), "dnsowner@example.test", "", nil) })

	sub := name + "-h"
	set := do(t, s, "POST", "/api/v1/hosts/"+h.ID.String()+"/dns", "dnsowner@example.test", "", map[string]string{"name": sub})
	if set.Code != 200 {
		t.Fatalf("set host dns: %d %s", set.Code, set.Body)
	}
	var d store.DNSRecord
	if err := json.Unmarshal(set.Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	if d.HostID == nil || *d.HostID != h.ID {
		t.Fatalf("record host_id = %v, want %s", d.HostID, h.ID)
	}
	if d.ForwardID != nil {
		t.Fatalf("host record carries forward_id %v", *d.ForwardID)
	}
	if d.Name != sub+".test.nada.mu" {
		t.Fatalf("name = %q", d.Name)
	}

	// Renaming to the same name is idempotent, not a conflict.
	if again := do(t, s, "POST", "/api/v1/hosts/"+h.ID.String()+"/dns", "dnsowner@example.test", "", map[string]string{"name": sub}); again.Code != 200 {
		t.Fatalf("idempotent set: %d %s", again.Code, again.Body)
	}

	// A forward on the same host may not steal the host's name.
	fRec := do(t, s, "POST", "/api/v1/hosts/"+h.ID.String()+"/forwards", "dnsowner@example.test", "", map[string]any{
		"public_port": 25502, "target_port": 25502, "proto": "tcp", "label": "g",
	})
	if fRec.Code != 200 {
		t.Fatalf("create forward: %d %s", fRec.Code, fRec.Body)
	}
	var fwd store.Forward
	_ = json.Unmarshal(fRec.Body.Bytes(), &fwd)
	if dup := do(t, s, "POST", "/api/v1/forwards/"+fwd.ID.String()+"/dns", "dnsowner@example.test", "", map[string]string{"name": sub}); dup.Code != 409 {
		t.Fatalf("forward reusing host name: %d %s, want 409", dup.Code, dup.Body)
	}

	// Both shapes are listed for the host, and only the owner may write.
	list := do(t, s, "GET", "/api/v1/hosts/"+h.ID.String()+"/dns", "dnsowner@example.test", "", nil)
	var all []store.DNSRecord
	if err := json.Unmarshal(list.Body.Bytes(), &all); err != nil {
		t.Fatal(err)
	}
	if len(all) != 1 || all[0].HostID == nil {
		t.Fatalf("host dns list = %+v", all)
	}
	if stranger := do(t, s, "POST", "/api/v1/hosts/"+h.ID.String()+"/dns", "stranger@example.test", "", map[string]string{"name": "nope"}); stranger.Code != 403 && stranger.Code != 404 {
		t.Fatalf("stranger set host dns: %d", stranger.Code)
	}

	if del := do(t, s, "DELETE", "/api/v1/hosts/"+h.ID.String()+"/dns", "dnsowner@example.test", "", nil); del.Code != 204 {
		t.Fatalf("delete host dns: %d %s", del.Code, del.Body)
	}
}

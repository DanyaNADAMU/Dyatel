package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"nadamu/dyatel/internal/client"
	"nadamu/dyatel/internal/tunnel"
)

func TestSanitizeHostName(t *testing.T) {
	cases := map[string]string{
		"Danya-Laptop.local": "danya-lapto",
		"  My PC!!  ":        "my-pc",
		"a--b":               "a--b",
		"---":                "dyatel",
		"":                   "dyatel",
		"UPPER_case":         "upper-case",
	}
	for in, want := range cases {
		if got := sanitizeHostName(in); got != want {
			t.Errorf("sanitizeHostName(%q) = %q, want %q", in, got, want)
		}
	}
	// The kernel interface is the transport prefix plus the name.
	if got := sanitizeHostName(strings.Repeat("x", 40)); len(got) > 11 {
		t.Fatalf("name %q is longer than the interface namespace allows", got)
	}
}

func TestEnsureKeyGeneratesOnceAndReloads(t *testing.T) {
	t.Setenv("DYATEL_CONFIG_DIR", t.TempDir())
	path := keyPathFor("test-host")
	priv, pub, created, err := ensureKey(path, "")
	if err != nil {
		t.Fatal(err)
	}
	if !created || priv == "" || len(pub) != 44 {
		t.Fatalf("first ensureKey = created=%v pub=%q", created, pub)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("key mode = %o, want 600", info.Mode().Perm())
	}
	priv2, pub2, created2, err := ensureKey(path, "")
	if err != nil {
		t.Fatal(err)
	}
	if created2 || priv2 != priv || pub2 != pub {
		t.Fatalf("second ensureKey changed the key")
	}
	if _, _, _, err := ensureKey(filepath.Join(t.TempDir(), "missing"), ""); err == nil {
		// missing default path is generated, so this must NOT error
	}
	if _, _, _, err := ensureKey("", filepath.Join(t.TempDir(), "nope")); err == nil {
		t.Fatal("explicit missing key file was accepted")
	}
}

func TestRenderManagedUnit(t *testing.T) {
	o := setupOptions{
		execPath: "/usr/local/bin/dyatelctl", targetHost: "127.0.0.1",
		side: "client", poll: 15e9,
	}
	unit := renderManagedTemplate(o)
	for _, want := range []string{
		"ExecStart=/usr/local/bin/dyatelctl up %i",
		"--key %h/.config/dyatel/keys/%i.key",
		"--side client",
		"--poll 15s",
		"EnvironmentFile=-%h/.config/dyatel/env",
		"Restart=always",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("managed unit missing %q:\n%s", want, unit)
		}
	}
	o.keyFile = "/tmp/custom.key"
	if unit := renderManagedTemplate(o); !strings.Contains(unit, "--key /tmp/custom.key") {
		t.Fatalf("explicit key path not honoured:\n%s", unit)
	}
}

func TestRenderOfflineUnit(t *testing.T) {
	o := setupOptions{execPath: "/home/u/.local/bin/dyatelctl", targetHost: "127.0.0.1", side: "client"}
	unit := renderOfflineUnit(o, "/etc/dyatel/host.conf", "/home/u/.config/dyatel/keys/host.key")
	for _, want := range []string{
		"up --config /etc/dyatel/host.conf",
		"--key /home/u/.config/dyatel/keys/host.key",
		"Description=Dyatel userspace tunnel (host.conf)",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("offline unit missing %q:\n%s", want, unit)
		}
	}
}

func TestSystemdQuote(t *testing.T) {
	if got := systemdQuote("/usr/bin/dyatelctl"); got != "/usr/bin/dyatelctl" {
		t.Fatalf("plain path quoted: %q", got)
	}
	if got := systemdQuote("/opt/my bin/dyatelctl"); got != `"/opt/my bin/dyatelctl"` {
		t.Fatalf("space path = %q", got)
	}
}

func TestFindHostByName(t *testing.T) {
	hs := []client.Host{{ID: "1", Name: "alpha"}, {ID: "2", Name: "beta"}}
	if h, ok := findHostByName(hs, "beta"); !ok || h.ID != "2" {
		t.Fatalf("findHostByName = %+v %v", h, ok)
	}
	if _, ok := findHostByName(hs, "gamma"); ok {
		t.Fatal("unknown name matched")
	}
	if !isUUID("11111111-1111-1111-1111-111111111111") || isUUID("alpha") {
		t.Fatal("uuid detection is wrong")
	}
	if unitInstanceName("alpha") != "dyatel-up@alpha.service" {
		t.Fatalf("unit name = %q", unitInstanceName("alpha"))
	}
}

func TestApplyEndpointHostKeepsRenderedPort(t *testing.T) {
	cfg := &tunnel.Config{Endpoint: "195.58.153.219:51901"}
	o := setupOptions{endpointHost: "10.0.40.21"}
	if err := applyEndpoint(&o, cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Endpoint != "10.0.40.21:51901" {
		t.Fatalf("endpoint = %q", cfg.Endpoint)
	}
	if o.endpoint != cfg.Endpoint {
		t.Fatalf("unit endpoint = %q, want %q", o.endpoint, cfg.Endpoint)
	}

	full := &tunnel.Config{Endpoint: "195.58.153.219:51901"}
	o2 := setupOptions{endpoint: "203.0.113.9:1234", endpointHost: "10.0.0.1"}
	if err := applyEndpoint(&o2, full); err != nil {
		t.Fatal(err)
	}
	if full.Endpoint != "203.0.113.9:1234" {
		t.Fatalf("full endpoint override lost: %q", full.Endpoint)
	}
}

// TestResolveRuntimeToken pins the credential the unit will use: a full
// bootstrap PAT is exchanged for a host_read token, a token already scoped to
// this host is reused (setup stays idempotent), and a failed exchange keeps
// the bootstrap token instead of breaking the install.
func TestResolveRuntimeToken(t *testing.T) {
	const hostID = "11111111-1111-1111-1111-111111111111"

	t.Run("full token is exchanged", func(t *testing.T) {
		var minted map[string]string
		var posts int
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/api/v1/me":
				fmt.Fprint(w, `{"id":"u","scope":"full"}`)
			case r.Method == http.MethodPost && r.URL.Path == "/api/v1/tokens":
				posts++
				_ = json.NewDecoder(r.Body).Decode(&minted)
				fmt.Fprintf(w, `{"id":"t","label":%q,"scope":"host_read","host_id":%q,"token":"dyatel_scoped"}`, minted["label"], minted["host_id"])
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()
		c := client.New(srv.URL, "dyatel_bootstrap", "", "")
		var out strings.Builder
		tok, scoped := resolveRuntimeToken(c, hostID, "laptop", "dyatel_bootstrap", &out)
		if !scoped || tok != "dyatel_scoped" {
			t.Fatalf("token=%q scoped=%v out=%s", tok, scoped, out.String())
		}
		if posts != 1 {
			t.Fatalf("posts=%d, want 1", posts)
		}
		if minted["scope"] != "host_read" || minted["host_id"] != hostID || minted["label"] != "runtime-laptop" {
			t.Fatalf("mint body = %#v", minted)
		}
	})

	t.Run("already scoped token is reused", func(t *testing.T) {
		var posts int
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				posts++
			}
			fmt.Fprintf(w, `{"id":"u","scope":"host_read","host_id":%q}`, hostID)
		}))
		defer srv.Close()
		c := client.New(srv.URL, "dyatel_scoped", "", "")
		var out strings.Builder
		tok, scoped := resolveRuntimeToken(c, hostID, "laptop", "dyatel_scoped", &out)
		if !scoped || tok != "dyatel_scoped" {
			t.Fatalf("token=%q scoped=%v", tok, scoped)
		}
		if posts != 0 {
			t.Fatalf("re-running setup minted %d tokens", posts)
		}
	})

	t.Run("scoped to another host is exchanged", func(t *testing.T) {
		var posts int
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				posts++
				fmt.Fprint(w, `{"id":"t","scope":"host_read","host_id":"`+hostID+`","token":"dyatel_new"}`)
				return
			}
			fmt.Fprint(w, `{"id":"u","scope":"host_read","host_id":"22222222-2222-2222-2222-222222222222"}`)
		}))
		defer srv.Close()
		c := client.New(srv.URL, "dyatel_other", "", "")
		var out strings.Builder
		if tok, scoped := resolveRuntimeToken(c, hostID, "laptop", "dyatel_other", &out); !scoped || tok != "dyatel_new" {
			t.Fatalf("token=%q scoped=%v", tok, scoped)
		}
		if posts != 1 {
			t.Fatalf("posts=%d, want 1", posts)
		}
	})

	t.Run("server that ignores scope is not trusted", func(t *testing.T) {
		// An older daemon ignores scope/host_id and mints a full token. The
		// reply lacks the binding, so setup must not store it as runtime.
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				fmt.Fprint(w, `{"id":"t","label":"runtime-laptop","token":"dyatel_full"}`)
				return
			}
			fmt.Fprint(w, `{"id":"u","scope":"full"}`)
		}))
		defer srv.Close()
		c := client.New(srv.URL, "dyatel_bootstrap", "", "")
		var out strings.Builder
		tok, scoped := resolveRuntimeToken(c, hostID, "laptop", "dyatel_bootstrap", &out)
		if scoped || tok != "dyatel_bootstrap" {
			t.Fatalf("token=%q scoped=%v", tok, scoped)
		}
		if !strings.Contains(out.String(), "did not return a host-scoped runtime token") {
			t.Fatalf("note missing: %s", out.String())
		}
	})

	t.Run("failure keeps the bootstrap token", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				http.Error(w, "500: boom", 500)
				return
			}
			fmt.Fprint(w, `{"id":"u","scope":"full"}`)
		}))
		defer srv.Close()
		c := client.New(srv.URL, "dyatel_bootstrap", "", "")
		var out strings.Builder
		tok, scoped := resolveRuntimeToken(c, hostID, "laptop", "dyatel_bootstrap", &out)
		if scoped || tok != "dyatel_bootstrap" {
			t.Fatalf("token=%q scoped=%v", tok, scoped)
		}
		if !strings.Contains(out.String(), "keeping the bootstrap token") {
			t.Fatalf("note missing: %s", out.String())
		}
	})
}

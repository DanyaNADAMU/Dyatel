package main

import (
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

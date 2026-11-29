package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nadamu/dyatel/internal/tunnel"

	"github.com/spf13/pflag"
)

const testHostID = "11111111-1111-1111-1111-111111111111"

func isolateCache(t *testing.T) {
	t.Helper()
	t.Setenv("DYATEL_CONFIG_DIR", t.TempDir())
	t.Setenv("DYATEL_STATE_DIR", t.TempDir())
}

func TestConfigCacheRotatesBackupAndKeepsMode(t *testing.T) {
	isolateCache(t)
	if err := saveConfigCache(testHostID, []byte("first\n")); err != nil {
		t.Fatal(err)
	}
	if err := saveConfigCache(testHostID, []byte("second\n")); err != nil {
		t.Fatal(err)
	}
	cur, err := loadConfigCache(testHostID)
	if err != nil {
		t.Fatal(err)
	}
	if string(cur) != "second\n" {
		t.Fatalf("current config = %q", cur)
	}
	bak, err := os.ReadFile(configPath(testHostID) + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if string(bak) != "first\n" {
		t.Fatalf("backup config = %q", bak)
	}
	info, err := os.Stat(configPath(testHostID))
	if err != nil {
		t.Fatal(err)
	}
	// The cache carries the PSK, so it must never be world readable.
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("config mode = %o, want 600", mode)
	}
}

func TestStateRoundTripAndNameResolution(t *testing.T) {
	isolateCache(t)
	want := &clientState{
		HostID: testHostID, HostName: "living-room", Side: sideClient,
		API: "https://api.example", ConfigSHA256: "abc",
		Forwards:   []tunnel.Forward{{Proto: "tcp", TargetPort: 25565}, {Proto: "udp", TargetPort: 19132}},
		LastSyncAt: time.Now().UTC().Truncate(time.Second),
	}
	if err := saveState(want); err != nil {
		t.Fatal(err)
	}
	got, err := loadState(testHostID)
	if err != nil {
		t.Fatal(err)
	}
	if got.HostName != want.HostName || got.Side != want.Side || len(got.Forwards) != 2 {
		t.Fatalf("state round trip = %+v", got)
	}
	id, ok := cachedHostIDByName("living-room")
	if !ok || id != testHostID {
		t.Fatalf("name lookup = %q,%v", id, ok)
	}
	if _, ok := cachedHostIDByName("unknown"); ok {
		t.Fatal("unknown name resolved")
	}
}

func TestComposeExportIsIdempotent(t *testing.T) {
	raw := "" + tunnel.Header + "\n" +
		tunnel.ForwardDirective + " 19132/udp\n\n" +
		"[Interface]\nAddress = 10.66.66.25/32\nPrivateKey = " + tunnel.PlaceholderPK + "\n"
	fwds := []tunnel.Forward{{Proto: "tcp", TargetPort: 25565}, {Proto: "udp", TargetPort: 19132}}
	first := composeExport([]byte(raw), fwds, "")
	again := composeExport(first, fwds, "")
	if string(first) != string(again) {
		t.Fatalf("export is not idempotent:\n--- first ---\n%s\n--- again ---\n%s", first, again)
	}
	if n := strings.Count(string(first), tunnel.Header); n != 1 {
		t.Fatalf("header appears %d times", n)
	}
	if n := strings.Count(string(first), tunnel.ForwardDirective); n != 2 {
		t.Fatalf("forward directives = %d, want 2:\n%s", n, first)
	}
	// Sorted by port: 19132 before 25565.
	if strings.Index(string(first), "19132/udp") > strings.Index(string(first), "25565/tcp") {
		t.Fatalf("forwards not sorted:\n%s", first)
	}
	withKey := composeExport([]byte(raw), fwds, "PRIVATE")
	if !strings.Contains(string(withKey), "PrivateKey = PRIVATE") || strings.Contains(string(withKey), tunnel.PlaceholderPK) {
		t.Fatalf("key substitution failed:\n%s", withKey)
	}
}

func TestMergeForwardsDeduplicates(t *testing.T) {
	got, err := mergeForwards(
		[]tunnel.Forward{{Proto: "tcp", TargetPort: 25565}},
		[]string{"25565/tcp", "19132/udp"},
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[1].Proto != "udp" || got[1].TargetPort != 19132 {
		t.Fatalf("merged forwards = %v", got)
	}
	if _, err := mergeForwards(nil, []string{"nope"}); err == nil {
		t.Fatal("bad forward accepted")
	}
}

// resetUpFlags clears sticky cobra state so two Execute calls in one test
// binary see each other's defaults, not each other's arguments.
func resetUpFlags() {
	rootCmd.PersistentFlags().VisitAll(func(f *pflag.Flag) { f.Changed = false })
	upCmd.Flags().VisitAll(func(f *pflag.Flag) { f.Changed = false })
	// cobra copies the parent context into a child only while the child's is
	// nil; an earlier Execute call would otherwise pin a cancelled context.
	upCmd.SetContext(nil)
}

func testKeyFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(path, []byte("yEIQmZzSZBPF/pV/oQ3OATXK/clzpe3tUDfkJ1xEZ2A=\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const testClientConf = `[Interface]
Address = 10.66.66.25/32
PrivateKey = {{PRIVATE_KEY}}

[Peer]
PublicKey = iSw4vOnWok9ZpJpvqTb5bQKmW2GVxjRSy9IGqHJ2uXM=
PresharedKey = B7GmejcOfk3dz0xD3wiD6E/SdfioM01vWBuKjLaTqzY=
Endpoint = 127.0.0.1:9
AllowedIPs = 10.66.66.1/32
PersistentKeepalive = 25
`

// TestUpStartsFromCacheWhenControlPlaneIsDown is the invariant this milestone
// exists for: a reboot during a server outage must still bring the tunnel and
// its forwards back from the local cache.
func TestUpStartsFromCacheWhenControlPlaneIsDown(t *testing.T) {
	isolateCache(t)
	t.Setenv("DYATEL_TOKEN", "dyatel_test")
	if err := saveConfigCache(testHostID, []byte(testClientConf)); err != nil {
		t.Fatal(err)
	}
	if err := saveState(&clientState{
		HostID: testHostID, HostName: "cached", Side: sideClient,
		ConfigSHA256: configSHA([]byte(testClientConf)),
		Forwards:     []tunnel.Forward{{Proto: "tcp", TargetPort: 25565}},
		LastSyncAt:   time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "control plane down", http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	resetUpFlags()
	rootCmd.SetArgs([]string{"up", testHostID, "--config=", "--key", testKeyFile(t),
		"--api", srv.URL, "--poll", "200ms", "--startup-timeout", "200ms"})
	ctx, cancel := context.WithCancel(context.Background())
	rootCmd.SetContext(ctx)
	done := make(chan error, 1)
	go func() { done <- rootCmd.Execute() }()
	select {
	case err := <-done:
		t.Fatalf("up exited instead of degrading to the cache: %v", err)
	case <-time.After(1200 * time.Millisecond):
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("up failed on shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("up did not stop on cancellation")
	}
}

// TestUpWithoutCacheFailsClearly keeps the other half honest: with no local
// material the error must name the control plane, not a mysterious nil parse.
func TestUpWithoutCacheFailsClearly(t *testing.T) {
	isolateCache(t)
	t.Setenv("DYATEL_TOKEN", "dyatel_test")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "control plane down", http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	resetUpFlags()
	rootCmd.SetArgs([]string{"up", testHostID, "--config=", "--key", testKeyFile(t),
		"--api", srv.URL, "--startup-timeout", "200ms"})
	rootCmd.SetContext(context.Background())
	err := rootCmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "no usable local cache") {
		t.Fatalf("no-cache error = %v", err)
	}
}

func TestCompactErrCollapsesHTMLErrorPage(t *testing.T) {
	err := &testError{"502: <html>\n<head><title>502 Bad Gateway</title></head>\n<body>\n<center><h1>502 Bad Gateway</h1></center>\n</body>\n</html>"}
	got := compactErr(err)
	if strings.ContainsAny(got, "\n\r\t") || !strings.Contains(got, "502 Bad Gateway") {
		t.Fatalf("compactErr = %q", got)
	}
	long := compactErr(&testError{strings.Repeat("x", 400)})
	if len(long) > 160 || !strings.HasSuffix(long, "...") {
		t.Fatalf("compactErr did not truncate: len=%d", len(long))
	}
	if compactErr(nil) != "" {
		t.Fatal("compactErr(nil) is not empty")
	}
}

type testError struct{ s string }

func (e *testError) Error() string { return e.s }

func TestStateHomeFallsBackUnderConfigDir(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "blocked")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_STATE_HOME", filepath.Join(blocker, "state"))
	t.Setenv("DYATEL_CONFIG_DIR", filepath.Join(dir, "config"))
	if got, want := stateHome(), filepath.Join(configHome(), "state"); got != want {
		t.Fatalf("stateHome = %q, want fallback %q", got, want)
	}
}

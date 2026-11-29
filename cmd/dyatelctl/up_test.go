package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/pflag"
)

// TestUpOfflineModeAcceptsNoHostID guards the Tier-0 contract: `up --config`
// must run without a HOSTID, while managed mode still demands one.
func TestUpOfflineModeAcceptsNoHostID(t *testing.T) {
	resetUpFlags()
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "key")
	// The private key is any 32-byte base64 value; nothing is dialled here.
	priv := "yEIQmZzSZBPF/pV/oQ3OATXK/clzpe3tUDfkJ1xEZ2A="
	if err := os.WriteFile(keyPath, []byte(priv+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "dyatel.conf")
	cfg := `[Interface]
Address = 10.66.66.25/32
PrivateKey = {{PRIVATE_KEY}}

[Peer]
PublicKey = iSw4vOnWok9ZpJpvqTb5bQKmW2GVxjRSy9IGqHJ2uXM=
PresharedKey = B7GmejcOfk3dz0xD3wiD6E/SdfioM01vWBuKjLaTqzY=
Endpoint = 127.0.0.1:9
AllowedIPs = 10.66.66.1/32
PersistentKeepalive = 25
`
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		rootCmd.SetContext(ctx)
		rootCmd.SetArgs([]string{"up", "--config", cfgPath, "--key", keyPath,
			"--forward", "25565/tcp", "--poll", "200ms"})
		done <- rootCmd.Execute()
	}()
	select {
	case err := <-done:
		t.Fatalf("offline up exited early: %v", err)
	case <-time.After(1500 * time.Millisecond):
		// Still running: the argument form validated and the tunnel started.
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("offline up failed on shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("offline up did not stop on cancellation")
	}

	// Managed mode without a host id must be rejected with a clear message.
	// Cobra keeps flag values across Execute calls, so clear the offline flag
	// the previous run set.
	_ = rootCmd.PersistentFlags().Set("json", "false")
	upCmd.Flags().VisitAll(func(f *pflag.Flag) { f.Changed = false })
	_ = upCmd.Flags().Set("config", "")
	rootCmd.SetContext(context.Background())
	rootCmd.SetArgs([]string{"up", "--key", keyPath})
	err := rootCmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "managed mode needs HOSTID") {
		t.Fatalf("managed mode without HOSTID: got %v", err)
	}
}

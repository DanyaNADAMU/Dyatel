package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// gen runs a gen subcommand with flags and returns stdout — the whole
// command is offline, so tests need no daemon, no DB, no env fixtures.
func gen(t *testing.T, args ...string) string {
	t.Helper()
	resetGenFlags(t)
	var buf bytes.Buffer
	rootCmd.SetOut(&buf)
	rootCmd.SetErr(&buf)
	// Execute on a child redirects to the root, so drive the root with
	// explicit args and let cobra resolve the gen subcommand tree.
	rootCmd.SetArgs(append([]string{"gen"}, args...))
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("gen %v: %v", args, err)
	}
	return buf.String()
}

// resetGenFlags restores flag defaults: cobra flag values are global
// package state and survive across Execute calls, so one test's --name
// would leak into the next and mask missing-flag errors.
func resetGenFlags(t *testing.T) {
	t.Helper()
	for _, sub := range []*cobra.Command{genWGCmd, genXrayCmd} {
		sub.Flags().VisitAll(func(f *pflag.Flag) {
			_ = f.Value.Set(f.DefValue)
		})
	}
}

func TestGenWireguard(t *testing.T) {
	out := gen(t, "wireguard", "--name", "demo", "--transport", "wireguard", "--port", "51821",
		"--client-pubkey", "CLIENTPUB", "--consumer-pubkey", "CONSUMERPUB")
	for _, want := range []string{
		"=== proxer (gw) config ===",
		"ListenPort = 51821",
		"PublicKey = CLIENTPUB",
		"PublicKey = CONSUMERPUB",
		"=== client config ===",
		"=== consumer config ===",
		"Endpoint = dyatel.test.nada.mu:51821",
		"# psk (generated): ",
		"# proxer gw private key (generated): ",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("wireguard gen output missing %q\noutput:\n%s", want, out)
		}
	}
}

func TestGenWireguardDefaultsSkipCoreListenIP(t *testing.T) {
	out := gen(t, "wireguard", "--name", "demo", "--transport", "wireguard", "--client-pubkey", "CLIENTPUB")
	// .1 is the gateway, so the offline render starts at the first host
	// address the daemon's allocator would hand out.
	if !strings.Contains(out, "Address = 10.66.66.2/32") {
		t.Errorf("client should default to 10.66.66.2 (first host address):\n%s", out)
	}
	if strings.Count(out, "AllowedIPs = 10.66.66.2,") != 1 {
		t.Errorf("client tunnel IP should appear exactly once in proxer config:\n%s", out)
	}
}

func TestGenConsumerConfigSkippedWithoutConsumerKey(t *testing.T) {
	out := gen(t, "wireguard", "--name", "demo")
	if !strings.Contains(out, "register a consumer BYOK key") {
		t.Errorf("consumer config should be skipped with a hint:\n%s", out)
	}
	if strings.Contains(out, "=== consumer config ===") {
		t.Errorf("consumer config rendered without a consumer key:\n%s", out)
	}
	if !strings.Contains(out, "=== client config ===") {
		t.Errorf("client config must always render:\n%s", out)
	}
}

// AmneziaWG is the default transport: a bare gen call must render AWG
// obfuscation parameters and the AWG port pool, not plain wireguard.
func TestGenDefaultsToAmneziaAWG(t *testing.T) {
	out := gen(t, "wireguard", "--name", "demo", "--client-pubkey", "CLIENTPUB",
		"--tunnel4", "10.77.77.2/32", "--tunnel6", "fd77:77::2/128")
	for _, want := range []string{"ListenPort = 51900", "Jc = ", "Address = 10.77.77.2/32", "MTU = 1280"} {
		if !strings.Contains(out, want) {
			t.Errorf("default gen should render amneziawg (%q missing):\n%s", want, out)
		}
	}
}

func TestGenAmneziaAWG(t *testing.T) {
	out := gen(t, "wireguard", "--name", "demo", "--transport", "amneziawg", "--client-pubkey", "P")
	for _, want := range []string{"ListenPort = 51900", "Jc = "} {
		if !strings.Contains(out, want) {
			t.Errorf("amneziawg gen missing %q:\n%s", want, out)
		}
	}
}

func TestGenXray(t *testing.T) {
	out := gen(t, "xray", "--name", "demo", "--forwards", "5201:22", "--sni", "s.example")
	for _, want := range []string{
		"\"protocol\": \"vless\"",
		"\"serverName\": \"s.example\"",
		"\"dokodemo-door\"",
		"\"port\": 22",
		"\"outboundTag\": \"vless\"",
		"# vless uuid (generated): ",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("xray gen missing %q:\n%s", want, out)
		}
	}
}

func TestGenXrayNginxMode(t *testing.T) {
	out := gen(t, "xray", "--name", "demo", "--sni", "s.example",
		"--mode", "nginx", "--ws-path", "/api/v1/events",
		"--public-port", "8443", "--forwards", "15490:5432")
	for _, want := range []string{
		"\"listen\": \"127.0.0.1\"",     // server stays loopback-only
		"\"network\": \"ws\"",           // transport is websocket
		"\"security\": \"none\"",        // TLS terminated by nginx, not xray
		"\"path\": \"/api/v1/events\"",  // masquerade ws path
		"\"port\": 8443",                // client dials the vhost TLS port
		"\"serverName\": \"s.example\"", // client TLS SNI
		"\"sniffing\"",                  // destOverride on the server inbound
		"\"quic\"",
		"proxy_pass http://127.0.0.1:", // nginx location hint for the operator
	} {
		if !strings.Contains(out, want) {
			t.Errorf("xray nginx gen missing %q:\n%s", want, out)
		}
	}
	// No TLS material on the server leg: nginx terminates TLS upstream.
	if strings.Contains(out, "tlsSettings\": {") && strings.Count(out, "\"security\": \"tls\"") == 0 {
		t.Errorf("unexpected tls on server leg:\n%s", out)
	}
}

func TestGenXrayNginxModeRequiresWSPath(t *testing.T) {
	resetGenFlags(t)
	var buf bytes.Buffer
	rootCmd.SetOut(&buf)
	rootCmd.SetErr(&buf)
	rootCmd.SetArgs([]string{"gen", "xray", "--name", "d", "--sni", "s.example", "--mode", "nginx"})
	if err := rootCmd.Execute(); err == nil {
		t.Errorf("nginx mode without ws-path should fail")
	} else if !strings.Contains(err.Error(), "ws_path") && !strings.Contains(buf.String(), "ws_path") {
		t.Errorf("expected ws_path error, got: %v / %s", err, buf.String())
	}
}

func TestGenErrors(t *testing.T) {
	cases := [][]string{
		{"wireguard"},
		{"wireguard", "--name", "d", "--transport", "bogus"},
		{"xray", "--name", "d", "--forwards", "onlyone"},
	}
	for _, args := range cases {
		resetGenFlags(t)
		var buf bytes.Buffer
		rootCmd.SetOut(&buf)
		rootCmd.SetErr(&buf)
		rootCmd.SetArgs(append([]string{"gen"}, args...))
		if err := rootCmd.Execute(); err == nil {
			t.Errorf("gen %v should fail", args)
		}
	}
}

// TestGenEndpointOverridesPublicIPv4: an explicit --endpoint must win over
// DYATEL_PUBLIC_IPV4, otherwise offline renders against a lab address get the
// production IP baked in.
func TestGenEndpointOverridesPublicIPv4(t *testing.T) {
	t.Setenv("DYATEL_PUBLIC_IPV4", "195.58.153.219")
	t.Setenv("DYATEL_PUBLIC_ENDPOINT", "api.nada.mu")
	out := gen(t, "wireguard", "--name", "demo", "--transport", "wireguard",
		"--client-pubkey", "CLIENTPUB", "--endpoint", "10.0.40.21")
	for _, want := range []string{"Endpoint = 10.0.40.21:51820"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "195.58.153.219") {
		t.Errorf("public IPv4 leaked despite --endpoint:\n%s", out)
	}
}

package reconcile

import (
	"context"
	"strings"
	"testing"

	"nadamu/dyatel/internal/store"
)

// TestApplyForwardsBindsDNATToIngressAddresses pins the v2.12.0 hardening: a
// forward is published on the node's ingress addresses only. Without the -d
// match any packet to any local address was rewritten to the client, so a
// service address on lo (e.g. the proxer's ::8002) answered someone else's
// forward, and traffic arriving on a tunnel interface was DNATed too.
func TestApplyForwardsBindsDNATToIngressAddresses(t *testing.T) {
	dir := t.TempDir()
	cfg := testCfg(dir)
	cfg.PublicIPv4 = "81.30.105.65"
	cfg.IngressIPv4s = []string{"81.30.105.65", "10.0.40.21"}
	cfg.PublicIPv6 = "2a13:d207:494:21::1"

	var adds []string
	r := newTestReconciler(cfg, func(_ context.Context, name string, args ...string) (string, error) {
		switch {
		case name == "/usr/sbin/ufw" && len(args) == 1 && args[0] == "status":
			return "", nil
		case (name == "iptables" || name == "ip6tables") && len(args) >= 3 && args[2] == "-A":
			if line := name + " " + strings.Join(args, " "); strings.Contains(line, "-j DNAT") {
				adds = append(adds, line)
			}
		case (name == "iptables" || name == "ip6tables") && len(args) >= 3 && args[2] == "-C":
			return "", errNoJump
		}
		return "", nil
	})

	h := store.Host{
		Name: "tiny", Transport: "wireguard", ListenPort: 51820,
		TunnelIPv4: "10.66.66.2/32", TunnelIPv6: "fd66:66::2/128",
	}
	fwds := []store.Forward{{PublicPort: 25565, TargetPort: 25565, Proto: "tcp"}}
	r.applyForwards(context.Background(), "wgd-tiny", h, fwds)

	want := []string{
		"iptables -t nat -A DYATEL-wgd-tiny -d 81.30.105.65 -p tcp --dport 25565 -j DNAT --to-destination 10.66.66.2:25565",
		"iptables -t nat -A DYATEL-wgd-tiny -d 10.0.40.21 -p tcp --dport 25565 -j DNAT --to-destination 10.66.66.2:25565",
		"ip6tables -t nat -A DYATEL-wgd-tiny6 -d 2a13:d207:494:21::1 -p tcp --dport 25565 -j DNAT --to-destination [fd66:66::2]:25565",
	}
	for _, w := range want {
		found := false
		for _, got := range adds {
			if got == w {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing DNAT rule %q; got:\n%s", w, strings.Join(adds, "\n"))
		}
	}
	// Every appended rule must carry an ingress match: an unmatched DNAT rule
	// is exactly the hole this change closes.
	for _, got := range adds {
		if !strings.Contains(got, " -d ") {
			t.Fatalf("DNAT rule without an ingress address: %s", got)
		}
	}
	if len(adds) != len(want) {
		t.Fatalf("got %d rules, want %d:\n%s", len(adds), len(want), strings.Join(adds, "\n"))
	}
}

// TestApplyForwardsKeepsDestinationAgnosticWithoutIngress pins the compatibility
// path: a node that configures no ingress address keeps the pre-2.12.0 rule
// shape instead of silently publishing nothing.
func TestApplyForwardsKeepsDestinationAgnosticWithoutIngress(t *testing.T) {
	dir := t.TempDir()
	var adds []string
	r := newTestReconciler(testCfg(dir), func(_ context.Context, name string, args ...string) (string, error) {
		switch {
		case name == "/usr/sbin/ufw" && len(args) == 1 && args[0] == "status":
			return "", nil
		case (name == "iptables" || name == "ip6tables") && len(args) >= 3 && args[2] == "-A":
			if line := name + " " + strings.Join(args, " "); strings.Contains(line, "-j DNAT") {
				adds = append(adds, line)
			}
		case (name == "iptables" || name == "ip6tables") && len(args) >= 3 && args[2] == "-C":
			return "", errNoJump
		}
		return "", nil
	})
	h := store.Host{
		Name: "tiny", Transport: "wireguard", ListenPort: 51820,
		TunnelIPv4: "10.66.66.2/32", TunnelIPv6: "fd66:66::2/128",
	}
	r.applyForwards(context.Background(), "wgd-tiny", h, []store.Forward{{PublicPort: 25565, TargetPort: 25565, Proto: "tcp"}})

	for _, got := range adds {
		if strings.Contains(got, " -d ") {
			t.Fatalf("unexpected ingress match without a configured address: %s", got)
		}
	}
	if len(adds) != 2 {
		t.Fatalf("got %d rules, want 2 (one v4, one v6):\n%s", len(adds), strings.Join(adds, "\n"))
	}
}

// TestDNATMatchesAcceptsPrintedAddressSuffix keeps the steady state quiet:
// iptables lists `-d 81.30.105.65/32` for a rule created with a bare address,
// and reading that as a mismatch would rewrite the chain every 15s tick.
func TestDNATMatchesAcceptsPrintedAddressSuffix(t *testing.T) {
	chain := "-A DYATEL-wgd-tiny -d 81.30.105.65/32 -p tcp -m tcp --dport 25565 -j DNAT --to-destination 10.66.66.2:25565"
	r := newTestReconciler(testCfg(t.TempDir()), func(_ context.Context, _ string, args ...string) (string, error) {
		if len(args) >= 3 && args[2] == "-S" {
			return chain, nil
		}
		return "", nil
	})
	want := []natRule{{addr: "81.30.105.65", proto: "tcp", dport: "25565", dest: "10.66.66.2:25565"}}
	if !r.dnatMatches(context.Background(), "iptables", "DYATEL-wgd-tiny", want) {
		t.Fatal("chain with a /32 suffix was reported as a mismatch")
	}

	// A rule for another ingress address must still be a mismatch.
	other := []natRule{{addr: "10.0.40.21", proto: "tcp", dport: "25565", dest: "10.66.66.2:25565"}}
	if r.dnatMatches(context.Background(), "iptables", "DYATEL-wgd-tiny", other) {
		t.Fatal("a rule bound to a different ingress address matched")
	}

	// A legacy rule without any -d must not satisfy an ingress-bound want.
	if r.dnatMatches(context.Background(), "iptables", "DYATEL-wgd-tiny", nil) {
		t.Fatal("unexpected match against an empty want set")
	}
}

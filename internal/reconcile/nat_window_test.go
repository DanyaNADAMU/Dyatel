package reconcile

import (
	"context"
	"errors"
	"strings"
	"testing"

	"nadamu/dyatel/internal/store"
)

// TestApplyForwardsDoesNotRewriteUnchangedChain pins the fix for the reconcile
// window: flushing the DNAT chain and refilling it after the slow ufw calls
// left it empty for ~1.7s of every 15s tick, which refused ~20% of new
// connections on production. When the chain already matches, nothing may be
// flushed or appended.
func TestApplyForwardsDoesNotRewriteUnchangedChain(t *testing.T) {
	dir := t.TempDir()
	var calls []string
	r := newTestReconciler(testCfg(dir), func(_ context.Context, name string, args ...string) (string, error) {
		line := name + " " + strings.Join(args, " ")
		calls = append(calls, line)
		switch {
		case name == "/usr/sbin/ufw" && len(args) == 1 && args[0] == "status":
			return "51820/udp ALLOW Anywhere # Dyatel host=tiny\n25565/tcp ALLOW Anywhere # Dyatel host=tiny", nil
		case isNATS(t, name, args, "DYATEL-wgd-tiny"):
			// The chain already carries exactly the wanted rule.
			return "-A DYATEL-wgd-tiny -p tcp -m tcp --dport 25565 -j DNAT --to-destination 10.66.66.2:25565", nil
		case isNATS(t, name, args, "DYATEL-wgd-tiny-po"):
			return "-A DYATEL-wgd-tiny-po -o wgd-tiny -d 10.66.66.2/32 -j MASQUERADE", nil
		case isNATS(t, name, args, "DYATEL-wgd-tiny6"):
			return "-A DYATEL-wgd-tiny6 -p tcp -m tcp --dport 25565 -j DNAT --to-destination [fd66:66::2]:25565", nil
		case isNATS(t, name, args, "DYATEL-wgd-tiny-po6"):
			return "-A DYATEL-wgd-tiny-po6 -o wgd-tiny -d fd66:66::2/128 -j MASQUERADE", nil
		case (name == "iptables" || name == "ip6tables") && len(args) >= 3 && args[2] == "-C":
			// A fake that never reports "missing" spins the delete/check loop
			// forever, so every -C must fail like a real absent jump.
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

	for _, c := range calls {
		if strings.Contains(c, "-F DYATEL-wgd-tiny ") || strings.HasSuffix(c, "-F DYATEL-wgd-tiny") ||
			strings.Contains(c, "-F DYATEL-wgd-tiny6") || strings.Contains(c, "-F DYATEL-wgd-tiny-po") {
			t.Fatalf("unchanged chain was flushed: %s", c)
		}
		if strings.Contains(c, "-A DYATEL-wgd-tiny -p tcp") || strings.Contains(c, "-A DYATEL-wgd-tiny6 -p tcp") {
			t.Fatalf("unchanged chain was refilled: %s", c)
		}
	}
	// The firewall half must still run every pass (idempotent, and it is what
	// prunes rules of deleted forwards).
	found := false
	for _, c := range calls {
		if c == "/usr/sbin/ufw allow 25565/tcp comment Dyatel host=tiny" {
			found = true
		}
	}
	if !found {
		t.Fatalf("ufw allow missing from:\n%s", strings.Join(calls, "\n"))
	}
}

// TestApplyForwardsRewritesOnDrift is the other half: a stale chain (an extra
// rule, a wrong destination) must be replaced, otherwise a real change would
// never reach the data path.
func TestApplyForwardsRewritesOnDrift(t *testing.T) {
	dir := t.TempDir()
	var calls []string
	r := newTestReconciler(testCfg(dir), func(_ context.Context, name string, args ...string) (string, error) {
		line := name + " " + strings.Join(args, " ")
		calls = append(calls, line)
		switch {
		case name == "/usr/sbin/ufw" && len(args) == 1 && args[0] == "status":
			return "25565/tcp ALLOW Anywhere # Dyatel host=tiny", nil
		case isNATS(t, name, args, "DYATEL-wgd-tiny"):
			// Wrong destination: the host moved to 10.66.66.9.
			return "-A DYATEL-wgd-tiny -p tcp -m tcp --dport 25565 -j DNAT --to-destination 10.66.66.2:25565", nil
		case isNATS(t, name, args, "DYATEL-wgd-tiny-po"):
			return "-A DYATEL-wgd-tiny-po -o wgd-tiny -d 10.66.66.2/32 -j MASQUERADE", nil
		case isNATS(t, name, args, "DYATEL-wgd-tiny6"):
			return "-A DYATEL-wgd-tiny6 -p tcp -m tcp --dport 25565 -j DNAT --to-destination [fd66:66::2]:25565", nil
		case isNATS(t, name, args, "DYATEL-wgd-tiny-po6"):
			return "-A DYATEL-wgd-tiny-po6 -o wgd-tiny -d fd66:66::2/128 -j MASQUERADE", nil
		case (name == "iptables" || name == "ip6tables") && len(args) >= 3 && args[2] == "-C":
			return "", errNoJump
		}
		return "", nil
	})

	h := store.Host{
		Name: "tiny", Transport: "wireguard", ListenPort: 51820,
		TunnelIPv4: "10.66.66.9/32", TunnelIPv6: "fd66:66::9/128",
	}
	fwds := []store.Forward{{PublicPort: 25565, TargetPort: 25565, Proto: "tcp"}}
	r.applyForwards(context.Background(), "wgd-tiny", h, fwds)

	var flushed, appended bool
	for _, c := range calls {
		if strings.Contains(c, "-t nat -F DYATEL-wgd-tiny") {
			flushed = true
		}
		if strings.Contains(c, "-j DNAT --to-destination 10.66.66.9:25565") {
			appended = true
		}
	}
	if !flushed || !appended {
		t.Fatalf("drift not repaired (flushed=%v appended=%v):\n%s", flushed, appended, strings.Join(calls, "\n"))
	}
}

var errNoJump = errors.New("no jump")

// isNATS reports whether this call reads the named chain ("-t nat -S <chain>").
func isNATS(t *testing.T, name string, args []string, chain string) bool {
	t.Helper()
	if name != "iptables" && name != "ip6tables" {
		return false
	}
	return len(args) == 4 && args[0] == "-t" && args[1] == "nat" && args[2] == "-S" && args[3] == chain
}

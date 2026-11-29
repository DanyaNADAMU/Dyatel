package wireguard

import (
	"strings"
	"testing"

	"nadamu/dyatel/internal/store"
)

// TestInterfaceNameFitsTheKernelLimit pins the truncation rule the API relies
// on: the host name may be 32 characters, the interface is capped at 15, and
// two long names therefore map to the same interface. The API refuses that
// collision up front, so this rule must stay exactly as tested here.
func TestInterfaceNameFitsTheKernelLimit(t *testing.T) {
	cases := []struct {
		name      string
		transport string
		want      string
	}{
		{"gsix", "amneziawg", "awd-gsix"},
		{"gsix", "wireguard", "wgd-gsix"},
		{"moscow-game", "amneziawg", "awd-moscow-game"},  // exactly 15
		{"moscow-game1", "amneziawg", "awd-moscow-game"}, // cut to 15
		{"moscow-game2", "amneziawg", "awd-moscow-game"}, // same interface
		{"moscow-games", "wireguard", "wgd-moscow-game"}, // wgd- leaves 11 chars
	}
	for _, c := range cases {
		got := InterfaceName(store.Host{Name: c.name, Transport: c.transport})
		if got != c.want {
			t.Errorf("InterfaceName(%q, %s) = %q, want %q", c.name, c.transport, got, c.want)
		}
		if len(got) > IFLen {
			t.Errorf("InterfaceName(%q, %s) = %q is %d chars, kernel allows %d",
				c.name, c.transport, got, len(got), IFLen)
		}
	}
}

// TestInterfaceNameForMatchesInterfaceName keeps the pre-creation helper and
// the persisted-row helper from drifting: the API checks collisions with one
// while reconcile builds the device with the other.
func TestInterfaceNameForMatchesInterfaceName(t *testing.T) {
	for _, name := range []string{"a", "gsix", "moscow-game", "moscow-game-1", strings.Repeat("x", 32)} {
		for _, tr := range []string{"wireguard", "amneziawg"} {
			want := InterfaceName(store.Host{Name: name, Transport: tr})
			if got := InterfaceNameFor(name, tr); got != want {
				t.Fatalf("%s/%s: InterfaceNameFor = %q, InterfaceName = %q", name, tr, got, want)
			}
		}
	}
}

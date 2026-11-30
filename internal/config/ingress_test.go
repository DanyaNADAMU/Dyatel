package config

import (
	"slices"
	"testing"
)

// TestIngressDefaultsToPublicAddresses pins the fallback: a node that only
// knows its public addresses binds the port forwards to exactly those.
func TestIngressDefaultsToPublicAddresses(t *testing.T) {
	c := &Config{PublicIPv4: "81.30.105.65", PublicIPv6: "2a13:d207:494:21::1"}
	if got := c.IngressIPv4(); !slices.Equal(got, []string{"81.30.105.65"}) {
		t.Fatalf("IngressIPv4 = %v", got)
	}
	if got := c.IngressIPv6(); !slices.Equal(got, []string{"2a13:d207:494:21::1"}) {
		t.Fatalf("IngressIPv6 = %v", got)
	}
}

// TestIngressExplicitListWins keeps the lab case working: staging must publish
// on the LAN address as well, because the public IPv4 does not hairpin inside
// the berg network and every vantage check would otherwise fail.
func TestIngressExplicitListWins(t *testing.T) {
	c := &Config{
		PublicIPv4:   "81.30.105.65",
		IngressIPv4s: []string{"81.30.105.65", "10.0.40.21"},
		PublicIPv6:   "2a13:d207:494:21::1",
		IngressIPv6s: nil,
	}
	if got := c.IngressIPv4(); !slices.Equal(got, []string{"81.30.105.65", "10.0.40.21"}) {
		t.Fatalf("IngressIPv4 = %v", got)
	}
	if got := c.IngressIPv6(); !slices.Equal(got, []string{"2a13:d207:494:21::1"}) {
		t.Fatalf("IngressIPv6 = %v", got)
	}
}

// TestIngressUnconfiguredStaysEmpty pins the compatibility path: no ingress
// information at all means destination-agnostic rules, never "publish nothing".
func TestIngressUnconfiguredStaysEmpty(t *testing.T) {
	c := &Config{}
	if got := c.IngressIPv4(); got != nil {
		t.Fatalf("IngressIPv4 = %v, want nil", got)
	}
	if got := c.IngressIPv6(); got != nil {
		t.Fatalf("IngressIPv6 = %v, want nil", got)
	}
}

// TestEnvListTrimsAndDropsEmpty keeps a trailing comma or a padded entry from
// turning into an empty iptables argument.
func TestEnvListTrimsAndDropsEmpty(t *testing.T) {
	t.Setenv("DYATEL_INGRESS_IPV4", " 81.30.105.65 , 10.0.40.21 ,")
	if got := envList("DYATEL_INGRESS_IPV4"); !slices.Equal(got, []string{"81.30.105.65", "10.0.40.21"}) {
		t.Fatalf("envList = %v", got)
	}
	t.Setenv("DYATEL_INGRESS_IPV4", "")
	if got := envList("DYATEL_INGRESS_IPV4"); got != nil {
		t.Fatalf("envList = %v, want nil", got)
	}
}

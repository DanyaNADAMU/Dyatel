package wireguard

import (
	"strings"
	"testing"

	"nadamu/dyatel/internal/config"
	"nadamu/dyatel/internal/store"
)

func testCfg() *config.Config {
	return &config.Config{
		PublicEndpointHost: "dyatel.test.nada.mu",
		AWGMTU:             1280,
		HostIPMin:          2,
		HostIPMax:          250,
		TunnelIPv4NetWG:    "10.66.66.0/24",
		TunnelIPv6NetWG:    "fd66:66::/64",
		TunnelIPv4NetAWG:   "10.77.77.0/24",
		TunnelIPv6NetAWG:   "fd77:77::/64",
	}
}

func testWG() *WG { return New(testCfg()) }

func testHost(name, transport string) store.Host {
	v4, v6 := "10.66.66.2/32", "fd66:66::2/128"
	if transport == "amneziawg" {
		v4, v6 = "10.77.77.2/32", "fd77:77::2/128"
	}
	return store.Host{
		Name:           name,
		WGPublicKey:    "pPubKey1234567890pPubKey1234567890pU=",
		WGPreSharedKey: "presharedkey1234567890presharedkey12345=",
		GWPrivateKey:   "GAMyPr1vateKeyNeverSeen",
		GWPublicKey:    "gPubKey1234567890gPubKey1234567890gU=",
		TunnelIPv4:     v4,
		TunnelIPv6:     v6,
		Transport:      transport,
		ListenPort:     51820,
		Keepalive:      25,
		Params:         []byte(`{"jc":4,"jmin":40,"jmax":70,"s1":88,"s2":21,"s3":171,"h1":5325,"h2":23,"h3":17,"h4":41}`),
		State:          "active",
	}
}

func TestRenderClientConfig(t *testing.T) {
	w := testWG()
	cfgB, err := w.RenderClientConfig(testHost("myhost", "wireguard"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := string(cfgB)
	for _, want := range []string{
		"Address = 10.66.66.2/32, fd66:66::2/128",
		"PrivateKey = " + PrivateKeyPlaceholder,
		"Endpoint = dyatel.test.nada.mu:51820",
		"AllowedIPs = 10.66.66.1/32, fd66:66::1/128",
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("missing %q in:\n%s", want, cfg)
		}
	}
	if strings.Contains(cfg, "GAMyPr1vateKeyNeverSeen") {
		t.Error("gw private key leaked into client config")
	}
}

func TestRenderConsumerConfigGatesOnConsumer(t *testing.T) {
	w := testWG()
	h := testHost("myhost", "wireguard")
	if _, err := w.RenderConsumerConfig(h); err == nil {
		t.Fatal("expected error without consumer key")
	}
	pub := "cPubKey1234567890cPubKey1234567890cU="
	h.ConsumerWGPublicKey = &pub
	v4, v6 := "10.66.66.3/32", "fd66:66::3/128"
	h.ConsumerTunnelIPv4, h.ConsumerTunnelIPv6 = &v4, &v6
	cfgB, err := w.RenderConsumerConfig(h)
	if err != nil {
		t.Fatal(err)
	}
	s := string(cfgB)
	for _, want := range []string{
		"Address = 10.66.66.3/32, fd66:66::3/128",
		"AllowedIPs = 10.66.66.2/32, fd66:66::2/128",
		PrivateKeyPlaceholder,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in:\n%s", want, s)
		}
	}
}

func TestRenderGWConfigSuspendedNil(t *testing.T) {
	w := testWG()
	h := testHost("myhost", "wireguard")
	h.State = "suspended"
	if cfg, _ := w.RenderGWConfig(h); cfg != nil {
		t.Fatal("suspended host must render nil")
	}
}

func TestRenderGWConfigPeers(t *testing.T) {
	w := testWG()
	h := testHost("myhost", "wireguard")
	cfgB, err := w.RenderGWConfig(h)
	if err != nil {
		t.Fatal(err)
	}
	cfg := string(cfgB)
	for _, want := range []string{
		"Address = 10.66.66.1/32, fd66:66::1/128",
		"ListenPort = 51820", "Table = off",
		"AllowedIPs = 10.66.66.2, fd66:66::2",
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("missing %q in:\n%s", want, cfg)
		}
	}
}

func TestInterfaceNameAWG(t *testing.T) {
	if got := InterfaceName(testHost("myhost", "amneziawg")); got != "awd-myhost" {
		t.Fatalf("awg ifname = %q", got)
	}
	long := testHost("a-very-long-host-name-exceeding-limit", "amneziawg")
	if got := len(InterfaceName(long)); got > 15 {
		t.Fatalf("awg ifname too long: %q", InterfaceName(long))
	}
}

func TestRenderClientConfigAWG(t *testing.T) {
	w := testWG()
	cfgB, err := w.RenderClientConfig(testHost("myhost", "amneziawg"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := string(cfgB)
	for _, want := range []string{
		"Jc = 4", "Jmin = 40", "Jmax = 70",
		"H1 = 5325", "H4 = 41",
		"Endpoint = dyatel.test.nada.mu:51820",
		"MTU = 1280",
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("missing %q in:\n%s", want, cfg)
		}
	}
}

func TestRenderClientConfigAWGBadParams(t *testing.T) {
	w := testWG()
	h := testHost("myhost", "amneziawg")
	h.Params = []byte(`{"jc":9999}`)
	if _, err := w.RenderClientConfig(h); err == nil {
		t.Fatal("expected error for out-of-range awg params")
	}
}

func TestRenderConsumerConfigAWG(t *testing.T) {
	w := testWG()
	h := testHost("myhost", "amneziawg")
	pub := "cPubKey1234567890cPubKey1234567890cU="
	h.ConsumerWGPublicKey = &pub
	v4, v6 := "10.77.77.3/32", "fd77:77::3/128"
	h.ConsumerTunnelIPv4, h.ConsumerTunnelIPv6 = &v4, &v6
	cfgB, err := w.RenderConsumerConfig(h)
	if err != nil {
		t.Fatal(err)
	}
	if s := string(cfgB); !strings.Contains(s, "Jc = 4") || !strings.Contains(s, "S3 = 171") {
		t.Errorf("consumer config missing awg params:\n%s", s)
	}
}

func TestRenderGWConfigAWG(t *testing.T) {
	w := testWG()
	h := testHost("myhost", "amneziawg")
	h.Params = []byte(`{"jc":8,"jmin":41,"jmax":71}`)
	cfgB, err := w.RenderGWConfig(h)
	if err != nil {
		t.Fatal(err)
	}
	cfg := string(cfgB)
	for _, want := range []string{"Jc = 8", "Jmin = 41", "Jmax = 71", "H4 = 41"} {
		if !strings.Contains(cfg, want) {
			t.Errorf("missing %q in:\n%s", want, cfg)
		}
	}
}

func TestRenderGWConfigEmptyClientKeyOmitsPeer(t *testing.T) {
	w := testWG()
	h := testHost("myhost", "wireguard")
	h.WGPublicKey = "" // BYOK key not registered yet
	h.ConsumerWGPublicKey = nil
	cfgB, err := w.RenderGWConfig(h)
	if err != nil {
		t.Fatal(err)
	}
	cfg := string(cfgB)
	if strings.Contains(cfg, "[Peer]") {
		t.Fatalf("peer rendered with empty client key:\n%s", cfg)
	}
}

// TestRenderEndpointPrefersPublicIPv4 locks the fake-IP defence: a client
// machine whose DNS answers 198.18.x.x for the API hostname must still be
// handed the proxer's direct address.
func TestRenderEndpointPrefersPublicIPv4(t *testing.T) {
	w := testWG()
	cfg4 := testCfg()
	cfg4.PublicIPv4 = "195.58.153.219"
	cfg4.PublicEndpointHost = "api.nada.mu"
	w4 := New(cfg4)

	h := testHost("myhost", "wireguard")
	client, err := w4.RenderClientConfig(h)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(client), "Endpoint = 195.58.153.219:51820") ||
		strings.Contains(string(client), "api.nada.mu") {
		t.Fatalf("client endpoint ignored the public IPv4:\n%s", client)
	}

	pub := "cPubKey1234567890cPubKey1234567890cU="
	v4, v6 := "10.66.66.3/32", "fd66:66::3/128"
	h.ConsumerWGPublicKey, h.ConsumerTunnelIPv4, h.ConsumerTunnelIPv6 = &pub, &v4, &v6
	consumer, err := w4.RenderConsumerConfig(h)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(consumer), "Endpoint = 195.58.153.219:51820") {
		t.Fatalf("consumer endpoint ignored the public IPv4:\n%s", consumer)
	}

	// Without a configured address the hostname is the fallback.
	fallback, err := w.RenderClientConfig(h)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(fallback), "Endpoint = dyatel.test.nada.mu:51820") {
		t.Fatalf("expected the hostname fallback:\n%s", fallback)
	}
}

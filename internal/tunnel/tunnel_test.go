package tunnel

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"nadamu/dyatel/internal/transport/wireguard"
)

// TestNetstackTCPForward drives a real in-process device pair over
// 127.0.0.1 — the proxer records the handshake cryptographically before the
// TCP forward may be served, so the test cannot pass on loopback shortcuts.
func TestNetstackTCPForward(t *testing.T) {
	for _, transport := range []string{"wireguard", "amneziawg"} {
		t.Run(transport, func(t *testing.T) {
			proxerPriv, proxerPub, err := wireguard.GenerateKeypair()
			if err != nil {
				t.Fatal(err)
			}
			clientPriv, clientPub, err := wireguard.GenerateKeypair()
			if err != nil {
				t.Fatal(err)
			}
			psk, err := wireguard.GeneratePSK()
			if err != nil {
				t.Fatal(err)
			}
			awg := map[string]string{}
			if transport == "amneziawg" {
				awg = awgMap(wireguard.DefaultAWGParams().Render())
			}
			// The proxer listens for handshakes on a fixed loopback port; the
			// client dials it, so the two devices talk real WireGuard over UDP.
			gw, cl := "10.66.66.1", "10.66.66.25"
			if transport == "amneziawg" {
				gw, cl = "10.77.77.1", "10.77.77.25"
			}
			proxer, err := Start(&Config{
				PrivateKey: proxerPriv, Addresses: []string{gw}, MTU: 1420, AWG: awg,
				PeerPublicKey: clientPub, PeerPSK: psk, AllowedIPs: []string{cl + "/32"},
				Keepalive: 5, Endpoint: "127.0.0.1:47111", ListenPort: 47111,
			}, "127.0.0.1", nil)
			if err != nil {
				t.Fatalf("proxer: %v", err)
			}
			defer proxer.Close()

			client, err := Start(&Config{
				PrivateKey: clientPriv, Addresses: []string{cl}, MTU: 1420, AWG: awg,
				PeerPublicKey: proxerPub, PeerPSK: psk, AllowedIPs: []string{gw + "/32"},
				Keepalive: 5, Endpoint: "127.0.0.1:47111",
			}, "127.0.0.1", nil)
			if err != nil {
				t.Fatalf("client: %v", err)
			}
			defer client.Close()

			// The proxer forwards into the tunnel: packets for the client's
			// tunnel IP must cross the encrypted link to a local service there.
			proxer.targetHost = cl
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte("hello-from-tunnel"))
			}))
			defer srv.Close()
			_, portStr, _ := strings.Cut(strings.TrimPrefix(srv.URL, "http://"), ":")
			port, _ := strconv.Atoi(portStr)
			if err := proxer.SyncForwards(context.Background(), []Forward{{Proto: "tcp", TargetPort: port}}); err != nil {
				t.Fatalf("sync: %v", err)
			}

			// A missing forward on the client side must fail before the happy
			// path: nothing listens on the tunnel address yet.
			conn, err := client.DialTCP(context.Background(), net.JoinHostPort(cl, strconv.Itoa(port)))
			if err == nil {
				_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
				if _, err = conn.Read(make([]byte, 1)); err == nil {
					t.Fatal("tunnel answered before any listener existed")
				}
				_ = conn.Close()
			}

			if err := client.SyncForwards(context.Background(), []Forward{{Proto: "tcp", TargetPort: port}}); err != nil {
				t.Fatalf("client sync: %v", err)
			}
			time.Sleep(200 * time.Millisecond)

			var lastErr error
			deadline := time.Now().Add(10 * time.Second)
			for time.Now().Before(deadline) {
				conn, err := proxer.DialTCP(context.Background(), net.JoinHostPort(cl, strconv.Itoa(port)))
				if err != nil {
					lastErr = err
					time.Sleep(200 * time.Millisecond)
					continue
				}
				_, _ = conn.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
				_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
				buf := make([]byte, 512)
				n, err := conn.Read(buf)
				_ = conn.Close()
				if err != nil {
					lastErr = err
					continue
				}
				if !strings.Contains(string(buf[:n]), "hello-from-tunnel") {
					t.Fatalf("unexpected tunnel response: %q", buf[:n])
				}
				return
			}
			t.Fatalf("tunnel forward unreachable: %v", lastErr)
		})
	}
}

func awgMap(rendered string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(rendered, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		out[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
	}
	return out
}

// TestNetstackUDPForward proves the UDP path (game traffic is often UDP): the
// proxer sends datagrams into the tunnel, a local UDP service answers, and the
// reply must reach the sender — for both transports.
func TestNetstackUDPForward(t *testing.T) {
	for _, transport := range []string{"wireguard", "amneziawg"} {
		t.Run(transport, func(t *testing.T) {
			proxerPriv, proxerPub, _ := wireguard.GenerateKeypair()
			clientPriv, clientPub, _ := wireguard.GenerateKeypair()
			psk, _ := wireguard.GeneratePSK()
			awg := map[string]string{}
			if transport == "amneziawg" {
				awg = awgMap(wireguard.DefaultAWGParams().Render())
			}
			gw, cl := "10.66.66.1", "10.66.66.25"
			if transport == "amneziawg" {
				gw, cl = "10.77.77.1", "10.77.77.25"
			}

			// A local UDP echo: what a proxer-side game server looks like here.
			svc, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer svc.Close()
			go func() {
				buf := make([]byte, 2048)
				for {
					n, addr, err := svc.ReadFrom(buf)
					if err != nil {
						return
					}
					_, _ = svc.WriteTo(append([]byte("echo:"), buf[:n]...), addr)
				}
			}()
			_, portStr, _ := strings.Cut(svc.LocalAddr().String(), ":")
			port, _ := strconv.Atoi(portStr)

			proxer, err := Start(&Config{
				PrivateKey: proxerPriv, Addresses: []string{gw}, MTU: 1420, AWG: awg,
				PeerPublicKey: clientPub, PeerPSK: psk, AllowedIPs: []string{cl + "/32"},
				Keepalive: 5, Endpoint: "127.0.0.1:47113", ListenPort: 47113,
			}, cl, nil)
			if err != nil {
				t.Fatalf("proxer: %v", err)
			}
			defer proxer.Close()
			client, err := Start(&Config{
				PrivateKey: clientPriv, Addresses: []string{cl}, MTU: 1420, AWG: awg,
				PeerPublicKey: proxerPub, PeerPSK: psk, AllowedIPs: []string{gw + "/32"},
				Keepalive: 5, Endpoint: "127.0.0.1:47113",
			}, "127.0.0.1", nil)
			if err != nil {
				t.Fatalf("client: %v", err)
			}
			defer client.Close()
			if err := client.SyncForwards(context.Background(), []Forward{{Proto: "udp", TargetPort: port}}); err != nil {
				t.Fatalf("sync: %v", err)
			}
			time.Sleep(200 * time.Millisecond)

			deadline := time.Now().Add(10 * time.Second)
			var lastErr error
			for time.Now().Before(deadline) {
				conn, err := proxer.DialUDP(net.JoinHostPort(cl, strconv.Itoa(port)))
				if err != nil {
					lastErr = err
					time.Sleep(200 * time.Millisecond)
					continue
				}
				_, _ = conn.Write([]byte("ping"))
				_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
				buf := make([]byte, 128)
				n, err := conn.Read(buf)
				_ = conn.Close()
				if err == nil {
					if string(buf[:n]) != "echo:ping" {
						t.Fatalf("unexpected udp answer %q", buf[:n])
					}
					return
				}
				lastErr = err
			}
			t.Fatalf("udp forward unreachable: %v", lastErr)
		})
	}
}

// TestReapDropsIdleSessions guards the leak fix: quiet UDP flows must lose
// their local socket instead of accumulating until the process restarts.
func TestReapDropsIdleSessions(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	ul := &udpListener{sessions: map[string]*udpSession{}}
	stale := &udpSession{conn: a, lastUse: time.Now().Add(-2 * udpSessionIdle)}
	fresh := &udpSession{conn: b, lastUse: time.Now()}
	ul.sessions["stale"] = stale
	ul.sessions["fresh"] = fresh

	stop := make(chan struct{})
	go ul.reap(stop)
	time.Sleep(udpSessionIdle/4 + 100*time.Millisecond)
	close(stop)

	ul.mu.Lock()
	defer ul.mu.Unlock()
	if _, ok := ul.sessions["stale"]; ok {
		t.Fatal("idle session survived the reaper")
	}
	if _, ok := ul.sessions["fresh"]; !ok {
		t.Fatal("active session was reaped")
	}
}

// TestApplyConfigHotReload proves a re-rendered config reaches the running
// device without a restart: endpoint, keepalive and peers go through IpcSet.
// Addresses and MTU are structural and must ask for a restart instead.
func TestApplyConfigHotReload(t *testing.T) {
	priv, _, err := wireguard.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	// The peer must not be the device's own key: the engine drops a self-peer.
	_, peerPub, err := wireguard.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	psk, _ := wireguard.GeneratePSK()
	base := &Config{
		PrivateKey: priv, Addresses: []string{"10.66.66.25"}, MTU: DefaultMTU,
		PeerPublicKey: peerPub, PeerPSK: psk, AllowedIPs: []string{"10.66.66.1/32"},
		Keepalive: 25, Endpoint: "127.0.0.1:47119",
	}
	r, err := Start(base, "127.0.0.1", nil)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer r.Close()

	next := *base
	next.Keepalive = 10
	next.Endpoint = "127.0.0.1:47120"
	if err := r.ApplyConfig(&next); err != nil {
		t.Fatalf("apply: %v", err)
	}
	uapi, err := r.dev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"persistent_keepalive_interval=10", "endpoint=127.0.0.1:47120"} {
		if !strings.Contains(uapi, want) {
			t.Fatalf("applied config missing %q:\n%s", want, uapi)
		}
	}

	// Render order is not a reason to bounce the tunnel.
	reordered := next
	reordered.Addresses = []string{"10.66.66.25"}
	if err := r.ApplyConfig(&reordered); err != nil {
		t.Fatalf("reordered addresses: %v", err)
	}

	moved := next
	moved.Addresses = []string{"10.66.66.26"}
	if err := r.ApplyConfig(&moved); !errors.Is(err, ErrNeedsRestart) {
		t.Fatalf("address change = %v, want ErrNeedsRestart", err)
	}
	remtu := next
	remtu.MTU = AmneziaWGMTU
	if err := r.ApplyConfig(&remtu); !errors.Is(err, ErrNeedsRestart) {
		t.Fatalf("MTU change = %v, want ErrNeedsRestart", err)
	}
}

func TestPublicKeyOfMatchesGenerate(t *testing.T) {
	priv, pub, err := wireguard.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	got, err := PublicKeyOf(priv)
	if err != nil {
		t.Fatalf("PublicKeyOf(%q): %v", priv, err)
	}
	if got != pub {
		t.Fatalf("public key mismatch: %q != %q", got, pub)
	}
	if _, err := PublicKeyOf("not-a-key"); err == nil {
		t.Fatal("invalid key accepted")
	}
}

// TestWaitHandshake proves the setup preflight: an idle device is nudged into
// a handshake and reports it, so `dyatelctl setup` can verify the tunnel
// before installing the unit.
func TestWaitHandshake(t *testing.T) {
	proxerPriv, proxerPub, err := wireguard.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	clientPriv, clientPub, err := wireguard.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	psk, _ := wireguard.GeneratePSK()
	proxer, err := Start(&Config{
		PrivateKey: proxerPriv, Addresses: []string{"10.66.66.1"}, MTU: DefaultMTU,
		PeerPublicKey: clientPub, PeerPSK: psk, AllowedIPs: []string{"10.66.66.25/32"},
		Keepalive: 5, Endpoint: "127.0.0.1:47129", ListenPort: 47129,
	}, "127.0.0.1", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer proxer.Close()
	client, err := Start(&Config{
		PrivateKey: clientPriv, Addresses: []string{"10.66.66.25"}, MTU: DefaultMTU,
		PeerPublicKey: proxerPub, PeerPSK: psk, AllowedIPs: []string{"10.66.66.1/32"},
		Keepalive: 5, Endpoint: "127.0.0.1:47129",
	}, "127.0.0.1", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := client.WaitHandshake(ctx, 10*time.Second); err != nil {
		t.Fatalf("wait handshake: %v", err)
	}
	ts, err := client.LastHandshake()
	if err != nil || ts.IsZero() {
		t.Fatalf("last handshake = %v, %v", ts, err)
	}

	// A peer that never answers must fail within the bound, not hang.
	lone, err := Start(&Config{
		PrivateKey: clientPriv, Addresses: []string{"10.66.66.30"}, MTU: DefaultMTU,
		PeerPublicKey: proxerPub, PeerPSK: psk, AllowedIPs: []string{"10.66.66.99/32"},
		Keepalive: 5, Endpoint: "127.0.0.1:47130",
	}, "127.0.0.1", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer lone.Close()
	short, scancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer scancel()
	if err := lone.WaitHandshake(short, 500*time.Millisecond); err == nil {
		t.Fatal("a silent peer reported a handshake")
	}
}

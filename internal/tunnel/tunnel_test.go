package tunnel

import (
	"context"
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

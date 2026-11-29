package tunnel

import (
	"context"
	"net"
	"strconv"
	"testing"
	"time"

	"nadamu/dyatel/internal/transport/wireguard"
)

// TestNetstackConsumerForward proves the consumer side of a tunnel: the
// consumer's local port is bridged *through* the tunnel to a service listening
// on the client's tunnel address. The consumer config routes only the client
// address into the tunnel, so anything the bridge dials locally would never
// work — the target must be reached over the encrypted link.
func TestNetstackConsumerForward(t *testing.T) {
	for _, transport := range []string{"wireguard", "amneziawg"} {
		t.Run(transport, func(t *testing.T) {
			clientPriv, clientPub, err := wireguard.GenerateKeypair()
			if err != nil {
				t.Fatal(err)
			}
			consumerPriv, consumerPub, err := wireguard.GenerateKeypair()
			if err != nil {
				t.Fatal(err)
			}
			psk, _ := wireguard.GeneratePSK()
			awg := map[string]string{}
			if transport == "amneziawg" {
				awg = awgMap(wireguard.DefaultAWGParams().Render())
			}
			// The gateway address is not needed here; only the two peers are.
			cl, co := "10.66.66.25", "10.66.66.26"
			if transport == "amneziawg" {
				cl, co = "10.77.77.25", "10.77.77.26"
			}

			// The client side of the tunnel: it answers on its own tunnel address.
			client, err := Start(&Config{
				PrivateKey: clientPriv, Addresses: []string{cl}, MTU: 1420, AWG: awg,
				PeerPublicKey: consumerPub, PeerPSK: psk, AllowedIPs: []string{co + "/32"},
				Keepalive: 5, Endpoint: "127.0.0.1:47121", ListenPort: 47121,
			}, "127.0.0.1", nil)
			if err != nil {
				t.Fatalf("client: %v", err)
			}
			defer client.Close()

			// The consumer dials the client; its config routes only the client.
			consumer, err := Start(&Config{
				PrivateKey: consumerPriv, Addresses: []string{co}, MTU: 1420, AWG: awg,
				PeerPublicKey: clientPub, PeerPSK: psk, AllowedIPs: []string{cl + "/32"},
				Keepalive: 5, Endpoint: "127.0.0.1:47121",
			}, "127.0.0.1", nil)
			if err != nil {
				t.Fatalf("consumer: %v", err)
			}
			defer consumer.Close()

			// A service on the client machine, bound to the client tunnel address.
			port := 47221
			if err := client.SyncForwards(context.Background(), []Forward{{Proto: "tcp", TargetPort: port}}); err != nil {
				t.Fatalf("client sync: %v", err)
			}
			time.Sleep(200 * time.Millisecond)

			// Before the bridge exists nothing answers on the consumer's local port.
			if c, err := net.DialTimeout("tcp",
				net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 500*time.Millisecond); err == nil {
				_ = c.Close()
				t.Fatal("consumer local port answered before the bridge existed")
			}

			if err := consumer.BridgeLocal(context.Background(), port, cl); err != nil {
				t.Fatalf("bridge: %v", err)
			}
			t.Cleanup(func() { _ = consumer.CloseBridges() })

			var lastErr error
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				c, err := net.DialTimeout("tcp",
					net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second)
				if err != nil {
					lastErr = err
					time.Sleep(100 * time.Millisecond)
					continue
				}
				_ = c.Close()
				return
			}
			t.Fatalf("consumer bridge never accepted: %v", lastErr)
		})
	}
}

package tunnel

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sort"
	"strconv"
)

// BridgeLocal publishes one port on the consumer's own machine and dials it
// through the tunnel to targetHost:port there.
//
// `dyatelctl up` was written for the client side, where a published forward is
// delivered to a local service: the proxer DNATs the public port into the
// tunnel and the client answers on its tunnel address. A consumer has the
// opposite topology. It dials the tunnel, its config routes only the client's
// address, and nothing ever DNATs into it — so serving forwards on the local
// targetHost works for nobody: the traffic a consumer wants (the client's own
// services, including the ones behind its published forwards) has to be
// reached by dialing over the tunnel.
//
// Both directions are bridged. Idempotent: bridging the same port twice keeps
// the existing listener, so a poll tick never bounces a live connection.
func (r *Runner) BridgeLocal(ctx context.Context, port int, targetHost string) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("bad bridge port %d", port)
	}
	host := targetHost
	if host == "" {
		host = "127.0.0.1"
	}
	if _, err := netip.ParseAddr(host); err != nil {
		return fmt.Errorf("bridge target %q must be an address inside the tunnel", host)
	}

	r.bmu.Lock()
	defer r.bmu.Unlock()
	if _, ok := r.bridges[port]; ok {
		return nil
	}
	// Bind every local family the machine may have: a consumer on a dual-stack
	// workstation expects `localhost:<port>` to answer whichever way it
	// resolves. A family that is unavailable is not an error.
	addrPort := netip.AddrPortFrom(netip.IPv4Unspecified(), uint16(port))
	ln, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(addrPort))
	if err != nil {
		return fmt.Errorf("bridge listen: %w", err)
	}
	b := &bridge{ln: ln, target: net.JoinHostPort(host, strconv.Itoa(port)), dial: r.DialTCP, logf: r.logf}
	r.bridges[port] = b
	go b.serve(ctx)
	r.logf("bridge 127.0.0.1:%d -> tunnel %s", port, b.target)
	return nil
}

// Bridges reports the local ports currently bridged, for operator feedback.
func (r *Runner) Bridges() []int {
	r.bmu.Lock()
	defer r.bmu.Unlock()
	out := make([]int, 0, len(r.bridges))
	for p := range r.bridges {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

// CloseBridges drops every consumer-side listener.
func (r *Runner) CloseBridges() error {
	r.bmu.Lock()
	defer r.bmu.Unlock()
	for p, c := range r.bridges {
		_ = c.Close()
		delete(r.bridges, p)
	}
	return nil
}

// bridge accepts locally and dials the same port inside the tunnel.
type bridge struct {
	ln     *net.TCPListener
	target string
	dial   func(context.Context, string) (net.Conn, error)
	logf   func(string, ...any)
}

func (b *bridge) Close() error { return b.ln.Close() }

func (b *bridge) serve(ctx context.Context) {
	for {
		src, err := b.ln.AcceptTCP()
		if err != nil {
			return // listener closed
		}
		go b.handle(ctx, src)
	}
}

func (b *bridge) handle(ctx context.Context, src net.Conn) {
	defer src.Close()
	dst, err := b.dial(ctx, b.target)
	if err != nil {
		b.logf("bridge %s: %v", b.target, err)
		return
	}
	defer dst.Close()
	// Same contract as the forward relay: each direction closes only its own
	// write side, so a client that half-closes keeps receiving the reply.
	done := make(chan struct{}, 2)
	pipe := func(dst net.Conn, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}
	go pipe(dst, src)
	go pipe(src, dst)
	<-done
	<-done
}

package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/conn"
	"github.com/amnezia-vpn/amneziawg-go/device"
	"github.com/amnezia-vpn/amneziawg-go/tun/netstack"
)

// udpSessionIdle is how long an idle UDP flow keeps its local socket. UDP has
// no close handshake, so sessions must expire or a chatty client leaks one
// socket (and one goroutine) per source port until the daemon restarts.
const udpSessionIdle = 60 * time.Second

// Forward is one published port the proxer DNATs into this tunnel. The JSON
// tags let the CLI cache the last known set on disk, so a boot during a
// control-plane outage still serves the right ports.
type Forward struct {
	Proto      string `json:"proto"` // "tcp" or "udp"
	TargetPort int    `json:"target_port"`
}

func (f Forward) String() string { return fmt.Sprintf("%d/%s", f.TargetPort, f.Proto) }

// ParseForward accepts "PORT", "PORT/tcp" or "PORT/udp".
func ParseForward(s string) (Forward, error) {
	portStr, proto, ok := strings.Cut(s, "/")
	if !ok {
		proto = "tcp"
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return Forward{}, fmt.Errorf("bad forward %q: port must be 1-65535", s)
	}
	proto = strings.ToLower(proto)
	if proto != "tcp" && proto != "udp" {
		return Forward{}, fmt.Errorf("bad forward %q: proto must be tcp or udp", s)
	}
	return Forward{Proto: proto, TargetPort: port}, nil
}

// Runner owns the userspace device and its active forward listeners.
type Runner struct {
	cfg        *Config
	dev        *device.Device
	net        *netstack.Net
	addrs      []netip.Addr
	targetHost string
	logf       func(string, ...any)

	mu      sync.Mutex
	closers map[Forward]io.Closer

	// bridges holds the consumer-side local listeners; a separate map
	// because they are addressed by local port, not by a published forward.
	bmu     sync.Mutex
	bridges map[int]io.Closer
}

// uapiFor renders what IpcSet expects, including the pinned listen port for
// the side that gets dialed (clients keep the ephemeral default).
func uapiFor(cfg *Config) (string, error) {
	uapi, err := cfg.ToUAPI()
	if err != nil {
		return "", err
	}
	if cfg.ListenPort > 0 {
		uapi = fmt.Sprintf("listen_port=%d\n", cfg.ListenPort) + uapi
	}
	return uapi, nil
}

// ErrNeedsRestart reports a config change the running device cannot absorb:
// the netstack owns its addresses and MTU at creation time, so only a fresh
// Runner can apply a different tunnel address.
var ErrNeedsRestart = errors.New("tunnel: address or MTU change needs a restart")

// ApplyConfig converges the live device to a newly rendered config without
// dropping the tunnel: peers, keys, endpoint, keepalive, allowed IPs and AWG
// knobs all go through IpcSet. Addresses and MTU are structural (they belong
// to the netstack device), so the caller restarts the Runner for those.
func (r *Runner) ApplyConfig(cfg *Config) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !sameAddressSet(r.cfg.Addresses, cfg.Addresses) || r.cfg.MTU != cfg.MTU {
		return ErrNeedsRestart
	}
	uapi, err := uapiFor(cfg)
	if err != nil {
		return err
	}
	if err := r.dev.IpcSet(uapi); err != nil {
		return fmt.Errorf("device apply: %w", err)
	}
	r.cfg = cfg
	r.addrs = r.addrs[:0]
	for _, a := range cfg.Addresses {
		ip, err := netip.ParseAddr(a)
		if err != nil {
			return fmt.Errorf("bad address %q: %w", a, err)
		}
		r.addrs = append(r.addrs, ip)
	}
	return nil
}

// sameAddressSet compares tunnel addresses regardless of render order: the
// daemon may reorder IPv4/IPv6 and that must not force a device restart.
func sameAddressSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	x := append([]string(nil), a...)
	y := append([]string(nil), b...)
	sort.Strings(x)
	sort.Strings(y)
	for i := range x {
		if x[i] != y[i] {
			return false
		}
	}
	return true
}

// Start brings the device up from cfg, pointing forwards at targetHost
// (usually 127.0.0.1: the proxer's public port must reach the local service).
func Start(cfg *Config, targetHost string, logf func(string, ...any)) (*Runner, error) {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	addrs := make([]netip.Addr, 0, len(cfg.Addresses)+2)
	for _, a := range cfg.Addresses {
		ip, err := netip.ParseAddr(a)
		if err != nil {
			return nil, fmt.Errorf("bad address %q: %w", a, err)
		}
		addrs = append(addrs, ip)
	}
	tdev, tnet, err := netstack.CreateNetTUN(addrs, nil, cfg.MTU)
	if err != nil {
		return nil, fmt.Errorf("netstack: %w", err)
	}
	dev := device.NewDevice(&udpChecksumTolerant{Device: tdev}, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "dyatel: "))
	uapi, err := uapiFor(cfg)
	if err != nil {
		dev.Close()
		return nil, err
	}
	if err := dev.IpcSet(uapi); err != nil {
		dev.Close()
		return nil, fmt.Errorf("device config: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("device up: %w", err)
	}
	return &Runner{
		cfg: cfg, dev: dev, net: tnet, addrs: addrs,
		targetHost: targetHost, logf: logf,
		closers: map[Forward]io.Closer{},
		bridges: map[int]io.Closer{},
	}, nil
}

// SyncForwards converges the open listeners to want: nothing is bounced for
// forwards that stay, new ones open, removed ones close.
func (r *Runner) SyncForwards(ctx context.Context, want []Forward) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	wanted := map[Forward]bool{}
	for _, f := range want {
		wanted[f] = true
	}
	for f, c := range r.closers {
		if !wanted[f] {
			_ = c.Close()
			delete(r.closers, f)
			r.logf("closed %s -> %s", f, r.target(f))
		}
	}
	var firstErr error
	for f := range wanted {
		if _, ok := r.closers[f]; ok {
			continue
		}
		var closer io.Closer
		var err error
		switch f.Proto {
		case "tcp":
			closer, err = r.listenTCP(f)
		case "udp":
			closer, err = r.listenUDP(f)
		}
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("%s: %w", f, err)
			}
			continue
		}
		r.closers[f] = closer
		r.logf("forwarding %s -> %s", f, r.target(f))
	}
	return firstErr
}

func (r *Runner) target(f Forward) string {
	return net.JoinHostPort(r.targetHost, strconv.Itoa(f.TargetPort))
}

// listenTCP opens one tunnel listener per configured address (v4 + v6): the
// proxer DNATs both families into this tunnel, so both must answer.
func (r *Runner) listenTCP(f Forward) (io.Closer, error) {
	var (
		lns []net.Listener
		wg  sync.WaitGroup
	)
	for _, a := range r.addrs {
		ln, err := r.net.ListenTCPAddrPort(netip.AddrPortFrom(a, uint16(f.TargetPort)))
		if err != nil {
			r.logf("listen %d/tcp on %s: %v", f.TargetPort, a, err)
			continue
		}
		lns = append(lns, ln)
		wg.Add(1)
		go func(ln net.Listener) {
			defer wg.Done()
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go r.pipe(c, r.target(f))
			}
		}(ln)
	}
	if len(lns) == 0 {
		return nil, errors.New("no tunnel address could listen")
	}
	return closerFunc(func() error {
		for _, ln := range lns {
			_ = ln.Close()
		}
		wg.Wait()
		return nil
	}), nil
}

// pipe relays one accepted tunnel connection to a local service. Each
// direction closes only its own write side: a client that half-closes after
// sending the request must still receive the whole response.
func (r *Runner) pipe(src net.Conn, target string) {
	dst, err := net.DialTimeout("tcp", target, 5*time.Second)
	if err != nil {
		r.logf("dial %s: %v", target, err)
		_ = src.Close()
		return
	}
	defer dst.Close()
	defer src.Close()
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(src, dst)
		if cw, ok := src.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
}

func (r *Runner) listenUDP(f Forward) (io.Closer, error) {
	var (
		pcs []*udpListener
		wg  sync.WaitGroup
	)
	stop := make(chan struct{})
	for _, a := range r.addrs {
		pc, err := r.net.ListenUDPAddrPort(netip.AddrPortFrom(a, uint16(f.TargetPort)))
		if err != nil {
			r.logf("listen %d/udp on %s: %v", f.TargetPort, a, err)
			continue
		}
		ul := &udpListener{pc: pc, sessions: map[string]*udpSession{}}
		pcs = append(pcs, ul)
		wg.Add(2)
		go func(ul *udpListener) {
			defer wg.Done()
			buf := make([]byte, 65535)
			for {
				n, from, err := ul.pc.ReadFrom(buf)
				if err != nil {
					return
				}
				ul.forward(buf[:n], from, r.target(f), r.logf)
			}
		}(ul)
		go func(ul *udpListener) {
			defer wg.Done()
			ul.reap(stop)
		}(ul)
	}
	if len(pcs) == 0 {
		return nil, errors.New("no tunnel address could listen")
	}
	return closerFunc(func() error {
		close(stop)
		for _, ul := range pcs {
			_ = ul.pc.Close()
			ul.closeSessions()
		}
		wg.Wait()
		return nil
	}), nil
}

type udpSession struct {
	conn    net.Conn
	lastUse time.Time
}

type udpListener struct {
	pc       net.PacketConn
	mu       sync.Mutex
	sessions map[string]*udpSession
}

// forward keeps one local UDP socket per tunnel peer, so replies route back
// to the right client (conntrack on the proxer relies on the tuple).
func (ul *udpListener) forward(payload []byte, from net.Addr, target string, logf func(string, ...any)) {
	ul.mu.Lock()
	s, ok := ul.sessions[from.String()]
	if !ok {
		c, err := net.DialTimeout("udp", target, 5*time.Second)
		if err != nil {
			ul.mu.Unlock()
			logf("udp dial %s: %v", target, err)
			return
		}
		s = &udpSession{conn: c}
		ul.sessions[from.String()] = s
		go func() {
			buf := make([]byte, 65535)
			for {
				n, err := s.conn.Read(buf)
				if err != nil {
					return
				}
				if _, err := ul.pc.WriteTo(buf[:n], from); err != nil {
					return
				}
			}
		}()
	}
	s.lastUse = time.Now()
	ul.mu.Unlock()
	if _, err := s.conn.Write(payload); err != nil {
		logf("udp write %s: %v", target, err)
	}
}

// reap drops sessions that went quiet, releasing their sockets and readers.
func (ul *udpListener) reap(stop <-chan struct{}) {
	tick := time.NewTicker(udpSessionIdle / 4)
	defer tick.Stop()
	for {
		select {
		case <-stop:
			return
		case now := <-tick.C:
			ul.mu.Lock()
			for k, s := range ul.sessions {
				if now.Sub(s.lastUse) >= udpSessionIdle {
					_ = s.conn.Close()
					delete(ul.sessions, k)
				}
			}
			ul.mu.Unlock()
		}
	}
}

func (ul *udpListener) closeSessions() {
	ul.mu.Lock()
	defer ul.mu.Unlock()
	for k, s := range ul.sessions {
		_ = s.conn.Close()
		delete(ul.sessions, k)
	}
}

// LastHandshake reports the peer's most recent successful handshake; the zero
// time means the tunnel has not come up yet.
func (r *Runner) LastHandshake() (time.Time, error) {
	uapi, err := r.dev.IpcGet()
	if err != nil {
		return time.Time{}, err
	}
	sawPeer := false
	for _, line := range strings.Split(uapi, "\n") {
		if strings.HasPrefix(line, "public_key=") {
			sawPeer = true
			continue
		}
		v, ok := strings.CutPrefix(line, "last_handshake_time_sec=")
		if !ok || !sawPeer {
			continue
		}
		sec, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return time.Time{}, fmt.Errorf("bad handshake timestamp %q", v)
		}
		if sec <= 0 {
			return time.Time{}, nil
		}
		return time.Unix(sec, 0), nil
	}
	if !sawPeer {
		return time.Time{}, errors.New("device config has no peer")
	}
	return time.Time{}, nil
}

// WaitHandshake blocks until the tunnel completes its first handshake, the
// timeout expires, or ctx is cancelled. An idle device sends nothing, so it is
// nudged with a connect attempt to the peer's first allowed address: the SYN
// triggers the handshake even when the proxer serves nothing on that port.
func (r *Runner) WaitHandshake(ctx context.Context, timeout time.Duration) error {
	if t, err := r.LastHandshake(); err == nil && !t.IsZero() {
		return nil
	}
	r.mu.Lock()
	allowed := append([]string(nil), r.cfg.AllowedIPs...)
	r.mu.Unlock()
	if len(allowed) > 0 {
		host, _, _ := strings.Cut(allowed[0], "/")
		go func() {
			c, err := r.DialTCP(ctx, net.JoinHostPort(host, "9"))
			if err == nil {
				_ = c.Close()
			}
		}()
	}
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return fmt.Errorf("no handshake within %s", timeout)
		case <-tick.C:
			if t, err := r.LastHandshake(); err == nil && !t.IsZero() {
				return nil
			}
		}
	}
}

// Close tears the device down; forwards die with it.
func (r *Runner) Close() error {
	r.mu.Lock()
	for f, c := range r.closers {
		_ = c.Close()
		delete(r.closers, f)
	}
	r.mu.Unlock()
	_ = r.CloseBridges()
	if r.dev != nil {
		r.dev.Close() // returns nothing; the device is torn down synchronously
	}
	return nil
}

// Endpoint reports the proxy address in use, for operator feedback.
func (r *Runner) Endpoint() string { return r.cfg.Endpoint }

// DialTCP dials addr from inside the tunnel. The daemon never needs it — the
// kernel routes DNATed packets — but a peer that has to pull traffic itself
// (and the integration test) does.
func (r *Runner) DialTCP(ctx context.Context, addr string) (net.Conn, error) {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return nil, err
	}
	return r.net.DialContextTCPAddrPort(ctx, ap)
}

// DialUDP opens a UDP socket from inside the tunnel.
func (r *Runner) DialUDP(addr string) (net.Conn, error) {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return nil, err
	}
	c, err := r.net.DialUDPAddrPort(netip.AddrPort{}, ap)
	if err != nil {
		return nil, err
	}
	return c, nil
}

type closerFunc func() error

func (f closerFunc) Close() error { return f() }

package reconcile

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"nadamu/dyatel/internal/config"
	"nadamu/dyatel/internal/dns"
	"nadamu/dyatel/internal/store"
	"nadamu/dyatel/internal/transport/wireguard"
	"nadamu/dyatel/internal/transport/xrayvless"
)

type cmdRunner func(ctx context.Context, name string, args ...string) (string, error)

type reconcileStore interface {
	HostsByNode(ctx context.Context, node string) ([]store.Host, error)
	ForwardsByHost(ctx context.Context, hostID uuid.UUID) ([]store.Forward, error)
}

type dnsStore interface {
	ActiveDNSRecordsByNode(ctx context.Context, node string) ([]store.DNSRecord, error)
	SetDNSCloudflareID(ctx context.Context, id uuid.UUID, cfID string) error
}

type Reconciler struct {
	cfg    *config.Config
	st     *store.Store
	db     reconcileStore
	dnsDB  dnsStore
	dns    *dns.Client
	wg     *wireguard.WG
	xr     *xrayvless.Xray
	exec   cmdRunner
	kick   chan struct{}
	mu     sync.Mutex
	last   map[string]HostStatus // ifname -> status
	lastAt time.Time

	// DNS sync is expensive (Cloudflare round-trips), so it runs on mutation
	// (dnsKick) or on the drift interval (nextDNS), never on every 15s pass.
	dnsKick atomic.Bool
	dnsMu   sync.Mutex
	dnsInfo DNSStatus
	nextDNS time.Time
}

// DNSStatus is the operator-facing view of the last Cloudflare sync attempt.
type DNSStatus struct {
	Enabled   bool       `json:"enabled"`
	LastSync  *time.Time `json:"last_sync,omitempty"`
	LastError string     `json:"last_error,omitempty"`
}

type HostStatus struct {
	Name       string              `json:"name"`
	Interface  string              `json:"interface"`
	State      string              `json:"state"`
	ListenPort int                 `json:"listen_port"`
	Transport  string              `json:"transport"`
	Endpoints  map[string]Endpoint `json:"endpoints"`
	Drift      bool                `json:"drift"`
	LastError  string              `json:"last_error,omitempty"`
}

type Endpoint struct {
	PublicKey     string `json:"public_key"`
	Endpoint      string `json:"endpoint,omitempty"`
	LastHandshake string `json:"last_handshake,omitempty"`
	TransferRx    int64  `json:"transfer_rx,omitempty"`
	TransferTx    int64  `json:"transfer_tx,omitempty"`
}

func New(cfg *config.Config, st *store.Store) *Reconciler {
	var db reconcileStore
	var ddb dnsStore
	if st != nil {
		db = st
		ddb = st
	}
	return &Reconciler{cfg: cfg, st: st, db: db, dnsDB: ddb, dns: dns.New(cfg.CloudflareToken),
		wg: wireguard.New(cfg), xr: xrayvless.New(cfg),
		exec: run, kick: make(chan struct{}, 1), last: map[string]HostStatus{}}
}

func (r *Reconciler) cmd(ctx context.Context, name string, args ...string) (string, error) {
	if r.exec != nil {
		return r.exec(ctx, name, args...)
	}
	return run(ctx, name, args...)
}

// Trigger asks for an out-of-band reconcile pass (API mutation → loop picks it up).
func (r *Reconciler) Trigger() {
	// DNS state changed too: a binding/rename/removal must reach Cloudflare
	// without waiting for the drift interval.
	r.dnsKick.Store(true)
	select {
	case r.kick <- struct{}{}:
	default:
	}
}

// PrepareHost generates the core-side material (PSK + berg keypair) and
// persists the host. BYOK (RFC §3.4b): user private keys never touch the core.
func (r *Reconciler) PrepareHost(ctx context.Context, h *store.Host) error {
	psk, err := wireguard.GeneratePSK()
	if err != nil {
		return err
	}
	gwPriv, gwPub, err := wireguard.GenerateKeypair()
	if err != nil {
		return err
	}
	h.WGPreSharedKey = psk
	h.GWPrivateKey, h.GWPublicKey = gwPriv, gwPub
	if err := r.st.CreateHost(ctx, h); err != nil {
		return err
	}
	r.Trigger()
	return nil
}

// PrepareConsumer registers the consumer BYOK key and allocates their tunnel IPs.
func (r *Reconciler) PrepareConsumer(ctx context.Context, h *store.Host, pubKey, tv4, tv6 string) error {
	_, err := r.st.Pool.Exec(ctx,
		`UPDATE hosts SET consumer_wg_public_key=$2, consumer_tunnel_ipv4=$3,
		   consumer_tunnel_ipv6=$4, updated_at=now()
		 WHERE id=$1`, h.ID, pubKey, strings.TrimSuffix(tv4, "/32"), strings.TrimSuffix(tv6, "/128"))
	if err != nil {
		return err
	}
	h.ConsumerWGPublicKey = &pubKey
	h.ConsumerTunnelIPv4, h.ConsumerTunnelIPv6 = &tv4, &tv6
	return nil
}

// ensureGatewayAddrs converges the interface's addresses to the transport's
// gateway pair. Addresses that belong to any configured tunnel network but are
// not the expected gateway are removed (the rebase case); anything outside our
// networks is left alone, so an operator's extra address is never touched.
func (r *Reconciler) ensureGatewayAddrs(ctx context.Context, ifname, transport string) {
	want4 := r.cfg.GatewayIP(transport)
	want6 := r.cfg.GatewayIPv6(transport)
	for _, spec := range []struct{ flag, want, mask string }{
		{"-4", want4, "/32"}, {"-6", want6, "/128"},
	} {
		out, err := r.cmd(ctx, "ip", spec.flag, "-o", "addr", "show", "dev", ifname)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(out, "\n") {
			fields := strings.Fields(line)
			if len(fields) < 4 {
				continue
			}
			addr := strings.Split(fields[3], "/")[0]
			ip := net.ParseIP(addr)
			// The interface is wholly owned by the daemon: anything that is
			// not the expected gateway (and not link-local) is stale, which is
			// exactly the state a network change leaves behind.
			if ip == nil || ip.IsLinkLocalUnicast() || ip.String() == spec.want {
				continue
			}
			_, _ = r.cmd(ctx, "ip", "addr", "del", addr+spec.mask, "dev", ifname)
		}
		_, _ = r.cmd(ctx, "ip", "addr", "replace", spec.want+spec.mask, "dev", ifname)
	}
}

// ensureFromDisk is the degraded-mode data plane: with no database the
// desired state is the last rendered config set on disk, so every wgd-*/awd-*
// interface that exists as a file but not as a device is brought up. It never
// removes or reprograms anything — that authority belongs to a live control
// plane — it only restores service.
func (r *Reconciler) ensureFromDisk(ctx context.Context) {
	if r.cfg.WGConfigPath == "" {
		return
	}
	dir := filepath.Dir(r.cfg.WGConfigPath)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".conf") {
			continue
		}
		ifname := strings.TrimSuffix(name, ".conf")
		transport, ok := transportFromIfname(ifname)
		if !ok {
			continue
		}
		// A live interface is left exactly as it is: no syncconf without a
		// database, because there is no desired state to converge to.
		if _, err := r.cmd(ctx, "ip", "link", "show", ifname); err == nil {
			continue
		}
		path := filepath.Join(dir, name)
		if err := r.bringUp(ctx, ifname, wireguard.ToolName(transport),
			wireguard.LinkType(transport), path, transport); err != nil {
			r.lastErr(fmt.Errorf("degraded bring-up %s: %w", ifname, err))
		}
	}
}

// transportFromIfname maps the interface prefix back to its transport: the
// renderer tags awd- for amneziawg and wgd- for wireguard (RFC §3.4a).
func transportFromIfname(ifname string) (string, bool) {
	switch {
	case strings.HasPrefix(ifname, "awd-"):
		return "amneziawg", true
	case strings.HasPrefix(ifname, "wgd-"):
		return "wireguard", true
	}
	return "", false
}

// Run blocks until ctx is done, reconciling every tick or on Trigger.
func (r *Reconciler) Run(ctx context.Context) {
	d := time.Duration(r.cfg.ReconcileEverySec) * time.Second
	t := time.NewTicker(d)
	defer t.Stop()
	for {
		r.pass(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-r.kick:
		}
	}
}

// pass renders desired state for all hosts and applies it (no-bounce).
func (r *Reconciler) pass(ctx context.Context) {
	// Only this node's hosts: other daemons own theirs (DYATEL_NODE).
	hosts, err := r.db.HostsByNode(ctx, r.cfg.Node)
	if err != nil {
		r.lastErr(fmt.Errorf("load hosts: %w", err))
		r.ensureFromDisk(ctx)
		return
	}
	seen := map[string]bool{}      // live ifaces
	seenNames := map[string]bool{} // live host names (ufw comment key)
	statuses := map[string]HostStatus{}
	var xrayHosts []store.Host // active xray-vless hosts → aggregated config
	for _, h := range hosts {
		ifname := wireguard.InterfaceName(h)
		tool := wireguard.ToolName(h.Transport) // wg / awg (awg = wg fork)
		linkType := wireguard.LinkType(h.Transport)
		st := HostStatus{Name: h.Name, Interface: ifname, State: h.State,
			ListenPort: h.ListenPort, Transport: h.Transport, Endpoints: map[string]Endpoint{}}
		if h.Transport == "xray-vless" {
			// No tunnel iface on this node: xray terminates the leg and the
			// VLESS protocol carries the destination, so there is no NAT/DNAT
			// either — only the firewall opening for the TCP listener.
			// The aggregated server config is rendered once per pass, after
			// the loop (one xray process per node).
			if h.State == "active" {
				xrayHosts = append(xrayHosts, h)
				seenNames[h.Name] = true
				key := fmt.Sprintf("%d/tcp", h.ListenPort)
				_, _ = r.cmd(ctx, r.cfg.UFWBinary, "allow", key,
					"comment", "Dyatel host="+h.Name)
				r.pruneUFW(ctx, r.cfg.UFWBinary, h.Name, map[string]bool{key: true})
			}
			statuses[h.Name] = st
			continue
		}
		cfg, err := r.wg.RenderGWConfig(h)
		if err != nil {
			st.LastError = err.Error()
			statuses[ifname] = st
			continue
		}
		if cfg == nil { // suspended: teardown iface, forwards pruned as orphan
			if out, err := r.cmd(ctx, tool, "show", ifname); err == nil && out != "" {
				r.stopAWGUnit(ctx, ifname)                        // userspace owner first, tun dies with it
				_, _ = r.cmd(ctx, "ip", "link", "delete", ifname) // teardown suspended
			}
			statuses[ifname] = st
			continue
		}
		seen[ifname] = true
		seenNames[h.Name] = true
		path := filepath.Join(filepath.Dir(r.cfg.WGConfigPath), ifname+".conf")
		if err := writeFileAtomic(path, cfg, 0600); err != nil {
			st.LastError = err.Error()
			statuses[ifname] = st
			continue
		}
		if _, err := r.cmd(ctx, "ip", "link", "show", ifname); err != nil {
			if err := r.bringUp(ctx, ifname, tool, linkType, path, h.Transport); err != nil {
				st.LastError = fmt.Sprintf("bring-up: %v", err)
			}
		} else if _, err := r.cmd(ctx, "bash", "-c",
			fmt.Sprintf("%s syncconf %s <(wg-quick strip %s) && ip link set %s up",
				tool, ifname, path, ifname)); err != nil {
			// syncconf keeps keys/peers without bouncing the tunnel; the
			// explicit link-up covers interfaces whose socket failed to bind
			// at creation (port conflict) and were left DOWN.
			st.LastError = fmt.Sprintf("syncconf: %v", err)
		}
		// Address self-heal: an interface keeps whatever address it was
		// created with, so a network change (v2.3 rebase) leaves the gateway
		// on the old subnet while peers move to the new one - a silent black
		// hole. Converge the interface address to the transport's gateway now.
		r.ensureGatewayAddrs(ctx, ifname, h.Transport)

		// routes: endpoint tunnel IPs reachable via this iface. Both sides
		// need explicit /32 (v4) and /128 (v6) routes: without them replies
		// to a dial-in endpoint leave via the default route and die on the
		// LAN (observed on test: handshake OK both ways, echo replies
		// routed via enp5s0 -> bridge gateway, consumer sees silence).
		_, _ = r.cmd(ctx, "ip", "route", "replace",
			strings.TrimSuffix(h.TunnelIPv4, "/32")+"/32", "dev", ifname)
		_, _ = r.cmd(ctx, "ip", "-6", "route", "replace",
			strings.TrimSuffix(h.TunnelIPv6, "/128")+"/128", "dev", ifname)
		if h.ConsumerTunnelIPv4 != nil {
			_, _ = r.cmd(ctx, "ip", "route", "replace",
				strings.TrimSuffix(*h.ConsumerTunnelIPv4, "/32")+"/32", "dev", ifname)
		}
		if h.ConsumerTunnelIPv6 != nil {
			_, _ = r.cmd(ctx, "ip", "-6", "route", "replace",
				strings.TrimSuffix(*h.ConsumerTunnelIPv6, "/128")+"/128", "dev", ifname)
		}
		st.Endpoints["client"] = Endpoint{PublicKey: h.WGPublicKey}
		if h.ConsumerWGPublicKey != nil {
			st.Endpoints["consumer"] = Endpoint{PublicKey: *h.ConsumerWGPublicKey}
		}
		// UFW + NAT for forwards
		fwds, err := r.db.ForwardsByHost(ctx, h.ID)
		if err == nil {
			r.applyForwards(ctx, ifname, h, fwds)
		}
		statuses[ifname] = st
	}
	r.reconcileXray(ctx, xrayHosts)
	r.pruneOrphans(ctx, seen, seenNames)
	if r.dnsDue() {
		r.reconcileDNS(ctx)
	}
	r.mu.Lock()
	r.last, r.lastAt = statuses, time.Now()
	r.mu.Unlock()
}

func (r *Reconciler) dnsDue() bool {
	if r.dns == nil || !r.dns.Enabled() || r.dnsDB == nil || r.cfg.DNSZone == "" {
		return false
	}
	if r.dnsKick.Swap(false) {
		return true
	}
	return !time.Now().Before(r.nextDNS)
}

// reconcileDNS is the scheduled entry point; it always records the outcome so
// /status can show whether Cloudflare is actually in sync.
func (r *Reconciler) reconcileDNS(ctx context.Context) {
	err := r.syncDNS(ctx)
	now := time.Now().UTC()
	r.dnsMu.Lock()
	r.dnsInfo = DNSStatus{Enabled: true, LastSync: &now}
	if err != nil {
		r.dnsInfo.LastError = err.Error()
	}
	r.dnsMu.Unlock()
	if err != nil {
		// Retry soon, but not on every pass: a Cloudflare outage must not turn
		// the 15s reconcile loop into a request flood.
		r.nextDNS = time.Now().Add(time.Minute)
		return
	}
	interval := time.Duration(r.cfg.DNSSyncSec) * time.Second
	if interval <= 0 {
		interval = 5 * time.Minute
	}
	r.nextDNS = time.Now().Add(interval)
}

func (r *Reconciler) syncDNS(ctx context.Context) error {
	recs, err := r.dnsDB.ActiveDNSRecordsByNode(ctx, r.cfg.Node)
	if err != nil {
		return fmt.Errorf("load dns records: %w", err)
	}
	// Explicit public IPs only: resolving the API endpoint host would publish
	// another node's address (api.<domain> points at one specific machine).
	ipv4 := strings.TrimSpace(r.cfg.PublicIPv4)
	ipv6 := strings.TrimSpace(r.cfg.PublicIPv6)
	want := make(map[string]bool, len(recs))
	for _, rec := range recs {
		want[strings.ToLower(rec.Name)] = true
	}
	prefix := fmt.Sprintf("dyatel node=%s ", r.cfg.Node)
	if ipv4 == "" && ipv6 == "" {
		if len(recs) > 0 {
			return fmt.Errorf("dns: DYATEL_PUBLIC_IPV4/DYATEL_PUBLIC_IPV6 are not configured")
		}
		// Nothing desired but stale records may still exist (hosts deleted or
		// suspended): pruning does not need an address.
		if err := r.dns.PruneOrphans(ctx, r.cfg.DNSZone, prefix, want); err != nil {
			return fmt.Errorf("dns prune: %w", err)
		}
		return nil
	}
	var firstErr error
	for _, rec := range recs {
		fqdn := strings.ToLower(rec.Name)
		// The comment is how pruning recognises its own records later: a host
		// record names the host, a forward record names the forward. Deref
		// explicitly so a nil pointer prints as a value, not as 0x…
		owner := fmt.Sprintf("host=%v", derefUUID(rec.HostID))
		if rec.HostID == nil {
			owner = fmt.Sprintf("fwd=%v", derefUUID(rec.ForwardID))
		}
		comment := fmt.Sprintf("dyatel node=%s %s", r.cfg.Node, owner)
		cfID, err := r.dns.UpsertForwardRecord(ctx, r.cfg.DNSZone, fqdn, ipv4, ipv6, comment)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("dns upsert %s: %w", fqdn, err)
			}
			continue
		}
		if cfID != "" && (rec.CloudflareID == nil || *rec.CloudflareID != cfID) {
			if err := r.dnsDB.SetDNSCloudflareID(ctx, rec.ID, cfID); err != nil && firstErr == nil {
				firstErr = fmt.Errorf("save cloudflare id for %s: %w", fqdn, err)
			}
		}
	}
	if err := r.dns.PruneOrphans(ctx, r.cfg.DNSZone, prefix, want); err != nil {
		if firstErr == nil {
			firstErr = fmt.Errorf("dns prune: %w", err)
		}
	}
	return firstErr
}

// reconcileXray renders the aggregated berg-side xray config (all active
// xray-vless hosts of this node, one inbound each) and keeps the
// xray@dyatel systemd instance in sync: atomic write on change, restart
// only then (no config bounce on unchanged passes), stop when the last
// host goes away. Empty host set renders a valid empty config, so the
// file always exists and `xray -test` can verify it.
func (r *Reconciler) reconcileXray(ctx context.Context, hosts []store.Host) {
	cfg, err := r.xr.RenderServerConfigMulti(hosts)
	if err != nil {
		r.lastErr(fmt.Errorf("render xray config: %w", err))
		return
	}
	if old, err := os.ReadFile(r.cfg.XrayConfigPath); err != nil || !bytes.Equal(old, cfg) {
		if err := writeFileAtomic(r.cfg.XrayConfigPath, cfg, 0600); err != nil {
			r.lastErr(fmt.Errorf("write xray config: %w", err))
			return
		}
		if out, err := r.cmd(ctx, "systemctl", "restart", r.cfg.XrayServiceName); err != nil {
			r.lastErr(fmt.Errorf("restart %s: %v %s", r.cfg.XrayServiceName, err, out))
			return
		}
	}
	if len(hosts) == 0 {
		// no vless listeners left: a running unit would idle on an empty
		// config — stop it (disabled stays owned by ansible).
		if out, err := r.cmd(ctx, "systemctl", "is-active", r.cfg.XrayServiceName); err == nil &&
			strings.TrimSpace(out) == "active" {
			_, _ = r.cmd(ctx, "systemctl", "stop", r.cfg.XrayServiceName)
		}
		return
	}
	// hosts exist: make sure the unit is up even after node reboot or a
	// manual stop (enabled by ansible, started here for idempotence).
	if out, err := r.cmd(ctx, "systemctl", "is-active", r.cfg.XrayServiceName); err != nil ||
		strings.TrimSpace(out) != "active" {
		if out, err := r.cmd(ctx, "systemctl", "start", r.cfg.XrayServiceName); err != nil {
			r.lastErr(fmt.Errorf("start %s: %v %s", r.cfg.XrayServiceName, err, out))
		}
	}
}

// pruneOrphans removes interfaces, rendered configs, NAT chains (v4 + v6), and
// UFW rules of hosts that no longer exist (or are suspended): iptables/ip6tables
// -S lists every DYATEL-<ifname> chain, ufw status lists every "Dyatel host=<name>"
// rule comment.
func (r *Reconciler) pruneOrphans(ctx context.Context, seen map[string]bool, seenNames map[string]bool) {
	// orphan wgd-*/awd-* interfaces (host deleted): bring the list down.
	// amneziawg registers its own link kind when the kernel module is present,
	// and falls back to userspace amneziawg-go owning a tun (type tun + transient
	// systemd unit dyatel-awg-<iface>) on kernels without amneziawg-dkms.
	for _, typ := range []struct {
		link, prefix string
		userspace    bool
	}{
		{"wireguard", "wgd-", false},
		{"amneziawg", "awd-", false},
		{"tun", "awd-", true},
	} {
		out, err := r.cmd(ctx, "ip", "-o", "link", "show", "type", typ.link)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(out, "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 || !strings.HasPrefix(fields[1], typ.prefix) {
				continue
			}
			iface, _, _ := strings.Cut(strings.TrimSuffix(fields[1], ":"), "@")
			if !seen[iface] {
				if typ.userspace {
					r.stopAWGUnit(ctx, iface)
				}
				_, _ = r.cmd(ctx, "ip", "link", "delete", iface)
			}
		}
	}
	// drop stale rendered daemon configs so degraded-mode ensureFromDisk cannot
	// resurrect deleted or suspended hosts after a reboot during a DB outage.
	if r.cfg.WGConfigPath != "" {
		dir := filepath.Dir(r.cfg.WGConfigPath)
		if entries, err := os.ReadDir(dir); err == nil {
			for _, e := range entries {
				name := e.Name()
				if e.IsDir() || !strings.HasSuffix(name, ".conf") {
					continue
				}
				ifname := strings.TrimSuffix(name, ".conf")
				if _, ok := transportFromIfname(ifname); !ok || seen[ifname] {
					continue
				}
				_ = os.Remove(filepath.Join(dir, name))
			}
		}
	}
	for _, fam := range []struct {
		bin, suffix string
	}{
		{"iptables", ""},
		{"ip6tables", "6"},
	} {
		out, err := r.cmd(ctx, fam.bin, "-t", "nat", "-S")
		if err != nil {
			continue
		}
		for _, line := range strings.Split(out, "\n") {
			if !strings.HasPrefix(line, "-N DYATEL-") {
				continue
			}
			chain := strings.TrimPrefix(line, "-N ")
			base := strings.TrimPrefix(chain, "DYATEL-")
			if fam.suffix != "" {
				base = strings.TrimSuffix(base, fam.suffix)
			}
			iface := strings.TrimSuffix(base, "-po")
			if seen[iface] {
				continue
			}
			for { // drop jumps from both nat hooks, then the chain
				gone := true
				for _, h := range []string{"PREROUTING", "POSTROUTING"} {
					if _, err := r.cmd(ctx, fam.bin, "-t", "nat", "-D", h, "-j", chain); err == nil {
						gone = false
					}
				}
				if gone {
					break
				}
			}
			_, _ = r.cmd(ctx, fam.bin, "-t", "nat", "-F", chain)
			_, _ = r.cmd(ctx, fam.bin, "-t", "nat", "-X", chain)
		}
	}
	if out, err := r.cmd(ctx, r.cfg.UFWBinary, "status"); err == nil {
		for _, line := range strings.Split(out, "\n") {
			const mark = "# Dyatel host="
			i := strings.Index(line, mark)
			if i < 0 {
				continue
			}
			fields := strings.Fields(line[:i])
			if len(fields) == 0 || seenNames[strings.TrimSpace(line[i+len(mark):])] {
				continue
			}
			_, _ = r.cmd(ctx, r.cfg.UFWBinary, "--force", "delete", "allow", fields[0])
		}
	}
}

// bringUp creates a transport interface for the first time. Kernel path is
// in-kernel syncconf; without the amneziawg kernel module (Debian 13 ships
// none) awd-* falls back to userspace amneziawg-go owning a tun_iface, mirroring
// the vendored awg-quick fallback. Userspace needs no addresses — utun is
// point-to-point and the interface lives only as long as the unit.
func (r *Reconciler) bringUp(ctx context.Context, ifname, tool, linkType, path, transport string) error {
	if linkType == "wireguard" {
		_, err := r.cmd(ctx, "bash", "-c",
			fmt.Sprintf("ip link add %s type wireguard && %s setconf %s <(wg-quick strip %s) && ip addr add %s/32 dev %s && ip addr add %s/128 dev %s && ip link set %s up",
				ifname, tool, ifname, path, r.cfg.GatewayIP(transport), ifname, r.cfg.GatewayIPv6(transport), ifname, ifname))
		return err
	}
	// amneziawg: kernel module first, userspace fallback (awg-quick pattern)
	if _, err := r.cmd(ctx, "ip", "link", "add", ifname, "type", "amneziawg"); err == nil {
		_, err := r.cmd(ctx, "bash", "-c",
			fmt.Sprintf("%s setconf %s <(wg-quick strip %s) && ip addr add %s/32 dev %s && ip addr add %s/128 dev %s && ip link set %s up",
				tool, ifname, path, r.cfg.GatewayIP(transport), ifname, r.cfg.GatewayIPv6(transport), ifname, ifname))
		return err
	}
	// No kernel module: transient unit starts userspace amneziawg-go owning
	// the tun (vendored awg-quick pattern: binary takes the tun name as argv).
	// amneziawg-go daemonizes (forks into the background), so the unit's
	// main process exits immediately: Type=forking tells systemd to adopt
	// the forked child as the main PID. Without it the unit deactivates on
	// parent exit and KillMode=control-group kills the daemon, losing the
	// tun. Supervision comes from the reconcile pass instead: if the daemon
	// dies, its tun disappears and the next pass re-runs this unit.
	if out, err := r.cmd(ctx, "systemctl", "is-active", awgUnitName(ifname)); err != nil || strings.TrimSpace(out) != "active" {
		// Clear any previously failed transient unit with the same name so
		// systemd-run can recreate it cleanly.
		_, _ = r.cmd(ctx, "systemctl", "reset-failed", awgUnitName(ifname))
		if _, err := r.cmd(ctx, "systemd-run", "--unit", awgUnitName(ifname),
			"--property", "Type=forking",
			"/usr/local/bin/amneziawg-go", ifname); err != nil {
			return fmt.Errorf("userspace fallback: %w", err)
		}
	}
	// wait for the tun to appear so syncconf/addr on it can't race the daemon
	for i := 0; i < 50; i++ {
		if _, err := r.cmd(ctx, "ip", "link", "show", ifname); err == nil {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	_, err := r.cmd(ctx, "bash", "-c",
		fmt.Sprintf("%s syncconf %s <(wg-quick strip %s) && ip addr add %s/32 dev %s && ip addr add %s/128 dev %s && ip link set %s up",
			tool, ifname, path, r.cfg.GatewayIP(transport), ifname, r.cfg.GatewayIPv6(transport), ifname, ifname))
	return err
}

// stopAWGUnit stops the transient userspace unit if it is running this iface.
func (r *Reconciler) stopAWGUnit(ctx context.Context, ifname string) {
	unit := awgUnitName(ifname)
	_, _ = r.cmd(ctx, "systemctl", "stop", unit)
	_, _ = r.cmd(ctx, "systemctl", "reset-failed", unit)
}

func awgUnitName(ifname string) string { return "dyatel-awg-" + ifname }

func (r *Reconciler) Status(ctx context.Context) map[string]any {
	hosts, err := r.st.HostsByNode(ctx, r.cfg.Node)
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	out := map[string]any{}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, h := range hosts {
		ifname := wireguard.InterfaceName(h)
		st := r.last[ifname]
		// live handshake data from wg/awg show
		if st.State == "active" {
			if show, err := r.cmd(ctx, wireguard.ToolName(h.Transport), "show", ifname, "dump"); err == nil {
				parseDump(show, st.Endpoints)
			}
		}
		out[h.ID.String()] = st
	}
	if e, ok := r.last["_error"]; ok {
		out["_error"] = e
	}
	out["_checked_at"] = r.lastAt
	out["_dns"] = r.dnsStatus()
	return out
}

func (r *Reconciler) dnsStatus() DNSStatus {
	r.dnsMu.Lock()
	defer r.dnsMu.Unlock()
	st := r.dnsInfo
	st.Enabled = r.dns != nil && r.dns.Enabled()
	return st
}

// applyForwards allows the public port in UFW and installs NAT to the proxer tunnel IP.
func (r *Reconciler) applyForwards(ctx context.Context, ifname string, h store.Host, fwds []store.Forward) {
	tv := strings.TrimSuffix(h.TunnelIPv4, "/32")
	natChain := "DYATEL-" + ifname
	// src-NAT chain hangs off POSTROUTING (see the MASQUERADE rule below).
	poChain := "DYATEL-" + ifname + "-po"

	// UFW first. `ufw allow` costs a quarter of a second per call and there are
	// one-per-forward of them, so running them between the chain flush and the
	// rule re-added left the DNAT chain empty for ~1.7s every 15s tick — a
	// measured 20% of new connections refused. The slow, firewall-only part is
	// now done while the data path is untouched.
	want := map[string]bool{} // "port/proto" keys this host must expose
	// Transport listen port is runtime state, so the core — not Ansible —
	// owns its firewall opening (same want/prune cycle as forwards).
	if h.Transport == "wireguard" || h.Transport == "amneziawg" {
		key := fmt.Sprintf("%d/udp", h.ListenPort)
		want[key] = true
		_, _ = r.cmd(ctx, r.cfg.UFWBinary, "allow", key,
			"comment", "Dyatel host="+h.Name)
	}
	for _, f := range fwds {
		key := fmt.Sprintf("%d/%s", f.PublicPort, f.Proto)
		want[key] = true
		// `ufw allow` skips existing rules: safe to re-add every pass.
		// no shell => no quoting; ufw rejects comment args
		// containing literal quotes ("Invalid syntax")
		_, _ = r.cmd(ctx, r.cfg.UFWBinary, "allow", key,
			"comment", "Dyatel host="+h.Name)
	}
	// drop stale ufw rules this host no longer wants (deleted forwards)
	r.pruneUFW(ctx, r.cfg.UFWBinary, h.Name, want)

	// src-NAT: forwarded packets keep the client's internet source IP after
	// DNAT, which the host's wg cryptokey routing (AllowedIPs = gw /32 only)
	// silently drops. MASQUERADE rewrites them to the gw tunnel IP; un-NAT on
	// the way back rides conntrack. Match on the post-DNAT destination (-d): in
	// POSTROUTING the conntrack original direction still carries the public IP
	// (DNAT ran in PREROUTING), so --ctorigdst never matches, and --ctstatus
	// DNAT is rejected by iptables-nft 1.8.9 ("Bad ctstatus").
	natWanted := make([]natRule, 0, len(fwds)*2)
	for _, f := range fwds {
		for _, addr := range ingressAddrs(r.cfg.IngressIPv4()) {
			natWanted = append(natWanted, natRule{
				addr: addr, proto: f.Proto, dport: fmt.Sprint(f.PublicPort),
				dest: fmt.Sprintf("%s:%d", tv, f.TargetPort),
			})
		}
	}
	r.syncNATChain(ctx, "iptables", ifname, natChain, poChain, tv+"/32", natWanted)
	r.syncNATJumps(ctx, "iptables", natChain, poChain)

	// IPv6 ingress: a v6 player cannot be DNATed into a v4 tunnel address, so
	// the same forward exists as a parallel v6 rule against the host's inner
	// v6 address. Both families ride the same dual-stack tunnel; NAT stays
	// inside its own family (v6 DNAT + v6 MASQUERADE), no NAT64 involved.
	if tv6 := strings.TrimSuffix(h.TunnelIPv6, "/128"); tv6 != "" {
		natWanted6 := make([]natRule, 0, len(fwds)*2)
		for _, f := range fwds {
			for _, addr := range ingressAddrs(r.cfg.IngressIPv6()) {
				natWanted6 = append(natWanted6, natRule{
					addr: addr, proto: f.Proto, dport: fmt.Sprint(f.PublicPort),
					dest: fmt.Sprintf("[%s]:%d", tv6, f.TargetPort),
				})
			}
		}
		r.syncNATChain(ctx, "ip6tables", ifname, natChain+"6", poChain+"6", tv6+"/128", natWanted6)
		r.syncNATJumps(ctx, "ip6tables", natChain+"6", poChain+"6")
	}
}

// natRule is one DNAT entry reduced to the fields that decide where a packet
// goes. Comparing these instead of raw iptables text keeps the equality check
// independent of how iptables-nft spells its options. addr is the ingress
// address the rule is bound to; an empty addr means "any destination", the
// legacy behaviour of deployments that configure no ingress address.
type natRule struct {
	addr  string
	proto string
	dport string
	dest  string
}

// ingressAddrs normalises a configured ingress list for rule emission. An
// empty list yields one entry with an empty addr, which keeps the DNAT rule
// destination-agnostic exactly as it was before ingress binding existed.
func ingressAddrs(list []string) []string {
	if len(list) == 0 {
		return []string{""}
	}
	return list
}

// normAddr compares addresses the way iptables prints them back: `-d 1.2.3.4`
// is stored and listed as `1.2.3.4/32`, and v6 as `<addr>/128`, so the suffix
// and any spelling difference must not be read as a chain mismatch.
func normAddr(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	host := s
	for _, suffix := range []string{"/32", "/128"} {
		if strings.HasSuffix(host, suffix) {
			host = strings.TrimSuffix(host, suffix)
			break
		}
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	return s
}

// syncNATChain converges the DNAT chain and its source-NAT companion.
//
// Both are rewritten only on a real difference. The previous pass flushed the
// DNAT chain at the top and refilled it after the (slow) ufw calls, so for
// ~1.7s of every 15s tick the chain was empty: measured 20% of new
// connections refused on production. A steady state now costs no writes at
// all, and a genuine change rewrites in one tight loop.
func (r *Reconciler) syncNATChain(ctx context.Context, bin, ifname, natChain, poChain, poDest string, natWanted []natRule) {
	if !r.masqPresent(ctx, bin, poChain, ifname, poDest) {
		_, _ = r.cmd(ctx, bin, "-t", "nat", "-N", poChain)
		_, _ = r.cmd(ctx, bin, "-t", "nat", "-F", poChain)
		// The -d match is load-bearing: see the src-NAT note in applyForwards.
		_, _ = r.cmd(ctx, bin, "-t", "nat", "-A", poChain,
			"-o", ifname, "-d", poDest, "-j", "MASQUERADE")
	}
	if r.dnatMatches(ctx, bin, natChain, natWanted) {
		return
	}
	_, _ = r.cmd(ctx, bin, "-t", "nat", "-N", natChain)
	_, _ = r.cmd(ctx, bin, "-t", "nat", "-F", natChain)
	for _, rule := range natWanted {
		args := []string{"-t", "nat", "-A", natChain}
		if rule.addr != "" {
			args = append(args, "-d", rule.addr)
		}
		args = append(args, "-p", rule.proto, "--dport", rule.dport,
			"-j", "DNAT", "--to-destination", rule.dest)
		_, _ = r.cmd(ctx, bin, args...)
	}
}

// masqPresent reports whether the chain already holds its single MASQUERADE
// rule for this interface. Any other content is treated as stale.
func (r *Reconciler) masqPresent(ctx context.Context, bin, chain, ifname, dest string) bool {
	out, err := r.cmd(ctx, bin, "-t", "nat", "-S", chain)
	if err != nil {
		return false
	}
	want := "-A " + chain + " -o " + ifname + " -d " + dest + " -j MASQUERADE"
	n := 0
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "-A ") {
			n++
			if line != want {
				return false
			}
		}
	}
	return n == 1
}

// dnatMatches reports whether the live chain already carries exactly the
// wanted DNAT rules. An unreadable or unexpected chain counts as a mismatch,
// so a hand-made stray rule is replaced rather than preserved.
func (r *Reconciler) dnatMatches(ctx context.Context, bin, chain string, want []natRule) bool {
	out, err := r.cmd(ctx, bin, "-t", "nat", "-S", chain)
	if err != nil {
		return false
	}
	got := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "-A "+chain+" ") {
			continue
		}
		fields := strings.Fields(line)
		var addr, proto, dport, dest string
		for i := 0; i+1 < len(fields); i++ {
			switch fields[i] {
			case "-d":
				addr = normAddr(fields[i+1])
			case "-p":
				proto = fields[i+1]
			case "--dport":
				dport = fields[i+1]
			case "--to-destination":
				dest = fields[i+1]
			}
		}
		if proto == "" || dport == "" || dest == "" {
			return false
		}
		got[natKey(addr, proto, dport)] = dest
	}
	if len(got) != len(want) {
		return false
	}
	for _, w := range want {
		if got[natKey(normAddr(w.addr), w.proto, w.dport)] != w.dest {
			return false
		}
	}
	return true
}

// natKey identifies one DNAT rule by ingress address, protocol and port: with
// ingress binding two rules share protocol and port and differ only by address.
func natKey(addr, proto, dport string) string {
	return addr + "|" + proto + "/" + dport
}

// syncNATJumps guarantees exactly one jump from the built-in hook into each
// chain. `iptables -C` reports via exit status only (stdout is empty), so err —
// not output — is the signal.
func (r *Reconciler) syncNATJumps(ctx context.Context, bin, natChain, poChain string) {
	for _, c := range []string{natChain, poChain} {
		hook := "PREROUTING"
		if c == poChain {
			hook = "POSTROUTING"
		}
		for {
			if _, err := r.cmd(ctx, bin, "-t", "nat", "-C", hook, "-j", c); err != nil {
				break // no (more) jumps
			}
			if _, err := r.cmd(ctx, bin, "-t", "nat", "-D", hook, "-j", c); err != nil {
				break
			}
		}
		if _, err := r.cmd(ctx, bin, "-t", "nat", "-C", hook, "-j", c); err != nil {
			_, _ = r.cmd(ctx, bin, "-t", "nat", "-I", hook, "-j", c)
		}
	}
}

// pruneUFW drops rules commented for this host that are no longer wanted
// (deleted forwards, changed listen port). ufw status lists every rule
// with its comment, so want is a plain port/proto key set.
func (r *Reconciler) pruneUFW(ctx context.Context, ufw, name string, want map[string]bool) {
	out, _ := r.cmd(ctx, ufw, "status")
	for _, line := range strings.Split(out, "\n") {
		if !strings.Contains(line, "# Dyatel host="+name+"") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 || want[fields[0]] {
			continue
		}
		_, _ = r.cmd(ctx, ufw, "--force", "delete", "allow", fields[0])
	}
}

func (r *Reconciler) gwV6() string {
	if _, cidr, err := parseCIDR(r.cfg.NetV6("wireguard")); err == nil {
		ip := make(net.IP, len(cidr.IP))
		copy(ip, cidr.IP)
		ip[len(ip)-1] = 1
		return ip.String()
	}
	return "fd00:36::1"
}

func (r *Reconciler) lastErr(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.last["_error"]
	_ = s
	r.last["_error"] = HostStatus{LastError: err.Error()}
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func run(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var out strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return strings.TrimSpace(out.String()), err
}

// parseDump fills live endpoint info from `wg show <if> dump` (tab format).
// Peer lines contain 8 tab-separated fields:
// public-key, preshared-key, endpoint, allowed-ips, latest-handshake,
// transfer-rx, transfer-tx, persistent-keepalive.
func parseDump(dump string, eps map[string]Endpoint) {
	for _, line := range strings.Split(dump, "\n") {
		f := strings.Split(line, "\t")
		if len(f) < 7 {
			continue
		}
		for who, ep := range eps {
			if ep.PublicKey != f[0] {
				continue
			}
			ep.Endpoint = f[2]
			ep.LastHandshake = f[4]
			ep.TransferRx = atoi(f[5])
			ep.TransferTx = atoi(f[6])
			eps[who] = ep
		}
	}
}

func atoi(s string) int64 {
	var n int64
	fmt.Sscanf(s, "%d", &n)
	return n
}

// derefUUID prints a nullable id in a Cloudflare comment without the pointer
// form, so the comment stays readable and stable across runs.
func derefUUID(u *uuid.UUID) string {
	if u == nil {
		return "-"
	}
	return u.String()
}

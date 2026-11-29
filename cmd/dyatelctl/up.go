package main

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"nadamu/dyatel/internal/client"
	"nadamu/dyatel/internal/tunnel"

	"github.com/spf13/cobra"
)

// apiPollTimeout bounds one steady-state API call. Startup is stricter: a
// short probe decides between the control plane and the local cache, so a
// reboot with a dead server does not sit waiting.
const apiPollTimeout = 10 * time.Second

// up runs the tunnel on the machine that has to be reached (the client side
// behind NAT, or an invited consumer). Everything happens in user space: no
// root, no /dev/net/tun, no wg-quick and no firewall edits on this host.
var upCmd = &cobra.Command{
	Use:   "up HOSTID",
	Short: "Run the tunnel in user space (no root, no wg-quick)",
	Long: "up brings the WireGuard/AmneziaWG tunnel up entirely in this process:\n" +
		"an embedded userspace device owns its own TCP/IP stack, so the host needs\n" +
		"no root, no TUN device and no firewall changes. Forwards published on the\n" +
		"host are bridged from the tunnel address to a local service.\n\n" +
		"--side says which end of the host you are. A client (the default) serves\n" +
		"the forwarded ports from 127.0.0.1 (--target-host); a consumer publishes\n" +
		"the same ports on its own machine and dials them across the tunnel to\n" +
		"the client, which is the only address its config routes.\n\n" +
		"Managed mode pulls the rendered config and the forwards, caches both on\n" +
		"disk and re-syncs them on a timer. The control plane is a convenience:\n" +
		"when it is unreachable, `up` starts from the cache, keeps forwarding and\n" +
		"reconnects on its own. Offline mode (--config) consumes a wg-quick file\n" +
		"plus embedded `# dyatel-forward:` directives (or --forward specs), which\n" +
		"keeps the Tier-0 path usable without any daemon at all.",
	// Offline mode needs no host: the config file carries everything.
	Args: cobra.MaximumNArgs(1),
	RunE: runUp,
}

func runUp(cmd *cobra.Command, args []string) error {
	keyFile, _ := cmd.Flags().GetString("key")
	cfgFile, _ := cmd.Flags().GetString("config")
	targetHost, _ := cmd.Flags().GetString("target-host")
	poll, _ := cmd.Flags().GetDuration("poll")
	endpoint, _ := cmd.Flags().GetString("endpoint")
	specs, _ := cmd.Flags().GetStringSlice("forward")
	startupTimeout, _ := cmd.Flags().GetDuration("startup-timeout")

	// Private key material stays read-only and local; the daemon never has it.
	priv := ""
	if keyFile != "" {
		b, err := os.ReadFile(keyFile)
		if err != nil {
			return fmt.Errorf("read key: %w", err)
		}
		priv = strings.TrimSpace(string(b))
	}

	logf := func(format string, a ...any) {
		fmt.Fprintf(cmd.ErrOrStderr(), "dyatelctl up: "+format+"\n", a...)
	}

	var (
		cfg      *tunnel.Config
		raw      []byte
		runner   *tunnel.Runner
		managed  bool
		hostID   string
		hostName string
		side     string
		apiURL   string
		api      *client.Client
		want     []tunnel.Forward
		bridgeTo string
	)
	var err error

	if cfgFile != "" {
		// Tier 0: everything comes from the file, no API at all.
		raw, err = os.ReadFile(cfgFile)
		if err != nil {
			return fmt.Errorf("read config: %w", err)
		}
		var embedded []tunnel.Forward
		cfg, embedded, err = tunnel.ParseWGQuickWithForwards(raw, priv)
		if err != nil {
			return err
		}
		if want, err = mergeForwards(embedded, specs); err != nil {
			return err
		}
	} else {
		if len(args) != 1 {
			return fmt.Errorf("managed mode needs HOSTID (or pass --config for offline mode)")
		}
		managed = true
		side, err = resolveSide(cmd)
		if err != nil {
			return err
		}
		c, err := clientFrom(cmd)
		if err != nil {
			return err
		}
		apiURL = envOr(cmd, "api", "DYATEL_API", "http://127.0.0.1:8100")

		// A short probe decides cache vs API; the steady-state client below
		// tolerates a slower link.
		boot := c.WithTimeout(startupTimeout)
		hostID, hostName, err = resolveHostRef(boot, args[0])
		if err != nil {
			return err
		}
		if hostName == "" {
			hostName = args[0]
		}

		// Reuse the cached material before overwriting it: a healthy start
		// must not clobber the forward set with an empty list while the first
		// forward poll is still in flight.
		var cached *clientState
		if st, cerr := loadState(hostID); cerr == nil {
			cached = st
			want = st.Forwards
			if st.HostName != "" {
				hostName = st.HostName
			}
		}

		raw, err = boot.Config(hostID, side)
		degraded := false
		if err != nil {
			if cached == nil {
				return fmt.Errorf("fetch config: %w (and no usable local cache)", err)
			}
			cachedRaw, cerr := loadConfigCache(hostID)
			if cerr != nil {
				return fmt.Errorf("fetch config: %w (and no usable local cache: %v)", err, cerr)
			}
			raw = cachedRaw
			degraded = true
			logf("degraded: control plane unreachable (%s); starting from cache last synced %s",
				compactErr(err), cached.LastSyncAt.Format(time.RFC3339))
		}

		cfg, _, err = tunnel.ParseWGQuickWithForwards(raw, priv)
		if err != nil {
			return err
		}
		if err := cfg.OverrideEndpoint(endpoint); err != nil {
			return err
		}
		if side == sideConsumer {
			if bridgeTo, err = consumerPeer(cfg); err != nil {
				return err
			}
		}

		if !degraded {
			// Prime the cache on every healthy start: the next boot may meet
			// a dead control plane.
			if err := saveConfigCache(hostID, raw); err != nil {
				logf("cache config: %v", err)
			}
			if err := saveState(&clientState{
				HostID: hostID, HostName: hostName, Side: side, API: apiURL,
				ConfigSHA256: configSHA(raw), Forwards: want, LastSyncAt: time.Now().UTC(),
			}); err != nil {
				logf("cache state: %v", err)
			}
		}
		api = c.WithTimeout(apiPollTimeout)
	}

	if !managed {
		if err := cfg.OverrideEndpoint(endpoint); err != nil {
			return err
		}
	}

	runner, err = tunnel.Start(cfg, targetHost, func(f string, a ...any) {
		fmt.Fprintf(cmd.ErrOrStderr(), "dyatelctl up: "+f+"\n", a...)
	})
	if err != nil {
		return err
	}
	// Captured through a closure: a config change may swap the runner.
	defer func() { runner.Close() }()
	logf("tunnel up, proxer %s, address %s", runner.Endpoint(), strings.Join(cfg.Addresses, ", "))

	// Signals arrive as context cancellation; a test may also cancel through
	// the command context, which keeps `up` embeddable and scriptable.
	sigCtx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx := sigCtx

	applyForwards := func(current []tunnel.Forward) {
		if bridgeTo != "" {
			// Consumer: publish the forwarded ports locally and dial them
			// across the tunnel instead of serving them from this machine.
			for _, f := range current {
				if f.Proto != "tcp" {
					logf("skipping %s: consumer bridge is TCP only", f)
					continue
				}
				if err := runner.BridgeLocal(ctx, f.TargetPort, bridgeTo); err != nil {
					logf("bridge %s: %v", f, err)
				}
			}
			logf("bridged %v -> %s", runner.Bridges(), bridgeTo)
			return
		}
		if err := runner.SyncForwards(ctx, current); err != nil {
			logf("forward error: %v", err)
		}
	}

	cachedHash := ""
	if managed {
		// The config we just started from is the baseline for change
		// detection; a degraded start already matches the cache.
		cachedHash = configSHA(raw)
	}

	refresh := func() {
		// The rendered config is polled together with the forwards: endpoint,
		// keepalive, PSK or AWG knobs changed in the panel must reach a running
		// tunnel without a service restart.
		raw, err := api.Config(hostID, side)
		if err != nil {
			logf("config sync failed (keeping current tunnel): %s", compactErr(err))
		} else if h := configSHA(raw); h != cachedHash {
			next, _, perr := tunnel.ParseWGQuickWithForwards(raw, priv)
			if perr != nil {
				logf("refusing rendered config: %s", compactErr(perr))
			} else if perr := next.OverrideEndpoint(endpoint); perr != nil {
				logf("refusing rendered config: %s", compactErr(perr))
			} else {
				nextBridge := bridgeTo
				if side == sideConsumer {
					nextBridge, perr = consumerPeer(next)
				}
				if perr != nil {
					logf("refusing rendered config: %s", compactErr(perr))
				} else {
					switch aerr := runner.ApplyConfig(next); {
					case aerr == nil:
						cfg = next
						bridgeTo = nextBridge
						cachedHash = h
						if err := saveConfigCache(hostID, raw); err != nil {
							logf("cache config: %v", err)
						}
						logf("config applied in place (endpoint %s)", next.Endpoint)
					case errors.Is(aerr, tunnel.ErrNeedsRestart):
						nr, serr := tunnel.Start(next, targetHost, logf)
						if serr != nil {
							logf("address change failed, keeping current tunnel: %s", compactErr(serr))
							break
						}
						old := runner
						runner = nr
						cfg = next
						bridgeTo = nextBridge
						cachedHash = h
						old.Close()
						if err := saveConfigCache(hostID, raw); err != nil {
							logf("cache config: %v", err)
						}
						logf("tunnel restarted for address %s", strings.Join(next.Addresses, ", "))
					default:
						logf("config apply failed (keeping current tunnel): %s", compactErr(aerr))
					}
				}
			}
		}

		fs, err := api.ListForwards(hostID)
		if err != nil {
			logf("forward sync failed (keeping current set): %s", compactErr(err))
			return
		}
		nextWant := make([]tunnel.Forward, 0, len(fs))
		for _, f := range fs {
			nextWant = append(nextWant, tunnel.Forward{Proto: f.Proto, TargetPort: f.TargetPort})
		}
		want = nextWant
		if err := saveState(&clientState{
			HostID: hostID, HostName: hostName, Side: side, API: apiURL,
			ConfigSHA256: cachedHash, Forwards: want, LastSyncAt: time.Now().UTC(),
		}); err != nil {
			logf("cache state: %v", err)
		}
	}

	// Serve the cached set before touching the network: a degraded boot must
	// forward immediately, not after a ten-second timeout.
	applyForwards(want)
	if managed {
		refresh()
		applyForwards(want)
	}

	tick := time.NewTicker(poll)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			logf("shutting down")
			return nil
		case <-tick.C:
			if managed {
				refresh()
			}
			applyForwards(want)
		}
	}
}

// compactErr keeps one journal line readable when the daemon answers with an
// HTML error page (nginx 502, for example): whitespace collapses and the
// message truncates. The full body still reaches direct CLI errors.
func compactErr(err error) string {
	if err == nil {
		return ""
	}
	s := strings.Join(strings.Fields(err.Error()), " ")
	const limit = 160
	if len(s) > limit {
		s = s[:limit-3] + "..."
	}
	return s
}

// mergeForwards combines the config's embedded directives with explicit
// --forward flags, preserving order and dropping duplicates.
func mergeForwards(embedded []tunnel.Forward, specs []string) ([]tunnel.Forward, error) {
	out := make([]tunnel.Forward, 0, len(embedded)+len(specs))
	seen := map[tunnel.Forward]bool{}
	for _, f := range embedded {
		if !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	for _, s := range specs {
		f, err := tunnel.ParseForward(s)
		if err != nil {
			return nil, err
		}
		if !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	return out, nil
}

func init() {
	upCmd.Flags().String("key", "", "file with the wg private key (BYOK; never sent to the daemon)")
	upCmd.Flags().String("config", "", "offline mode: wg-quick config file instead of the daemon API")
	upCmd.Flags().StringSlice("forward", nil, "offline mode: extra forwards as PORT[/tcp|/udp] (repeatable)")
	upCmd.Flags().String("target-host", "127.0.0.1", "local host the tunnel traffic is delivered to")
	upCmd.Flags().Duration("poll", 15*time.Second, "how often the config and forwards are re-synced from the daemon")
	upCmd.Flags().Duration("startup-timeout", 3*time.Second, "how long the first API probe may take before falling back to the local cache")
	upCmd.Flags().String("endpoint", "", "override the proxer address rendered in the config (host:port)")
	upCmd.Flags().String("side", "client", "which side of the host this machine is: client (serve the forwarded ports) or consumer (dial them)")
	rootCmd.AddCommand(upCmd)
}

// The two sides of a host are both served by `dyatelctl up`, but they are
// mirror images: a client receives DNATed traffic on its tunnel address, a
// consumer has to dial the client's address. Guessing wrong serves nothing, so
// the side is explicit.
const (
	sideClient   = "client"
	sideConsumer = "consumer"
)

func resolveSide(cmd *cobra.Command) (string, error) {
	side, _ := cmd.Flags().GetString("side")
	return validateSide(side)
}

func validateSide(side string) (string, error) {
	switch side {
	case sideClient, sideConsumer:
		return side, nil
	}
	return "", fmt.Errorf("--side must be client or consumer")
}

// consumerPeer is the address a consumer dials: its peer block routes exactly
// this one address into the tunnel, and it is the client the consumer visits.
func consumerPeer(cfg *tunnel.Config) (string, error) {
	var v4, v6 string
	for _, a := range cfg.AllowedIPs {
		if strings.Contains(a, ":") {
			v6 = a
		} else {
			v4 = a
		}
	}
	pick := v4
	if pick == "" {
		pick = v6
	}
	if pick == "" {
		return "", fmt.Errorf("consumer config has no AllowedIPs: refusing to guess what to dial")
	}
	// Strip the prefix length whatever it is: /128 is just as common as /32
	// here, and net.JoinHostPort must not receive a CIDR.
	host, _, _ := strings.Cut(pick, "/")
	pick = host
	return pick, nil
}

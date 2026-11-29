package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"nadamu/dyatel/internal/tunnel"

	"github.com/spf13/cobra"
)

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
		"Managed mode pulls the rendered config, the forwards and re-syncs them on\n" +
		"a timer. Offline mode (--config) consumes a wg-quick file plus --forward\n" +
		"specs, which keeps the Tier-0 path usable without any daemon.",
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
		runner   *tunnel.Runner
		pull     func(context.Context) ([]tunnel.Forward, error)
		bridgeTo string // consumer mode: dial this tunnel address, not localhost
	)

	if cfgFile != "" {
		// Tier 0: everything comes from the file, no API at all.
		raw, err := os.ReadFile(cfgFile)
		if err != nil {
			return fmt.Errorf("read config: %w", err)
		}
		cfg, err = tunnel.ParseWGQuick(raw, priv)
		if err != nil {
			return err
		}
		fwds := make([]tunnel.Forward, 0, len(specs))
		for _, s := range specs {
			f, err := tunnel.ParseForward(s)
			if err != nil {
				return err
			}
			fwds = append(fwds, f)
		}
		pull = func(context.Context) ([]tunnel.Forward, error) { return fwds, nil }
	} else {
		if len(args) != 1 {
			return fmt.Errorf("managed mode needs HOSTID (or pass --config for offline mode)")
		}
		c, err := clientFrom(cmd)
		if err != nil {
			return err
		}
		hostID := args[0]
		// The same daemon serves two sides of one host. Ask for the config we
		// actually are: a consumer's peer is the client, and its forward
		// topology is the mirror image (see tunnel.BridgeLocal).
		side, err := resolveSide(cmd)
		if err != nil {
			return err
		}
		raw, err := c.Config(hostID, side)
		if err != nil {
			return err
		}
		cfg, err = tunnel.ParseWGQuick(raw, priv)
		if err != nil {
			return err
		}
		if side == sideConsumer {
			if bridgeTo, err = consumerPeer(cfg); err != nil {
				return err
			}
		}
		pull = func(ctx context.Context) ([]tunnel.Forward, error) {
			fs, err := c.ListForwards(hostID)
			if err != nil {
				return nil, err
			}
			out := make([]tunnel.Forward, 0, len(fs))
			for _, f := range fs {
				out = append(out, tunnel.Forward{Proto: f.Proto, TargetPort: f.TargetPort})
			}
			return out, nil
		}
	}
	if err := cfg.OverrideEndpoint(endpoint); err != nil {
		return err
	}

	runner, err := tunnel.Start(cfg, targetHost, func(f string, a ...any) {
		fmt.Fprintf(cmd.ErrOrStderr(), "dyatelctl up: "+f+"\n", a...)
	})
	if err != nil {
		return err
	}
	defer runner.Close()
	logf("tunnel up, proxer %s, address %s", runner.Endpoint(), strings.Join(cfg.Addresses, ", "))

	// Signals arrive as context cancellation; a test may also cancel through
	// the command context, which keeps `up` embeddable and scriptable.
	sigCtx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx := sigCtx

	syncOnce := func() {
		want, err := pull(ctx)
		if err != nil {
			// Degraded data plane: keep the tunnel and the last forward set.
			logf("forward sync failed (keeping current set): %v", err)
			return
		}
		if bridgeTo != "" {
			// Consumer: publish the forwarded ports locally and dial them
			// across the tunnel instead of serving them from this machine.
			for _, f := range want {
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
		if err := runner.SyncForwards(ctx, want); err != nil {
			logf("forward error: %v", err)
		}
	}
	syncOnce()

	tick := time.NewTicker(poll)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			logf("shutting down")
			return nil
		case <-tick.C:
			syncOnce()
		}
	}
}

func init() {
	upCmd.Flags().String("key", "", "file with the wg private key (BYOK; never sent to the daemon)")
	upCmd.Flags().String("config", "", "offline mode: wg-quick config file instead of the daemon API")
	upCmd.Flags().StringSlice("forward", nil, "offline mode: forwards as PORT[/tcp|/udp] (repeatable)")
	upCmd.Flags().String("target-host", "127.0.0.1", "local host the tunnel traffic is delivered to")
	upCmd.Flags().Duration("poll", 15*time.Second, "how often forwards are re-synced from the daemon")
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

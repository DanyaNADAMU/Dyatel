package main

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"nadamu/dyatel/internal/tunnel"

	"github.com/spf13/cobra"
)

// export writes one self-contained file: the rendered tunnel config plus the
// published ports as `# dyatel-forward:` comments. That single file is the
// Tier-0 escape hatch — `dyatelctl up --config` runs it with no daemon, no
// token and no control plane, forever.
var hostsExportCmd = &cobra.Command{
	Use:   "export HOSTID|NAME",
	Short: "Write one self-contained config (Tier 0) with embedded forwards",
	Long: "export fetches the rendered config and the published forwards and joins\n" +
		"them into one file: `# dyatel-forward:` comment lines name the ports, so\n" +
		"`dyatelctl up --config FILE` needs no extra flags and no API.\n\n" +
		"With --offline the material comes from the local cache instead of the\n" +
		"daemon, which also works while the control plane is down. The private\n" +
		"key placeholder is kept unless --with-key is given (BYOK: the key never\n" +
		"leaves this machine).",
	Args: cobra.ExactArgs(1),
	RunE: runHostsExport,
}

func runHostsExport(cmd *cobra.Command, args []string) error {
	// Export is the wireguard client side only: it is the Tier-0 file that
	// `up --config` consumes, and that path knows no other side.
	side := sideClient
	offline, _ := cmd.Flags().GetBool("offline")
	keyFile, _ := cmd.Flags().GetString("with-key")

	key := ""
	if keyFile != "" {
		b, err := os.ReadFile(keyFile)
		if err != nil {
			return fmt.Errorf("read key: %w", err)
		}
		key = strings.TrimSpace(string(b))
	}

	var (
		raw  []byte
		fwds []tunnel.Forward
	)
	if offline {
		hostID := args[0]
		if _, err := os.Stat(statePath(hostID)); err != nil {
			resolved, ok := cachedHostIDByName(args[0])
			if !ok {
				return fmt.Errorf("no cached host %q: run without --offline once, or pass the host id", args[0])
			}
			hostID = resolved
		}
		cachedRaw, st, cerr := loadCache(hostID)
		if cerr != nil {
			return fmt.Errorf("read cache: %w", cerr)
		}
		raw = cachedRaw
		fwds = st.Forwards
	} else {
		c, err := clientFrom(cmd)
		if err != nil {
			return err
		}
		hostID, _, err := resolveHostRef(c, args[0])
		if err != nil {
			return err
		}
		if raw, err = c.Config(hostID, side); err != nil {
			return err
		}
		fs, err := c.ListForwards(hostID)
		if err != nil {
			return err
		}
		for _, f := range fs {
			fwds = append(fwds, tunnel.Forward{Proto: f.Proto, TargetPort: f.TargetPort})
		}
	}

	composed := composeExport(raw, fwds, key)
	return output(cmd, composed, func(w io.Writer) error {
		_, err := w.Write(composed)
		return err
	})
}

// composeExport builds the file. Existing directives are stripped first, so
// exporting an already exported config is idempotent instead of accumulating
// duplicate port lines.
func composeExport(raw []byte, fwds []tunnel.Forward, key string) []byte {
	body := stripExportDirectives(string(raw))
	if key != "" {
		body = strings.ReplaceAll(body, tunnel.PlaceholderPK, key)
	}

	sorted := append([]tunnel.Forward(nil), fwds...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].TargetPort != sorted[j].TargetPort {
			return sorted[i].TargetPort < sorted[j].TargetPort
		}
		return sorted[i].Proto < sorted[j].Proto
	})

	var b strings.Builder
	b.WriteString(tunnel.Header + "\n")
	for _, f := range sorted {
		fmt.Fprintf(&b, "%s %d/%s\n", tunnel.ForwardDirective, f.TargetPort, f.Proto)
	}
	b.WriteString("\n")
	b.WriteString(body)
	if !strings.HasSuffix(body, "\n") {
		b.WriteString("\n")
	}
	return []byte(b.String())
}

func stripExportDirectives(s string) string {
	lines := strings.Split(s, "\n")
	out := lines[:0]
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(trimmed)
		if strings.HasPrefix(lower, tunnel.ForwardDirective) || strings.HasPrefix(lower, tunnel.Header) {
			continue
		}
		out = append(out, line)
	}
	// Re-exporting must not accumulate blank lines where the header used to be.
	return strings.TrimLeft(strings.Join(out, "\n"), "\n")
}

func init() {
	hostsExportCmd.Flags().String("side", "", "deprecated: only \"client\" is accepted")
	_ = hostsExportCmd.Flags().MarkHidden("side")
	hostsExportCmd.Flags().String("out", "", "write the config to FILE (mode 0600) instead of stdout")
	hostsExportCmd.Flags().String("with-key", "", "substitute the private key from FILE for {{PRIVATE_KEY}} (BYOK, local only)")
	hostsExportCmd.Flags().Bool("offline", false, "build the file from the local cache, without the daemon")
	hostsCmd.AddCommand(hostsExportCmd)
}

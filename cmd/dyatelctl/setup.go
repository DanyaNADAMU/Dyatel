package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"nadamu/dyatel/internal/client"
	"nadamu/dyatel/internal/transport/wireguard"
	"nadamu/dyatel/internal/tunnel"

	"github.com/google/uuid"
	"github.com/spf13/cobra"
)

// setup is the one-command client onboarding: keypair, host, cache, a verified
// tunnel and a systemd --user unit. It must work without root (a personal
// laptop often has no sudo), so nothing here writes outside $HOME except the
// optional `loginctl enable-linger`, which is requested explicitly.
var setupCmd = &cobra.Command{
	Use:   "setup",
	Short: "Install the client tunnel as a systemd user service (no root)",
	Long: "setup turns a fresh Linux machine into a dyatel client in one command.\n\n" +
		"Managed mode generates a BYOK keypair locally, creates (or reuses) the\n" +
		"host, caches the rendered config and the forwards, proves the tunnel\n" +
		"handshakes, and installs a systemd user unit that survives reboots.\n\n" +
		"Without a token the command signs in through Authentik's device grant:\n" +
		"it prints a short code, you approve it on a phone or another browser,\n" +
		"and the machine stores only a read-only token for its own host.\n" +
		"--token (or DYATEL_TOKEN) keeps the non-interactive path.\n\n" +
		"Offline mode (--config) does the same from one exported file, with no\n" +
		"API, no token and no control plane at all.\n\n" +
		"The unit keeps running when the control plane is down: `up` falls back to\n" +
		"the local cache (v2.8.0). Nothing here needs sudo; enabling autostart\n" +
		"before login needs a one-time `loginctl enable-linger`, offered by\n" +
		"--linger or printed as a hint.",
	Args: cobra.NoArgs,
	RunE: runSetup,
}

type setupOptions struct {
	api           string
	token         string
	host          string
	side          string
	transport     string
	targetHost    string
	endpoint      string
	endpointHost  string
	keyFile       string
	execPath      string
	configFile    string
	name          string
	poll          time.Duration
	verifyTimeout time.Duration
	linger        bool
	noService     bool
	runtimeScoped bool
	deviceSignIn  bool
	preferredPort int
}

func runSetup(cmd *cobra.Command, _ []string) error {
	o := setupOptions{}
	f := cmd.Flags()
	o.api = envOr(cmd, "api", "DYATEL_API", "")
	o.token = envOr(cmd, "token", "DYATEL_TOKEN", "")
	o.host, _ = f.GetString("host")
	o.side, _ = f.GetString("side")
	o.transport, _ = f.GetString("transport")
	o.targetHost, _ = f.GetString("target-host")
	o.endpoint, _ = f.GetString("endpoint")
	o.endpointHost, _ = f.GetString("endpoint-host")
	o.keyFile, _ = f.GetString("key")
	o.execPath, _ = f.GetString("exec")
	o.configFile, _ = f.GetString("config")
	o.name, _ = f.GetString("name")
	o.poll, _ = f.GetDuration("poll")
	o.verifyTimeout, _ = f.GetDuration("verify-timeout")
	o.linger, _ = f.GetBool("linger")
	o.noService, _ = f.GetBool("no-service")
	o.preferredPort, _ = f.GetInt("preferred-port")
	if o.preferredPort != 0 && (o.preferredPort < 1024 || o.preferredPort > 65535) {
		return fmt.Errorf("--preferred-port %d is out of range (1024-65535)", o.preferredPort)
	}
	if o.preferredPort != 0 && o.host != "" {
		return fmt.Errorf("--preferred-port pins a port on a new host; %q already exists and keeps its own port", o.host)
	}

	side, err := validateSide(o.side)
	if err != nil {
		return err
	}
	o.side = side
	if o.targetHost == "" {
		o.targetHost = "127.0.0.1"
	}
	if o.execPath == "" {
		exe, err := os.Executable()
		if err != nil {
			return fmt.Errorf("locate the running binary: %w (pass --exec)", err)
		}
		o.execPath = exe
	}
	if abs, err := filepath.Abs(o.execPath); err == nil {
		o.execPath = abs
	}

	out := cmd.OutOrStdout()
	if o.configFile != "" {
		return setupOffline(cmd, o, out)
	}
	return setupManaged(cmd, o, out)
}

func setupManaged(cmd *cobra.Command, o setupOptions, out io.Writer) error {
	if o.api == "" {
		return fmt.Errorf("managed setup needs --api (or --config for the offline path)")
	}
	if o.token == "" {
		// No PAT: sign in through Authentik's device grant. The OIDC access
		// token is used only to create the host and mint the runtime token.
		tok, err := deviceSignIn(cmd.Context(), o.api, out)
		if err != nil {
			return err
		}
		o.token = tok
		o.deviceSignIn = true
	}
	c := client.New(o.api, o.token, "", "").WithTimeout(10 * time.Second)
	hosts, err := c.ListHosts()
	if err != nil {
		return fmt.Errorf("list hosts: %w", err)
	}

	var h client.Host
	switch {
	case o.host != "" && isUUID(o.host):
		h, err = c.GetHost(o.host)
		if err != nil {
			return fmt.Errorf("host %s: %w", o.host, err)
		}
	case o.host != "":
		found, ok := findHostByName(hosts, o.host)
		if !ok {
			return fmt.Errorf("no host named %q: create it in the panel, or omit --host to create one", o.host)
		}
		h = found
	default:
		name := sanitizeHostName(hostName())
		if o.name != "" {
			name = sanitizeHostName(o.name)
		}
		// The key must exist before the host row can name its public half.
		_, pub, _, err := ensureKey(keyPathFor(name), o.keyFile)
		if err != nil {
			return err
		}
		if o.side == sideConsumer {
			return fmt.Errorf("a consumer joins an existing host: pass --host")
		}
		if found, ok := findHostByName(hosts, name); ok {
			if found.WGPublicKey != pub {
				return fmt.Errorf("host %q already exists with a different key; pass --host or remove it in the panel (local key: %s)", name, keyPathFor(name))
			}
			h = found
		} else {
			t := o.transport
			if t == "" {
				t = "amneziawg"
			}
			h, err = c.CreateHost(client.CreateHostRequest{
				Name: name, WGPublicKey: pub, Transport: t, ConsumerID: "",
				PreferredPort: o.preferredPort,
			})
			if err != nil {
				return fmt.Errorf("create host %q: %w", name, err)
			}
			fmt.Fprintf(out, "host created: %s (%s)\n", h.Name, h.ID)
		}
	}

	// Resolve the key for an explicitly named host: BYOK means the private
	// half must already be on this machine (or be supplied with --key).
	keyPath := o.keyFile
	if keyPath == "" {
		keyPath = keyPathFor(h.Name)
	}
	if o.host != "" && o.keyFile == "" {
		if _, statErr := os.Stat(keyPath); statErr != nil {
			return fmt.Errorf("host %q already has a registered key, but no local key exists at %s: copy the key here or create a new host", h.Name, keyPath)
		}
	}
	priv, pub, created, err := ensureKey(keyPath, "")
	if err != nil {
		return err
	}
	if h.WGPublicKey == "" {
		return fmt.Errorf("host %q has no client public key; register one in the panel first", h.Name)
	}
	if h.WGPublicKey != pub {
		return fmt.Errorf("local key %s does not match host %q (host expects %s…)", keyPath, h.Name, h.WGPublicKey[:8])
	}
	if created {
		fmt.Fprintf(out, "key generated: %s\n", keyPath)
	}

	raw, err := c.Config(h.ID, o.side)
	if err != nil {
		return fmt.Errorf("fetch config: %w", err)
	}
	fs, err := c.ListForwards(h.ID)
	if err != nil {
		return fmt.Errorf("fetch forwards: %w", err)
	}
	forwards := make([]tunnel.Forward, 0, len(fs))
	for _, fwd := range fs {
		forwards = append(forwards, tunnel.Forward{Proto: fwd.Proto, TargetPort: fwd.TargetPort})
	}

	cfg, _, err := tunnel.ParseWGQuickWithForwards(raw, priv)
	if err != nil {
		return err
	}
	if err := applyEndpoint(&o, cfg); err != nil {
		return err
	}

	if err := saveConfigCache(h.ID, raw); err != nil {
		return err
	}
	if err := saveState(&clientState{
		HostID: h.ID, HostName: h.Name, Side: o.side, API: o.api,
		ConfigSHA256: configSHA(raw), Forwards: forwards, LastSyncAt: time.Now().UTC(),
	}); err != nil {
		return err
	}

	fmt.Fprintln(out, "tunnel preflight…")
	verifyTunnel(cmd.Context(), cfg, o, out)

	runtimeToken, scoped := resolveRuntimeToken(c, h.ID, h.Name, o.token, out)
	o.runtimeScoped = scoped
	if err := writeEnvFile(o.api, runtimeToken); err != nil {
		return err
	}

	if !o.noService {
		if err := installManagedUnit(o, h.Name); err != nil {
			return err
		}
	}

	printSetupSummary(out, h.Name, h.Transport, cfg.Endpoint, forwards, unitInstanceName(h.Name), o)
	return nil
}

func setupOffline(cmd *cobra.Command, o setupOptions, out io.Writer) error {
	raw, err := os.ReadFile(o.configFile)
	if err != nil {
		return fmt.Errorf("read config: %w", err)
	}
	name := o.name
	if name == "" {
		name = sanitizeHostName(strings.TrimSuffix(filepath.Base(o.configFile), filepath.Ext(o.configFile)))
	}
	name = sanitizeHostName(name)
	keyPath := o.keyFile
	if keyPath == "" {
		keyPath = keyPathFor(name)
	}
	priv, _, created, err := ensureKey(keyPath, "")
	if err != nil {
		return err
	}
	if created {
		fmt.Fprintf(out, "key generated: %s\n", keyPath)
	}
	cfg, embedded, err := tunnel.ParseWGQuickWithForwards(raw, priv)
	if err != nil {
		return err
	}
	if err := applyEndpoint(&o, cfg); err != nil {
		return err
	}

	fmt.Fprintln(out, "tunnel preflight…")
	verifyTunnel(cmd.Context(), cfg, o, out)

	absCfg, err := filepath.Abs(o.configFile)
	if err != nil {
		return err
	}
	if !o.noService {
		if err := installOfflineUnit(o, name, absCfg, keyPath); err != nil {
			return err
		}
	}
	unit := "dyatel-up-" + name + ".service"
	printSetupSummary(out, name, "offline", cfg.Endpoint, embedded, unit, o)
	return nil
}

// applyEndpoint rewrites the rendered dial target. --endpoint-host keeps the
// rendered port and replaces only the host, which is what lab and hairpin
// setups need (the public IPv4 may not loop back from the client).
func applyEndpoint(o *setupOptions, cfg *tunnel.Config) error {
	if o.endpoint != "" {
		return cfg.OverrideEndpoint(o.endpoint)
	}
	if o.endpointHost != "" {
		_, port, err := net.SplitHostPort(cfg.Endpoint)
		if err != nil {
			return fmt.Errorf("rendered endpoint %q: %w", cfg.Endpoint, err)
		}
		cfg.Endpoint = net.JoinHostPort(o.endpointHost, port)
		o.endpoint = cfg.Endpoint
	}
	return nil
}

// verifyTunnel proves the peer answers before the unit is installed. A failure
// warns instead of aborting: the proxer may still be reconciling the new host,
// and the service retries forever.
func verifyTunnel(ctx context.Context, cfg *tunnel.Config, o setupOptions, out io.Writer) {
	timeout := o.verifyTimeout
	if timeout <= 0 {
		timeout = 25 * time.Second
	}
	r, err := tunnel.Start(cfg, o.targetHost, nil)
	if err != nil {
		fmt.Fprintf(out, "warning: preflight could not start the tunnel: %v\n", err)
		return
	}
	defer r.Close()
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := r.WaitHandshake(cctx, timeout); err != nil {
		fmt.Fprintf(out, "warning: no handshake yet (%v); the service keeps retrying\n", err)
		return
	}
	fmt.Fprintln(out, "handshake ok")
}

// resolveRuntimeToken decides which credential the machine stores. The
// bootstrap PAT may be a full account credential; the machine only ever needs
// to read its own config, so it is exchanged for a host_read token bound to
// this host. A token that is already scoped to this host (re-running setup)
// is kept as-is, which keeps setup idempotent and avoids piling up runtime
// tokens. Failures are non-fatal: a working bootstrap token beats a broken
// install, and the note tells the operator what happened.
func resolveRuntimeToken(c *client.Client, hostID, hostName, bootstrap string, out io.Writer) (string, bool) {
	me, err := c.Me()
	if err != nil {
		fmt.Fprintf(out, "note: could not inspect the token scope (%v); keeping it as-is\n", err)
		return bootstrap, false
	}
	if me.Scope == "host_read" && me.HostID == hostID {
		return bootstrap, true
	}
	nt, err := c.CreateTokenWithScope(client.CreateTokenRequest{
		Label:  "runtime-" + hostName,
		Scope:  "host_read",
		HostID: hostID,
	})
	if err != nil {
		fmt.Fprintf(out, "note: could not mint a host-scoped runtime token (%v); keeping the bootstrap token\n", err)
		return bootstrap, false
	}
	// Confirming the reply matters: an older daemon ignores the unknown
	// scope/host_id fields and happily mints a full token, which would be a
	// silent privilege escalation if it were stored as the "runtime" one.
	if nt.Secret == "" || nt.Scope != "host_read" || nt.HostID != hostID {
		fmt.Fprintln(out, "note: the server did not return a host-scoped runtime token; keeping the bootstrap token")
		return bootstrap, false
	}
	return nt.Secret, true
}

func writeEnvFile(api, token string) error {
	body := fmt.Sprintf("DYATEL_API=%s\nDYATEL_TOKEN=%s\n", api, token)
	if err := writeFileAtomic(filepath.Join(configHome(), envFileName), []byte(body), 0o600); err != nil {
		return fmt.Errorf("write credentials: %w", err)
	}
	return nil
}

func installManagedUnit(o setupOptions, hostName string) error {
	unitDir := systemdUserDir()
	if err := os.MkdirAll(unitDir, 0o700); err != nil {
		return err
	}
	path := filepath.Join(unitDir, managedUnitTemplate)
	want := renderManagedTemplate(o)
	if old, err := os.ReadFile(path); err == nil && string(old) == want {
		// unchanged
	} else {
		if len(old) > 0 {
			_ = writeFileAtomic(path+".bak", old, 0o600)
		}
		if err := writeFileAtomic(path, []byte(want), 0o600); err != nil {
			return err
		}
	}
	return enableUserUnit(unitInstanceName(hostName))
}

func installOfflineUnit(o setupOptions, name, configPath, keyPath string) error {
	unitDir := systemdUserDir()
	if err := os.MkdirAll(unitDir, 0o700); err != nil {
		return err
	}
	unitName := "dyatel-up-" + name + ".service"
	path := filepath.Join(unitDir, unitName)
	if err := writeFileAtomic(path, []byte(renderOfflineUnit(o, configPath, keyPath)), 0o600); err != nil {
		return err
	}
	return enableUserUnit(unitName)
}

func enableUserUnit(unit string) error {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return fmt.Errorf("systemctl not found: install the unit manually from %s", systemdUserDir())
	}
	if out, err := exec.Command("systemctl", "--user", "daemon-reload").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl --user daemon-reload: %v: %s", err, strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command("systemctl", "--user", "enable", unit).CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl --user enable %s: %v: %s", unit, err, strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command("systemctl", "--user", "restart", unit).CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl --user restart %s: %v: %s", unit, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func printSetupSummary(out io.Writer, name, transport, endpoint string, forwards []tunnel.Forward, unit string, o setupOptions) {
	fmt.Fprintf(out, "\nDyatel client ready\n")
	fmt.Fprintf(out, "  host:       %s\n", name)
	fmt.Fprintf(out, "  transport:  %s\n", transport)
	fmt.Fprintf(out, "  endpoint:   %s\n", endpoint)
	if len(forwards) == 0 {
		fmt.Fprintf(out, "  forwards:   none yet (add one in the panel)\n")
	} else {
		parts := make([]string, 0, len(forwards))
		for _, f := range forwards {
			parts = append(parts, f.String())
		}
		fmt.Fprintf(out, "  forwards:   %s\n", strings.Join(parts, ", "))
	}
	if o.noService {
		fmt.Fprintf(out, "  service:    not installed (--no-service)\n")
	} else {
		fmt.Fprintf(out, "  service:    %s\n", unit)
		fmt.Fprintf(out, "  logs:       journalctl --user -u %s -f\n", unit)
	}
	if o.runtimeScoped {
		fmt.Fprintf(out, "  credentials: host_read token for %s in ~/.config/dyatel/env\n", name)
		if o.deviceSignIn {
			fmt.Fprintf(out, "               (signed in with a device code; no PAT was stored)\n")
		} else {
			fmt.Fprintf(out, "               (the bootstrap PAT can be revoked in the panel now)\n")
		}
	}
	if !o.noService {
		printLingerHint(out, o.linger)
	}
}

func printLingerHint(out io.Writer, want bool) {
	u, err := user.Current()
	if err != nil || u.Username == "" {
		return
	}
	enabled, known := lingerEnabled(u.Username)
	switch {
	case !known:
		fmt.Fprintf(out, "  autostart:  could not read linger state; boot-without-login needs `sudo loginctl enable-linger %s`\n", u.Username)
	case enabled:
		fmt.Fprintf(out, "  autostart:  enabled (linger active)\n")
	case want:
		if err := exec.Command("sudo", "loginctl", "enable-linger", u.Username).Run(); err != nil {
			fmt.Fprintf(out, "  autostart:  enable-linger failed (%v); run `sudo loginctl enable-linger %s`\n", err, u.Username)
		} else {
			fmt.Fprintf(out, "  autostart:  enabled (linger active)\n")
		}
	default:
		fmt.Fprintf(out, "  autostart:  starts on login; for boot without login run `sudo loginctl enable-linger %s`\n", u.Username)
	}
}

func lingerEnabled(name string) (bool, bool) {
	outBytes, err := exec.Command("loginctl", "show-user", name, "-p", "Linger", "--value").Output()
	if err != nil {
		return false, false
	}
	return strings.TrimSpace(string(outBytes)) == "yes", true
}

// --- pure helpers (unit-tested) ---

const (
	envFileName         = "env"
	managedUnitTemplate = "dyatel-up@.service"
)

func unitInstanceName(name string) string { return "dyatel-up@" + name + ".service" }

func keyPathFor(name string) string {
	return filepath.Join(configHome(), "keys", name+".key")
}

func systemdUserDir() string {
	if v := os.Getenv("DYATEL_SYSTEMD_DIR"); v != "" {
		return v
	}
	base, err := os.UserConfigDir()
	if err != nil || base == "" {
		home, herr := os.UserHomeDir()
		if herr != nil || home == "" {
			return "."
		}
		base = filepath.Join(home, ".config")
	}
	return filepath.Join(base, "systemd", "user")
}

// ensureKey loads a private key or generates one. With an explicit path the
// file is authoritative; otherwise the per-host default is used.
func ensureKey(path, explicit string) (priv, pub string, created bool, err error) {
	if explicit != "" {
		b, rerr := os.ReadFile(explicit)
		if rerr != nil {
			return "", "", false, fmt.Errorf("read key %s: %w", explicit, rerr)
		}
		priv = strings.TrimSpace(string(b))
		pub, err = tunnel.PublicKeyOf(priv)
		if err != nil {
			return "", "", false, fmt.Errorf("bad key %s: %w", explicit, err)
		}
		return priv, pub, false, nil
	}
	if b, rerr := os.ReadFile(path); rerr == nil {
		priv = strings.TrimSpace(string(b))
		pub, err = tunnel.PublicKeyOf(priv)
		if err != nil {
			return "", "", false, fmt.Errorf("bad key %s: %w", path, err)
		}
		return priv, pub, false, nil
	}
	priv, pub, err = wireguard.GenerateKeypair()
	if err != nil {
		return "", "", false, err
	}
	if err := writeFileAtomic(path, []byte(priv+"\n"), 0o600); err != nil {
		return "", "", false, fmt.Errorf("write key: %w", err)
	}
	return priv, pub, true, nil
}

// hostName is the machine's name before sanitising (a hostname may contain
// dots and uppercase; the API accepts only a-z0-9-).
func hostName() string {
	h, err := os.Hostname()
	if err != nil || h == "" {
		return "dyatel"
	}
	return h
}

// sanitizeHostName fits a machine name into the kernel's interface namespace:
// the transport prefix ("awd-") plus the name must stay within 15 characters.
func sanitizeHostName(s string) string {
	s = strings.ToLower(s)
	var b strings.Builder
	lastDash := false
	for _, r := range s {
		ok := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-'
		if !ok {
			if lastDash {
				continue
			}
			b.WriteByte('-')
			lastDash = true
			continue
		}
		b.WriteRune(r)
		lastDash = r == '-'
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		out = "dyatel"
	}
	if max := wireguard.MaxNameFor("awd-"); len(out) > max {
		out = strings.Trim(out[:max], "-")
	}
	if out == "" {
		out = "dyatel"
	}
	return out
}

func isUUID(s string) bool {
	_, err := uuid.Parse(s)
	return err == nil
}

func findHostByName(hs []client.Host, name string) (client.Host, bool) {
	for _, h := range hs {
		if h.Name == name {
			return h, true
		}
	}
	return client.Host{}, false
}

// systemdQuote quotes an ExecStart argument only when it needs it; systemd
// does not run a shell, so a path with spaces must be quoted explicitly.
func systemdQuote(s string) string {
	if s != "" && !strings.ContainsAny(s, " \t\"'\\") {
		return s
	}
	return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
}

func renderExecArgs(o setupOptions, instanceByTemplate bool) string {
	host := "%i"
	keyArg := "%h/.config/dyatel/keys/%i.key"
	if !instanceByTemplate {
		host = o.host
	}
	if o.keyFile != "" {
		if abs, err := filepath.Abs(o.keyFile); err == nil {
			keyArg = abs
		} else {
			keyArg = o.keyFile
		}
	}
	args := []string{systemdQuote(o.execPath), "up", host, "--key", systemdQuote(keyArg),
		"--target-host", systemdQuote(o.targetHost), "--side", o.side}
	if o.poll > 0 {
		args = append(args, "--poll", o.poll.String())
	}
	if o.endpoint != "" {
		args = append(args, "--endpoint", systemdQuote(o.endpoint))
	}
	return strings.Join(args, " ")
}

func renderManagedTemplate(o setupOptions) string {
	return fmt.Sprintf(`[Unit]
Description=Dyatel userspace tunnel (%%i)
Documentation=https://github.com/DanyaNADAMU/Dyatel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=-%%h/.config/dyatel/env
ExecStart=%s
Restart=always
RestartSec=5s

[Install]
WantedBy=default.target
`, renderExecArgs(o, true))
}

func renderOfflineUnit(o setupOptions, configPath, keyPath string) string {
	args := []string{systemdQuote(o.execPath), "up", "--config", systemdQuote(configPath),
		"--key", systemdQuote(keyPath), "--target-host", systemdQuote(o.targetHost)}
	if o.poll > 0 {
		args = append(args, "--poll", o.poll.String())
	}
	if o.endpoint != "" {
		args = append(args, "--endpoint", systemdQuote(o.endpoint))
	}
	return fmt.Sprintf(`[Unit]
Description=Dyatel userspace tunnel (%s)
Documentation=https://github.com/DanyaNADAMU/Dyatel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s
Restart=always
RestartSec=5s

[Install]
WantedBy=default.target
`, filepath.Base(configPath), strings.Join(args, " "))
}

func init() {
	f := setupCmd.Flags()
	f.String("api", "", "daemon base URL (env DYATEL_API)")
	f.String("token", "", "personal access token, dyatel_* (env DYATEL_TOKEN); omit to sign in with a device code")
	f.String("host", "", "existing host name or id (default: create/reuse one named after this machine)")
	f.String("side", "client", "which side of the host: client (serve the forwarded ports) or consumer (dial them)")
	f.String("transport", "amneziawg", "transport for a newly created host: amneziawg or wireguard")
	f.String("target-host", "127.0.0.1", "local host the tunnel traffic is delivered to")
	f.String("endpoint", "", "override the proxer endpoint (host:port) for this machine")
	f.String("endpoint-host", "", "replace only the endpoint host, keeping the rendered port (lab/hairpin)")
	f.String("key", "", "private key file (default: ~/.config/dyatel/keys/<host>.key, generated if absent)")
	f.String("exec", "", "binary the unit runs (default: this executable)")
	f.String("config", "", "offline mode: one exported config file instead of the API")
	f.String("name", "", "name for a newly created host, and the offline unit name (default: machine name / config file name)")
	f.Duration("poll", 15*time.Second, "how often the config and forwards are re-synced")
	f.Duration("verify-timeout", 25*time.Second, "how long the preflight handshake may take")
	f.Bool("linger", false, "run `sudo loginctl enable-linger` so the tunnel starts at boot")
	f.Bool("no-service", false, "prepare keys, cache and config but do not install a systemd unit")
	f.Int("preferred-port", 0, "pin the tunnel transport port for a newly created host (e.g. 6666 wireguard, 7777 amneziawg); 0 = dynamic from the pool")
	rootCmd.AddCommand(setupCmd)
}

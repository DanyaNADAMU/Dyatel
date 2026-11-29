package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"nadamu/dyatel/internal/client"
	"nadamu/dyatel/internal/tunnel"

	"github.com/google/uuid"
)

// stateSchema versions the on-disk cache. A cache written by an older schema
// is ignored rather than half-read: the worst case is one API round trip.
const stateSchema = 1

// clientState is the last known desired state of one host. It exists so the
// data plane does not depend on the control plane: a reboot during a server
// outage must still bring the tunnel and its forwards back.
type clientState struct {
	Schema       int              `json:"schema"`
	HostID       string           `json:"host_id"`
	HostName     string           `json:"host_name,omitempty"`
	Side         string           `json:"side"`
	API          string           `json:"api,omitempty"`
	ConfigSHA256 string           `json:"config_sha256"`
	Forwards     []tunnel.Forward `json:"forwards"`
	LastSyncAt   time.Time        `json:"last_sync_at"`
}

// configHome holds the rendered config and, later, the private key. The env
// override exists for tests and for running several independent profiles.
func configHome() string {
	if v := os.Getenv("DYATEL_CONFIG_DIR"); v != "" {
		return v
	}
	base, err := os.UserConfigDir()
	if err != nil || base == "" {
		base = "."
	}
	return filepath.Join(base, "dyatel")
}

// stateHome holds the runtime snapshot (forwards, hashes). XDG_STATE_HOME has
// no stdlib helper, so it is resolved by hand.
func stateHome() string {
	if v := os.Getenv("DYATEL_STATE_DIR"); v != "" {
		return v
	}
	base := ""
	if v := os.Getenv("XDG_STATE_HOME"); v != "" {
		base = v
	} else if home, err := os.UserHomeDir(); err == nil && home != "" {
		base = filepath.Join(home, ".local", "state")
	}
	if base != "" {
		dir := filepath.Join(base, "dyatel")
		// Some homes carry a root-owned ~/.local (provisioned images); the
		// config directory is already proven writable by the key and cache.
		if err := os.MkdirAll(dir, 0o700); err == nil {
			return dir
		}
	}
	return filepath.Join(configHome(), "state")
}

func configPath(hostID string) string { return filepath.Join(configHome(), hostID+".conf") }
func statePath(hostID string) string  { return filepath.Join(stateHome(), hostID+".json") }

// writeFileAtomic replaces path in one rename so a crash or power loss never
// leaves a truncated config behind.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op once renamed
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

func configSHA(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// saveConfigCache stores the rendered config and rotates the previous one to
// .bak: a bad render that still parses must not cost the last known good set.
func saveConfigCache(hostID string, raw []byte) error {
	path := configPath(hostID)
	if old, err := os.ReadFile(path); err == nil && len(old) > 0 {
		if err := writeFileAtomic(path+".bak", old, 0o600); err != nil {
			return fmt.Errorf("rotate %s.bak: %w", path, err)
		}
	}
	if err := writeFileAtomic(path, raw, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

func loadConfigCache(hostID string) ([]byte, error) {
	raw, err := os.ReadFile(configPath(hostID))
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, errors.New("empty cached config")
	}
	return raw, nil
}

func saveState(st *clientState) error {
	st.Schema = stateSchema
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if err := writeFileAtomic(statePath(st.HostID), raw, 0o600); err != nil {
		return fmt.Errorf("write state: %w", err)
	}
	return nil
}

func loadState(hostID string) (*clientState, error) {
	raw, err := os.ReadFile(statePath(hostID))
	if err != nil {
		return nil, err
	}
	var st clientState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("parse %s: %w", statePath(hostID), err)
	}
	if st.Schema != stateSchema || st.HostID == "" {
		return nil, fmt.Errorf("stale state schema in %s", statePath(hostID))
	}
	return &st, nil
}

// loadCache returns both halves of the offline material; a half-written cache
// (config without state or the reverse) is not usable.
func loadCache(hostID string) ([]byte, *clientState, error) {
	raw, err := loadConfigCache(hostID)
	if err != nil {
		return nil, nil, err
	}
	st, err := loadState(hostID)
	if err != nil {
		return nil, nil, err
	}
	return raw, st, nil
}

// cachedHostIDByName lets `up <name>` survive an API outage: the state file
// already records which host the human-readable name belongs to.
func cachedHostIDByName(name string) (string, bool) {
	entries, err := os.ReadDir(stateHome())
	if err != nil {
		return "", false
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(e.Name(), ".json")
		if _, err := uuid.Parse(id); err != nil {
			continue
		}
		st, err := loadState(id)
		if err != nil {
			continue
		}
		if st.HostName == name {
			return id, true
		}
	}
	return "", false
}

// resolveHostRef accepts a UUID or a host name. A name resolves from the local
// cache first, so `up <name>` works with the control plane down; only a name
// never seen before costs an API call.
func resolveHostRef(c *client.Client, ref string) (id, name string, err error) {
	if _, err := uuid.Parse(ref); err == nil {
		return ref, "", nil
	}
	if id, ok := cachedHostIDByName(ref); ok {
		return id, ref, nil
	}
	hs, err := c.ListHosts()
	if err != nil {
		return "", "", fmt.Errorf("resolve host %q: %w", ref, err)
	}
	for _, h := range hs {
		if h.Name == ref {
			return h.ID, h.Name, nil
		}
	}
	return "", "", fmt.Errorf("no host named %q (pass the host id, or run `hosts list`)", ref)
}

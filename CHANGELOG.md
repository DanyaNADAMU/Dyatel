# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **The park's design tokens in the panel** (`web/src/styles/tokens.css`, pinned
  in `DESIGN_PIN`): both themes derive from one set of semantic names, so a
  component no longer carries a `dark:` variant for every colour. Copied from
  the `Design` repository, never imported.
- **A theme switch** (`◐` / `◑` beside the language switch): the class on
  `<html>` is decided by a blocking script in `index.html` before first paint, so
  the panel never flashes the wrong background. Order is park cookie, then
  `localStorage`, then `prefers-color-scheme`.
- **`scripts/check-style-drift.mjs`** and a `web-style-drift` CI job: application
  code may use semantic classes only, and the copied token file must match its
  `sha256` pin. A hand-written `zinc-700` or a stale copy fails the build.
- **`web/src/i18n/{en,ru}.json`**: the dictionaries are data again, so a
  translator can read them without JSX and the two locales can be diffed.

### Fixed
- **`ansible-lint` no longer depends on `galaxy.ansible.com` being up.** The
  collection install is a required check, so the registry's 503 blocked every
  pull request in the repository for a reason none of them caused. Collections
  are now cached by `requirements.yml` hash, and a cold cache falls back to the
  collections' own git repositories when Galaxy is unreachable.

### Changed
- **"Authentik" is gone from the panel's vocabulary**: the sign-in button, the
  device-flow explanation and the failure message say "SSO", because the park is
  moving to Authelia (ADR-0022) and a provider name in a button ages badly.
- **Colour comes from tokens only.** Every `zinc-*`, `emerald-*`, `amber-*` and
  `red-*` class was replaced by its semantic counterpart (`border-border`,
  `bg-card`, `text-muted-foreground`, `bg-success`, `text-destructive`, …); the
  modal backdrop now uses the new `--scrim` token instead of `bg-black/40`.
- **Language choice reaches the rest of the park** through a `dyatel_lang` cookie
  when `VITE_COOKIE_DOMAIN` is set, with `localStorage` as the fallback so a
  public clone never claims a domain it does not own.

## [v3.0.0] - 2026-11-30

### Removed
- **The invited `consumer` role.** A host used to name one Authentik user as
  an optional second peer dialling the same tunnel for private access. The
  peer still traversed the proxer, duplicated the client's own forwards, and
  was read-only in practice, so the role is gone end to end: `consumers` no
  longer exist in the data model (`migration 0008_drop_consumer` drops
  `consumer_id`, `consumer_wg_public_key`, `consumer_tunnel_ipv4`,
  `consumer_tunnel_ipv6` and their indexes), in the API
  (`POST /hosts/{id}/consumer-key`, `GET /hosts/{id}/config/consumer`,
  `consumer_id` in `POST`/`PATCH /hosts`), in the CLI (`--consumer-id`,
  `--side consumer`, `hosts register-consumer-key`,
  `hosts config <id> consumer`), in the panel (invitation picker, consumer
  config block, consumer peer column on the status page) and in the
  rendered proxer configs (a host now has exactly one `[Peer]`).
- `internal/tunnel`: `Runner.BridgeLocal` / `Bridge` and `bridge.go` — the
  consumer-side local listeners. `DialTCP`/`DialUDP` stay (used by `Verify`
  and the tests). The UDP-checksum tolerance added in v2.12.0 is unaffected.
- `internal/auth`: `roleConsumer`; `Identity.RoleOn` now answers `owner` or
  `admin` only.

### Changed
- **Breaking:** `dyatelctl up --side` and `hosts export --side` accept only
  `client` (and the empty default). They stay registered but hidden, so
  systemd units written for v2 keep working; `consumer` fails loudly instead
  of silently serving nothing.
- `GET /api/v1/hosts/{id}/config/xray` replaces
  `GET /api/v1/hosts/{id}/config/consumer` for `xray-vless` hosts, and is
  available to the owner or an admin. The renderer is now
  `RenderXrayClientConfig`.
- `GET /api/v1/users` is admin-only. The directory existed only to pick an
  invitation target; there is no invitation any more.
- `GET /api/v1/hosts` returns the caller's own hosts only.

### Upgrade notes
- Migration `0008_drop_consumer` is destructive for the four consumer
  columns. Every row had `consumer_id = owner_id` ("no invitation") or a
  stale invite with no live peer, and the derived `consumer_*` key material
  was never used by the client path, so nothing that still works is lost.
- A deployed proxer re-renders each host interface without the second
  `[Peer]` block on the first reconcile after the upgrade.

## [v2.12.1] - 2026-11-30

### Fixed
- `scripts/install-client.sh` usage no longer suggests `-- --api …`. The `--`
  belongs to `sh -s --` when the script is piped; passed through when the
  script is run directly, it made `setup` reject the command.

## [v2.12.0] - 2026-11-30

### Added
- **Fixed transport ports in the entry points**: `dyatelctl setup
  --preferred-port N` and the installer's `--port N` (works in any argument
  order, e.g. `--api … --port 7777`). The API, `hosts create
  --preferred-port` and the panel already accepted a pinned port; only these
  two paths did not. The panel now names the canonical values (`7777`
  amneziawg, `6666` wireguard) without forcing them, because a pinned port is
  unique per proxer and pinning by default would cap a node at one client per
  transport.
- `DYATEL_INGRESS_IPV4` / `DYATEL_INGRESS_IPV6` (comma-separated lists,
  defaulting to `DYATEL_PUBLIC_IPV4` / `_IPV6`) and Ansible
  `dyatel_core_ingress_ipv4` / `_ipv6`.
- Docs: fixed vs dynamic transport ports, the one-client-per-transport
  consequence, and ingress-address semantics (EN/RU).

### Security
- **Port forwards are bound to the ingress address**: every DNAT rule now
  carries `-d <addr>`, one rule per ingress address per forward. Previously the
  chain matched only `-p proto --dport`, so a packet to *any* local address of
  the proxer — another service's `::port` address on `lo`, or an address
  reached through a tunnel interface — was rewritten into the client, and two
  hosts could answer each other's ports. The chain comparison now keys on
  address+proto+port and normalises iptables' `/32`/`/128` spelling, so the
  steady state still writes nothing.
- A node that configures no ingress address keeps the destination-agnostic rule
  shape (explicitly not "publish nothing"), so an existing deployment that
  upgrades without new variables does not lose its forwards.

### Changed
- `dyatelctl setup --preferred-port` refuses to combine with `--host`: an
  existing host keeps the port it was created with.

### Fixed
- **UDP forwards over IPv4 through the userspace client**: a forwarded
  datagram whose UDP checksum had gone stale (checksum deferred by the sending
  host, then adjusted incrementally by DNAT/MASQUERADE) was dropped by the
  gVisor netstack while the kernel client forwarded it, so UDP answered nothing
  over IPv4 only — TCP on both families and UDP over IPv6 were fine. The
  tunnel device now zeroes a *wrong* IPv4 UDP checksum before injection
  (RFC 768 "not supplied"); valid checksums and IPv6 are untouched.
- **The API client dials the daemon IPv4 first**: a dual-stack deployment whose
  AAAA address accepts TCP and stalls the TLS handshake made `setup` fail with
  `TLS handshake timeout`, because Go never retries another address after a
  connect succeeds. The IPv4-first dialer that the device grant already used
  now backs every daemon call, with explicit handshake/response timeouts.

## [v2.11.0] - 2026-11-29

### Added
- **Device sign-in for `dyatelctl setup`**: with no `--token`, setup runs the
  OIDC device grant (RFC 8628) against the public `dyatel-cli` client, prints a
  short code and waits for approval in Authentik. Only the short-lived OIDC
  access token is held; the machine still stores just the `host_read` runtime
  token. `--token`/`DYATEL_TOKEN` keeps the non-interactive path.
- `GET /api/v1/auth/info` (public): `{issuer, client_id, scopes}` for the
  device grant; answers `404` when no device client is configured, so older
  deployments and the PAT flow are unaffected.
- `DYATEL_OIDC_ISSUER` / `DYATEL_OIDC_CLI_CLIENT_ID` configuration, rendered
  by the Ansible role.
- Panel "Connect machine" now prints a single command with no token and
  explains the device-code approval; nothing secret is shown.
- Device-grant HTTP prefers IPv4 and retries discovery: a dual-stack provider
  whose AAAA address stalls TLS no longer breaks sign-in.

## [v2.10.0] - 2026-11-29

### Added
- **Host-scoped runtime tokens**: `tokens` gains `scope` (`full` | `host_read`)
  and `host_id` (migration `0007`). A `host_read` token can only `GET` its own
  host, the rendered config and its forwards (`/me` and the filtered host list
  included); every other method or path answers `403`, even for an admin,
  because scope belongs to the credential. `POST /api/v1/tokens` accepts
  `{scope, host_id}` and validates the binding (`owner`, `consumer` or admin).
- `dyatelctl tokens create --scope host_read --host <id|name>`; `tokens list`
  shows `SCOPE`/`HOST`, and `dyatelctl me` reports the credential's scope.
- `dyatelctl setup` exchanges a full bootstrap PAT for a `host_read` token
  bound to the new host and stores only that in `~/.config/dyatel/env`
  (`0600`). A token already scoped to the same host is reused, so setup stays
  idempotent; a failed exchange keeps the bootstrap token and warns.
- Panel: token scope selector and host picker in the mint form, `SCOPE`/`HOST`
  columns, and a "Connect machine" note explaining that the bootstrap token can
  be revoked once setup has narrowed the credential.

## [v2.9.0] - 2026-11-29

### Added
- **`dyatelctl setup`**: one-command client bring-up without root. Generates
  the BYOK keypair locally (`~/.config/dyatel/keys/<host>.key`, `0600`), reuses
  or creates the host, primes the v2.8.0 cache, proves the handshake and
  installs `dyatel-up@.service` as a systemd user unit. `--host`, `--side`,
  `--linger`, `--no-service`, `--config` (offline) and `--key` cover the
  edge cases; `systemctl --user` is used, so no `sudo` is involved.
- **`scripts/install-client.sh`**: POSIX sh installer for Linux
  amd64/arm64 (Debian, Ubuntu, Arch, CachyOS). Downloads the signed release,
  verifies `SHA256SUMS` before installing to `~/.local/bin`, is idempotent
  (re-running updates), and hands the remaining flags to `setup`.
- Panel: **Connect machine** mints a PAT and prints the single install
  command; each rendered config gains **Download config**, which writes one
  Tier-0 file with the `# dyatel-forward:` directives.

### Changed
- `scripts/install.sh` is now `scripts/install-legacy.sh`: the v1
  gateway/node script stays available, but no longer competes with the v2
  client path for the obvious name.

## [v2.8.0] - 2026-11-29

### Added
- **`dyatelctl hosts export`**: one self-contained file (rendered config +
  `# dyatel-forward:` comments) that `up --config` consumes with no flags,
  no token and no API. `--offline` builds it from the local cache and
  `--with-key` substitutes the local BYOK key. Re-exporting is idempotent.
- **Offline-first client runtime**: `dyatelctl up` now caches the rendered
  config (`$XDG_CONFIG_HOME/dyatel/<host>.conf`, `.bak` rotation, `0600`) and
  the last known state (`$XDG_STATE_HOME/dyatel/<host>.json`, forwards and
  config digest). A boot with the control plane down starts from the cache,
  keeps forwarding and reconnects by itself; `--startup-timeout` bounds the
  probe so a dead server costs seconds, not a hung boot.
- `dyatelctl up <name>` resolves a host name from the cache before asking the
  API, so the human-readable form also survives an outage.

### Changed
- `dyatelctl up` re-fetches the **rendered config** on every poll, not just
  the forward list: endpoint, keepalive, PSK, peer and AmneziaWG obfuscation
  changes are applied to the live device with `IpcSet` (`Runner.ApplyConfig`).
  Only an address/MTU change restarts the in-process device, and then it
  re-opens the listeners without leaving the process.

### Fixed
- Control-plane failures during the poll no longer dump a multi-line nginx
  HTML page into the journal on every tick: error lines collapse to one
  readable, truncated line. Direct CLI errors keep the body verbatim.

## [v2.7.8] - 2026-11-29

### Fixed
- **`GET /tokens` listed revoked credentials**: `RevokeToken` soft-deletes
  (`revoked_at`), which is correct, but the list query did not filter on it, so
  a revoked token kept appearing as if it were live. Cleaning up three
  temporary tokens on production looked like it had failed when it had
  succeeded — the audit trail of a revoke belongs in `events`, not in the
  inventory of usable keys.

## [v2.7.7] - 2026-11-29

### Fixed
- **A host could not name the release it ran**: the deploy role built both
  binaries without `-ldflags`, so `dyatel-core --version` answered `dev` on
  every host — the one question that matters when production misbehaves after
  a deploy, and exactly what was missing during the v2.7.5/v2.7.6
  investigation. The version now comes from `git describe` of the checkout the
  role builds from, and the role proves the stamp on the target by running
  `--version` on both shipped binaries, failing the deploy if they disagree.

## [v2.7.6] - 2026-11-29

### Fixed
- **One fifth of new connections refused**: `applyForwards` flushed the DNAT
  chain at the start of every reconcile pass and refilled it *after* the slow
  `ufw allow` calls (~250ms each). Measured on production, the chain stood
  empty for ~1.7s of every 15s tick — **20.7% of new connections refused**,
  which reads like network packet loss and hides in plain sight. The firewall
  half now runs before the chain is touched, and both chains are rewritten only
  when their content differs, so a steady state issues no writes at all.
- `TestHostAddressPinning` no longer flakes when a parallel package wins the
  free octet between the scan and the insert: it walks to the next one.

## [v2.7.5] - 2026-11-29

### Fixed
- **A tunnel that handshakes and carries nothing**: `POST
  /hosts/{id}/consumer-key` accepted the *client's own* key as the consumer's.
  The proxy config then held two `[Peer]` blocks with one `PublicKey` and two
  different `AllowedIPs`; WireGuard keeps a single peer, so the handshake
  succeeded while every packet was dropped — and the client's rendered
  `Address` no longer matched the address the proxer routed to. The API now
  answers `409` when the consumer key equals the host's client key, and
  `RenderGWConfig` refuses to write such a config at all, so a row created
  before the guard surfaces as a reconcile error instead of a dead tunnel.
- Registering the same consumer key twice no longer reallocates the peer's
  tunnel address (it was silently renumbering a live peer on every retry).

## [v2.7.4] - 2026-11-29

### Fixed
- **Two long host names could share one interface**: the interface name is the
  host name next to a `wgd-`/`awd-` prefix inside the kernel's 15-character
  namespace, so `moscow-game-1` and `moscow-game-2` both became
  `awd-moscow-game`. `POST /hosts` now refuses the collision with `409` before
  allocating a port or an address, instead of creating a host that comes up
  dead with only a reconcile error to explain it.
- **A duplicate host name returned `500` with raw SQL**: `hosts.name` is
  unique, and the violation surfaced as a server error. It is a `409` now, like
  every other conflict.

### Added
- `RFC §3.3a` documents the four naming spaces (host, interface, config file,
  firewall/DNS tag) and the historical `awg-mc` / `wg-dyatel` prefixes the core
  deliberately does not manage.

## [v2.7.3] - 2026-11-29

### Added
- **A DNS name can belong to the host instead of one forward**:
  `POST /api/v1/hosts/{id}/dns` binds a name that resolves for **every** port
  the host publishes — `gsix.nada.mu:25502` and `gsix.nada.mu:19134` are the
  same machine because the name is an A record for the proxer and the port
  selects the service. Migration 0006 makes `dns_records.forward_id` nullable,
  adds `host_id`, and enforces `exactly one owner`; the name stays globally
  unique because Cloudflare holds one A record per name.
- `dyatelctl forwards dns list` now reports the scope (`host` / `forward`) and
  the owning id; the panel offers the host-level name next to the forwards.

## [v2.7.2] - 2026-11-29

### Fixed
- **A host could not exist without an invited consumer**: `POST /hosts`
  demanded `consumer_id` and the database rejected `consumer_id = owner_id`,
  so "I run a game server for myself" was impossible. Migration 0005 drops
  `no_self_trust`, and `consumer_id = owner_id` now means *no invitation*.
  The column stays `NOT NULL` (every join keeps working), `RoleOn` prefers
  owner so a self-consumed host shows the management form, `HostsByUser`
  lists it once, and `PATCH {"consumer_id": ""}` drops an invitation.

## [v2.7.1] - 2026-11-29

### Fixed
- **Consumers served nothing with `dyatelctl up`**: the command always pulled
  the *client* config and always served forwards from the local target host,
  which is the mirror image of the consumer's topology. `--side consumer` now
  fetches the consumer config and bridges the forwarded ports on the
  consumer's own machine across the tunnel to the client
  (`tunnel.Runner.BridgeLocal`, TCP only; an idle or closed bridge never
  outlives its tunnel). The client path is unchanged and remains the default.

### Changed
- **README (EN/RU) leads with the declarative v2 path**: control plane → panel
  → `dyatelctl up` → forwards, with the pre-v2 `scripts/install.sh` demoted to
  a documented legacy option instead of being the first instruction.
- **The transport table no longer advertises Xray VLESS as a working host
  transport**: the proxer-side renderer and `dyatelctl gen xray` exist, but
  `hosts create`, `dyatelctl up` and the panel do not offer it — the roadmap
  row says so now.
- **`docs/RFC-core.md` moved from `draft (phase 0)` to `implemented`**, with
  phases 2 and 3 marked done, the `--side` semantics documented and the
  xray-vless entry rewritten to describe what is actually reachable.

## [v2.7.0] - 2026-11-29

### Added
- **GitHub Releases with verifiable artifacts**: a `v*` tag now runs
  `release.yml` — the shared `release-precheck` gate (strict SemVer,
  `CHANGELOG` section, SSH tag signature, ancestry from `main`), the CI
  invariants replayed, then a release carrying `dyatelctl` for Linux, macOS
  and Windows (amd64 + arm64), `dyatel-core` for Linux, a reproducible panel
  bundle, the source archive, `SHA256SUMS`, an OpenTimestamps proof and
  Sigstore build provenance.
- **`dyatelctl version`** (and `--version`, `--json`), **`dyatel-core
  --version`** — the version is stamped into the binary at build time, so a
  deployed artifact can be verified against its tag without a database.
- **CI `cross-build` job**: the whole release matrix is compiled on every push
  and pull request, because release tags are immutable and a platform that
  only breaks on release day cannot be re-tagged.
- **CodeQL SAST** (Go + TypeScript) and the weekly **protection audit**
  through the shared `Danyanadamu/Workflows@v1` catalog, plus
  `.github/protection-expected.json` describing the real branch/tag rules.

### Changed
- Installing the client no longer needs a Go toolchain: the docs point at the
  published binaries, checksums and provenance.

## [v2.6.1] - 2026-11-29

### Fixed
- **Offline mode was unavailable**: `dyatelctl up --config file.conf` rejected
  its own documented form because the command demanded a `HOSTID`; managed
  mode now asks for it explicitly and offline mode runs without it. The
  command also honours its context, so it can be embedded and stopped
  programmatically.
- **UDP forwards leaked**: every tunnelled UDP flow kept a local socket and a
  reader goroutine forever. Idle flows are now reaped after
  `udpSessionIdle` (60s).
- **Half-closed TCP streams were truncated**: a client that closed its write
  side after sending the request could lose the response. Each direction now
  closes only its own write side and the relay waits for both.
- **`--endpoint` ignored in offline renders**: an explicit endpoint lost to
  `DYATEL_PUBLIC_IPV4` from the environment; the flag wins now.
- **`tunnel.PublicKeyOf` always failed**: it handed the hex form of a key to
  the curve math that expects base64.

### Added
- Panel onboarding shows the rootless `dyatelctl up` path next to
  `wg-quick`/`awg-quick`, for both the client and the consumer side.
- Tests: UDP forward end to end for both transports, session reaping, public
  key derivation, endpoint precedence over the public IPv4, offline CLI mode.

## [v2.6.0] - 2026-11-29

### Added
- **Rootless client `dyatelctl up`**: the tunnel now runs inside the CLI on an
  embedded `amneziawg-go` device with a gVisor `tun/netstack`, so a machine
  behind NAT needs no root, no `/dev/net/tun`, no `wg-quick` and no firewall
  changes — for both WireGuard and AmneziaWG (the same engine speaks stock WG
  when no obfuscation knobs are present). `up` pulls the rendered config and
  the forwards from the API, re-syncs them every `--poll` tick, falls back to
  the last known set when the API is unreachable, and keeps working offline
  from a file (`--config` + `--forward`, the Tier-0 path). Forwards are
  bridged to `127.0.0.1:<target_port>` for TCP and UDP.
- `dyatelctl hosts keygen`-style flow stays BYOK: `--key FILE` feeds the local
  private key, and the daemon still never sees it.

### Changed
- **Rendered `Endpoint` is the proxer's direct IPv4** (`DYATEL_PUBLIC_IPV4`),
  falling back to `DYATEL_PUBLIC_ENDPOINT` only when no address is configured.
  Client machines behind a fake-IP DNS proxy (Clash/Mihomo hands out
  `198.18.0.76` for `api.nada.mu`) or with AAAA-first resolvers previously
  sent handshakes into a dead path.

## [v2.5.0] - 2026-11-29

### Added
- **Reboot-safe plain WireGuard**: `dyatel_core` deploys
  `/etc/modules-load.d/60-ansible-dyatel.conf` and loads the `wireguard`
  module explicitly. The daemon runs with `ProtectKernelModules=true`, so
  after a reboot it could not autoload the module while `ip link add
  wgd-* type wireguard` ran — plain-WG hosts stayed down while userspace
  AmneziaWG (`type tun`) kept working. Uninstall removes the drop-in.

### Changed
- **AmneziaWG is the default transport** in every surface: `POST /api/v1/hosts`
  without `transport`, `dyatelctl hosts create` without `--transport`, and the
  panel form. Plain WireGuard stays first-class via an explicit
  `--transport wireguard`.
- **Canonical role names across API, CLI, panel and docs**: `client` is the
  NAT-behind machine being published (host owner), `consumer` is the invited
  private peer. Config endpoints are now
  `GET /api/v1/hosts/{id}/config/client` (was `/config/proxer`) and
  `GET /api/v1/hosts/{id}/config/consumer` (was `/config/client`);
  `/status` reports the peer under the key `client` (was `proxer`).
- **CLI**: `dyatelctl hosts config <id> client|consumer` (was
  `proxer|client`), `status` columns `CLIENT`/`CONSUMER`, `gen wireguard`
  defaults to `amneziawg` and renames `--proxer-pubkey` to `--client-pubkey`
  (consumer key is `--consumer-pubkey`). `gen` now derives default tunnel
  addresses from the transport's own network pair.
- **Panel**: EN/RU labels follow the roles (client/consumer instead of
  proxer/client for host sides), config buttons and onboarding match the new
  endpoints, and onboarding instructions are generated for both sides.
- **Docs**: `AGENTS.md`, `RFC-core.md` (§1.1 roles, addressing, endpoints),
  `docs/{en,ru}/attach-your-machine.md`, both READMEs.

## [v2.4.0] - 2026-11-27

### Added
- **Cloudflare DNS sync**: `A`/`AAAA` records for forward hostnames are
  converged from `dns_records` by the reconcile loop (`DYATEL_CLOUDFLARE_TOKEN`,
  `DYATEL_DNS_ZONE`, explicit `DYATEL_PUBLIC_IPV4/_IPV6`). Mutations sync
  immediately; a drift check runs every `DYATEL_DNS_SYNC_SEC` (300s), and
  `_dns` in `/status` plus `dyatelctl status` report the last attempt.
- **DNS ownership guard**: records are tagged with a `dyatel ` comment prefix;
  foreign records are never overwritten, stale duplicates of one type are
  collapsed, and pruning only touches this node's `A`/`AAAA` records.
- **Bilingual panel**: the web UI auto-detects EN/RU from the browser, keeps
  the choice in `localStorage`, and has a header toggle; hosts, status, tokens
  and the audit feed are fully localized.
- **Panel host management**: edit hosts in place (`PATCH`), register a
  consumer BYOK public key, copy transport-specific onboarding commands for
  WG/AWG, bind DNS names to forwards, and trigger a reconcile pass.
- **CLI parity**: `dyatelctl forwards dns list|set|rm` and a human-readable
  `dyatelctl status` table (transport, handshake age, rx/tx per peer).

### Fixed
- **Identity header no longer trusted by default** (`X-Dyatel-Sub`): any client
  that could reach the API was able to assert an arbitrary identity, including
  a name from the Authentik admin group, and be provisioned as an admin. The
  path now requires `DYATEL_TRUST_SUB_HEADER=true`, and the panel vhost always
  forwards the header empty.
- **DNS conflicts are 409**: binding a hostname already bound to another
  forward no longer leaks a Postgres unique-violation as `400`.
- **Status surfaces loop errors**: `_error` and `_dns` are included in
  `/status`, so the panel and CLI show reconcile/DNS failures instead of
  silently rendering an empty banner.
- **Ansible**: the core environment file is deployed with `no_log`, so the
  Cloudflare token never appears in play output or diffs.

## [v2.3.5] - 2026-11-27

### Fixed
- **Orphan AWG userspace and config cleanup**: `pruneOrphans` now tears down
  orphan userspace `amneziawg-go` `tun` interfaces (`awd-*`), stops and resets
  their transient `dyatel-awg-*` systemd units, and removes stale rendered
  `wgd-*`/`awd-*` `.conf` files for deleted or suspended hosts while keeping
  active hosts' configs intact.
- **IPv6 NAT chain pruning**: `pruneOrphans` now cleans up orphan `ip6tables`
  `DYATEL-*6` and `DYATEL-*-po6` NAT chains and removes their `PREROUTING` /
  `POSTROUTING` jumps alongside IPv4 `iptables` chains.
- **Degraded-mode loop wiring**: `Reconciler.pass` now invokes
  `ensureFromDisk` when the control-plane database is unreachable so active
  rendered configs are restored on reboot while deleted/suspended configs stay
  absent.
- **Trusted-sub display name preservation**: `Store.CreateUser` no longer
  overwrites an existing human `display_name` when `X-Dyatel-Sub` (or an OIDC
  claim without `name`/`preferred_username`) supplies `authentik_sub` as a
  fallback name, while still upgrading a bare `sub` fallback once a real name
  arrives.

## [v2.3.4] - 2026-11-27

### Added
- **Environment-separated staging networks**: staging runs in
  `10.66.67.0/24` + `fd66:67::/64` (AWG `10.77.78.0/24` + `fd77:78::/64`).
  tiny is attached to both environments, and with a shared subnet the second
  tunnel to come up stole the `...1/32` gateway route from the first - the
  production path went black while staging looked healthy. Production keeps
  `10.66.66`/`10.77.77`.
- **AmneziaWG as the working transport on filtered routes**: plain WireGuard
  between the park's hosts stops passing data (bare UDP and TCP do not), while
  AWG's obfuscated framing passes and holds. The core nodes now get the AWG
  userspace toolkit through `playbooks/dyatel_awg_toolkit.yml`, and a host can
  run WG and AWG side by side (verified: two tunnels to the same peer, `200`
  on both, IPv4 and IPv6).

### Fixed
- **Gateway address self-heal**: an interface keeps the address it was created
  with, so after a network change the gateway stayed on the old subnet while
  peers moved - packets left with a stale source and the peer dropped them.
  The loop converges the interface to the transport's gateway pair and removes
  stale addresses from daemon-owned interfaces.
- **Idempotent deploys**: `go build` now runs with `-buildvcs=false`; with VCS
  stamping a commit between two no-op runs changed the binary checksum and
  bounced the daemon.
- **Pins no longer rejected**: the reserved block was `.1-.15`, which made the
  requested `.6`/`.7` impossible. Only `.1` belongs to the gateway.
- **Authentik SPA OIDC login**: `internal/auth` now validates bearer tokens
  against Authentik's `/application/o/userinfo/` endpoint (preserving
  `/introspect/` compatibility), `dyatel_core` defaults to `userinfo/` and the
  `authentik Admins` group, and `web/src/App.tsx` surfaces OIDC callback errors
  instead of swallowing them silently.

## [v2.3.0] - 2026-11-26

### Added
- **Per-node addressing (migration 0003)**: tunnel addresses and transport
  ports are unique per gateway, not fleet-wide, so berg and glacier may hand
  out the same number to the same peer - it dials them separately and the
  reply route is chosen by destination. Public ports are unique per node too,
  closing a latent DNAT race where two hosts on one gateway could steal each
  other's traffic (`forwards.node` denormalised for the constraint).
- **Pinned addresses and ports**: `preferred_ipv4`, `preferred_ipv6`,
  `preferred_port` on host creation (`dyatelctl hosts create --preferred-*`).
  Pins are validated against the transport's network, the reserved gateway
  block (.1-.15) and the node's allocations, so a duplicate fails loudly
  instead of silently landing on another peer. Pools still bound automatic
  allocation only, which is what makes a memorable 6666/7777 possible.
- **Per-transport tunnel networks**: `DYATEL_TUNNEL_V4_WG/_V6_WG` and
  `_V4_AWG/_V6_AWG` (defaults `10.66.66.0/24`+`fd66:66::/64` and
  `10.77.77.0/24`+`fd77:77::/64`). One peer can now hold symmetric addresses
  on both transports without AllowedIPs or reply routes colliding.
- **IPv6 ingress for forwards**: a parallel ip6tables DNAT/MASQUERADE pair
  against the host's inner v6 address. v6 players were previously refused
  because only the v4 half of the pipeline existed; NAT stays inside its own
  family (v6-to-v4 is NAT64, not DNAT). Verified end to end on staging: a v6
  request lands in the proxer's log as `fd66:66::1`.
- **Placement on another node**: `node` on host creation (admin only), so the
  single management surface can add a lightweight proxer node's hosts without
  hopping to that node's daemon.
- **Degraded data plane**: the pool connects lazily, migration retries in the
  background, and the reconcile loop re-asserts rendered configs from disk
  when the database is unreachable. A node rebooting during a control-plane
  outage no longer comes up dark.

### Changed
- **AWG pins its inner MTU to 1280**: obfuscation eats headroom and IPv6 has
  a hard 1280-byte floor (RFC 8200), so guessing from the underlay produced
  silent loss on obfuscated links. WG keeps automatic MTU.
- **Address rebase (migration 0004)**: existing hosts move into the new
  per-transport networks with their host part preserved, keeping BYOK keys,
  PSKs and gateway keypairs intact.
- **Offline rendering starts at the host block**: `dyatelctl gen` renders the
  first allocatable address (.16 by default) instead of .2, which now belongs
  to the reserved gateway block.

### Fixed
- `store.Open` no longer pings on startup: pgxpool is lazy by design and the
  ping turned a database outage into a dead data plane.

## [v2.2.0] - 2026-11-25

### Added
- **PAT lifecycle in the API and CLI (RFC §3.2)**: `POST/GET/DELETE
  /api/v1/tokens` mint, list and revoke personal access tokens
  (`dyatel_<32 bytes base64url>`). The plaintext secret is returned once
  and never stored — the daemon keeps a SHA-256 digest, because a
  256-bit random secret has no dictionary to attack and the digest must
  stay indexable for auth. `dyatelctl tokens create|list|rm` covers the
  same surface, so scripts no longer need the break-glass admin pair.
- **Post-creation host edits (RFC §5)**: `PATCH /api/v1/hosts/{id}` and
  `dyatelctl hosts edit` change the recorded endpoint, keepalive and the
  invited consumer. BYOK keys stay immutable on purpose: a half-rotated
  keypair has no valid state, so key rotation is delete-and-create.
- **User directory and audit feed**: `GET /api/v1/users?q=` powers
  consumer invitations by display name instead of a raw UUID, and
  `GET /api/v1/events?limit=` exposes the audit trail (`dyatelctl
  users list`, `dyatelctl events`) — scoped to the caller's own actions,
  full feed for admins.
- **`POST /api/v1/reconcile`** (and `dyatelctl reconcile`): force a loop
  pass instead of waiting up to the tick interval.
- **Panel: tokens, activity and onboarding**. New tabs manage PATs
  (with a one-time reveal block), render the audit feed, and hide the
  admin-only drift report from regular users. Registering a host now
  picks the consumer from the searchable directory, and proxer cards
  spell out the exact `wg genkey` → `config` → `wg-quick up` bring-up
  commands with a copy button.
- **`store.User` wire contract**: canonical snake_case JSON tags with
  `authentik_sub` excluded (`json:"-"`), so the directory endpoint cannot
  leak an internal identity key.

### Fixed
- **`last_used_at` poisoned by every PAT request**: the auth path updated
  the timestamp for every token the user owned instead of the one that
  authenticated. `TouchToken` now scopes the update to the presented
  token.
- **Permissions matrix drift (RFC §4)**: the implementation requires the
  **owner** to publish forwards (the person who owns the machine and its
  firewall decides what is exposed), while the document still said
  consumer. The RFC now matches the code, which is also what the panel,
  CLI and the v2.2.0 acceptance path assume.

### Deferred
- DNS records for forwards (Cloudflare upsert, RFC §3.5/§6). Forwards are
  consumed by `IP:port` on the gateway; the `dns_records` table and the
  zone knob already exist so the feature lands without a schema change.

## [v2.1.2] - 2026-11-22

### Fixed
- **Consumer tunnel routes in the reconcile loop (`internal/reconcile`)**: the core installed only the proxer-side route (`ip route replace <host-tunnel-ip> dev <iface>`), so replies to a dial-in consumer left via the default route and died on the LAN — on the test bed the consumer saw a healthy handshake in both directions with every echo request silently lost (`ip route get <consumer-ip>` resolved via `enp5s0`). The loop now installs explicit /32 and /128 routes for the proxer and consumer tunnel IPs of every active host, making the core↔consumer data path real (handshake + echo verified on test).

### Changed
- `ots-cron.yml` switched to the shared catalog stub (`Workflows/ots.yml@v1` + explicit `permissions: contents: write`), eliminating the inline OpenTimestamps job drift; note for the operator: the `BTC_GETBLOCK_KEY` secret is expected in the repository settings (the oracle degrades to single-source with a warning when it is absent).

### Scope note (MVP rollout)
- Production rollout (glacier) ships core + panel; the proxer-side attach (berg node toolkit + forwards) and the panel-driven host management are the next milestone — the API surface is unchanged, so clients registered today keep working.

## [v2.1.1] - 2026-11-15

### Added
- **MIT License (`LICENSE`)**: Added standard permissive open-source license.
- **Example YAML Inventory (`ansible/inventory.example.yml`)**: Added sanitized reference inventory with placeholder domain and connection variables.

### Changed
- **Commit Signing Keys (`.allowed_signers`)**: Restricted `.allowed_signers` strictly to the primary OpenSSH signing key (`danya-git`, `SHA256:zUV6/z1GQKLalAt6WIBOIwgS5TdaQovUVkR+7ItwbZc`), removing secondary and infrastructure keys.
- **Privacy & Inventory Sanitization**: Untracked private production inventory from version control, updated `.gitignore` to match all production and staging inventory patterns.
- **Release Automation (`scripts/release-check.sh`)**: Hardened SemVer tag detection with `--match 'v*'` to prevent collisions with OpenTimestamps proof tags.
- **Documentation**: Expanded bilingual navigation guides in `docs/en/` and `docs/ru/`.

## [v2.1.0] - 2026-11-13

### Added
- **Production inventory (`ansible/inventory.production.yml`)**: Glacier production core node — local PG 15 (`db_manage` one-shot), reuse of the system Xray binary (26.10.31, role skips download when present), `nada.mu` base domain. Masquerade mode stays per-host state in the DB (`params.mode`) set via `dyatelctl`, never Ansible. Panel vhost serves 443 directly (no berg SNI multiplexer): `dyatel_panel_nginx_behind_xray: false` keeps the public HTTPS listener, `dyatel.nada.mu` SPA + same-origin `/api/v1/` proxy.

## [v2.0.0] - 2026-11-13

### Changed
- xray-vless masquerade modes, ported from the Infra Glacier/Floe pattern
  (`hosts.params.mode`): `tls` (default, Floe) keeps xray on the public
  pool port with real TLS plus an optional `fallback host:port` decoy to a
  real local site; `nginx` (Glacier) moves xray to `127.0.0.1` only with
  plain VLESS over WebSocket (`ws_path` masquerade inside the real vhost
  URL space, `public_port` default 443), TLS terminated by the operator's
  nginx — the rendered config carries a `proxy_pass` hint for the vhost
  location. All server inbounds get `sniffing.destOverride
  ["http","tls","quic"]`; client configs dial the masquerade vhost in
  nginx mode instead of the pool port. REALITY rejection and BYOK cert
  placeholders are unchanged; WARP egress, mail-port blocks and DoH DNS
  from the source pattern are deliberately not ported.

### Fixed
- Core API wire format: `store.Host`/`store.Forward` carried no json tags,
  so the daemon emitted Go-default PascalCase (`ID`, `OwnerID`, ...) while
  the panel CLI expected snake_case — every host id decoded as `undefined`
  and follow-up calls failed with `bad id`. Added canonical snake_case tags
  (`json:"-"` on the private/PSK material so it can never leak onto the
  wire) and updated the CLI wire structs and fixtures to match.
- Panel Authentik sign-in button did nothing: `issuer_mode: per_provider`
  means discovery lives at `/application/o/dyatel/.well-known/...`, not at
  the bare authority, so the baked `https://auth.<domain>` root returned an
  HTML page, discovery parsing rejected, and the swallowed rejection looked
  like a dead button. Authority now points at the per-provider issuer path,
  and sign-in/callback failures surface in the login UI instead of being
  dropped.

### Added
- Web panel (`web/`): React 18 + Vite + strict TypeScript SPA served as
  static assets by nginx, talking to the core over the same-origin
  `/api/v1/` mount (no CORS, no separate API hostname — the wildcard
  certificate covers exactly one DNS label, so `api.<domain>` aliasing
  is dropped entirely). Views for proxers (hosts, forwards, consumer
  registration) and clients (forward list, rendered configs).
- Authentication in the panel: Authentik OIDC authorization-code flow
  (public client, `access_token` persisted in sessionStorage) with a
  Basic fallback-admin login validated against `/me` before persisting.
- Ansible role `dyatel_panel`: build-and-ship path mirroring
  `dyatel_core` (npm build on the control host, dist to
  `/var/www/dyatel-panel`), nginx vhost behind the berg L4 SNI
  multiplexer (loopback bridge + PROXY protocol v2 real IPs), paired
  `panel.yml` / `panel_uninstall.yml` playbooks with stale-asset pruning.
- Authentik blueprint entry (Infra) for the `dyatel` application with a
  single strict redirect URI `https://dyatel.<domain>/`; Vaultwarden sync
  item for the core fallback admin points at the same origin.

### Added
- `dyatelctl gen`: offline config rendering, making Tier 0 literal — a
  proxer deploys themselves with just the ansible playbook plus `gen`,
  no daemon, no PG, no Authentik (those stay a Tier-1 convenience).
  `gen wireguard` renders berg/proxer/client wg-quick configs
  (wireguard or amneziawg, fresh PSK + berg keypair by default), `gen
  xray` renders the berg aggregate, the proxer note and the client
  dokodemo-door config from a `public:target[:proto]` forwards spec
  (`--mode/--ws-path/--public-port/--fallback` pick the masquerade).
  Enablers: wg keypair/PSK generation moved from reconcile into the
  Tier-0 transport package (`wireguard.GeneratePSK` /
  `GenerateKeypair`), and `config.LoadForRender` exposes the
  env-driven defaults (nets, port pools, endpoint) without the DSN
  requirement — the CLI never imports reconcile internals, only pure
  transport renderers.
- xray-vless berg bring-up: the reconciler now renders one aggregate
  xray config per node (`RenderServerConfigMulti`, one vless inbound per
  host, single freedom outbound), compares it byte-wise to the on-disk
  `/etc/xray/dyatel.json` and atomically rewrites + restarts `xray@dyatel`
  only on diff; an empty host set stops the unit (and a live-but-stopped
  unit is started back), so suspended hosts drop out of the aggregate and
  lose their UFW allow in the same pass. Reality is rejected at parse
  time everywhere: VLESS runs strictly as a TLS masquerade (Reality is
  unusable in Russia). BYOK stays: without `cert_file`/`key_file` the
  config embeds PEM placeholders for the operator to substitute on the
  berg, so the core never holds TLS private keys.
- Ansible role `dyatel_core`: pinned xray release install (only when
  the binary is absent; never removed on uninstall since xray may be
  shared with other instances on the host), `xray@dyatel` template unit
  (enabled but not started — the core starts it once it has rendered a
  valid aggregate config), paired uninstall of unit + config, and
  `DYATEL_XRAY_CONFIG_PATH`/`DYATEL_XRAY_SERVICE` env plumbing.

## [v1.1.0] - 2026-11-13

### Added
- `dyatelctl` CLI (cobra + carapace completions): `me`, `status`, `hosts`
  (`list|create|show|rm|state|register-consumer-key|config proxer|client`),
  `forwards` (`list|create|rm`) — the first real consumer of the
  `/api/v1` daemon API, proving the core surface is usable without
  daemon internals. `--json` passthrough, `--out FILE` (mode 0600) for
  client configs, `DYATEL_*` env fallbacks.
- `internal/client`: thin HTTP transport for the daemon API (Bearer PAT
  wins over Basic fallback admin); `APIError` surfaces daemon
  plain-text error bodies verbatim; no imports of reconcile/store/auth.
- Ansible role `dyatel_core` ships `dyatelctl` alongside the core binary
  (same checksum-gated build-and-ship path).
- Proxer-side UFW contract for AmneziaWG replies, documented in RFC §6
  after the live awg-smoke run (gw replies source from the gw LAN
  address; consumer-side UFW must allow them from both paths).
- `xray-vless` transport (RFC §3.4a): typed config renderer with plain
  TLS masking only — Reality is rejected at params parse time and every
  output path is asserted Reality-free. `dyatelctl hosts config proxer`
  returns an ops note (no per-forward config on the leg), `client`
  renders dokodemo-door inbounds + routing rules per forward. UUID
  injection at create, BYOK cert placeholders by default.
- Reconcile opens `listen_port/tcp` for `xray-vless` hosts (the pool
  allocates from 5200-5299/tcp) and skips tunnel-interface provisioning
  entirely: xray terminates the leg, the protocol carries the
  destination, no NAT/DNAT needed.

### Fixed
- `POST /hosts/` responses now carry the initial `state` ("active"):
  the insert hard-codes it but RETURNING only filled ID, so the
  serialized host lost it.

### Fixed
- Empty API collections serialize as `[]` instead of `null`.
- Reconcile masquerades forwarded traffic to the gw tunnel IP
  (per-iface `DYATEL-<ifname>-po` chains off POSTROUTING).
- Consumer-only AWG hosts render without berg-side key material;
  userspace `amneziawg-go` fallback and tool dispatch in `Status`.

## [v1.0.1] - 2026-11-13

### Fixed
- Gateway role now reconciles UFW route rules: forward rules pointing at
  obsolete client IPs (left over from deployments with different
  `dyatel_gateway_*_client_ip` overrides) are removed automatically on every
  run of the WireGuard and AmneziaWG transport modules.
- Gateway teardown (`dyatel_gateway_state: absent`) now removes all Dyatel
  UFW route rules, including stale ones, instead of leaving them behind.
- `ansible.cfg` collections path no longer references the stale
  `/Projects/Infra/collections` checkout location; `collections_path` now
  points at the canonical `/root/.ansible/collections` install root.
- The duplicate `ansible/ansible.cfg` is aligned with the root config and
  now also sets `collections_path`, so runs started from `ansible/` resolve
  `community.general` identically.

### Changed
- `scripts/install.sh` now detects the system package manager (apt,
  pacman, dnf) instead of assuming apt, so gateway/node bootstrap works
  on Debian, Arch-based, and RHEL-based hosts.

## [v1.0.0] - 2026-11-10

### Added
- Multi-transport NAT traversal and game proxy suite for self-hosted dedicated servers.
- High-performance WireGuard L4 forwarding module (`wg-dyatel`) with sub-millisecond latency.
- AmneziaWG obfuscated transport module (`awg-dyatel`) powered by userspace `amneziawg-go` for DPI/TSPU evasion.
- Kernel-space TCP MSS clamping (`TCPMSS --clamp-mss-to-pmtu`) eliminating MTU fragmentation over UDP tunnels.
- Dual-stack IPv4 DNAT and direct routed IPv6 forwarding.
- Strict perimeter firewall isolation rules preventing client nodes from accessing host management ports or private subnets.
- Standalone one-click zero-dependency installer (`scripts/install.sh`) supporting `--role gateway` and `--role node`.
- Modular, pluggable Ansible roles: `dyatel_gateway` and `dyatel_node`.
- Turnkey deployment playbooks: `site.yml`, `gateway.yml`, `node.yml`, `uninstall.yml`.
- Standard project baseline with OpenTimestamps cryptographic anchoring.
- Bilingual documentation in English (`README.md`) and Russian (`README.ru.md`).

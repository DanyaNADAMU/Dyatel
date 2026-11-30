# RFC: Dyatel Core — declarative L4 game proxy control plane

- Status: **implemented** (phases 1, 1b, 2 and 3 shipped; see §10)
- Target release: v2.0.0
- Last reviewed against: v2.7.1
- Authors: Danya, agent
- Supersedes: none (adds a control plane on top of the v1 Ansible-only deploy)

## 1. Summary

Dyatel today is a single-purpose Ansible deploy: one gateway (berg),
one WireGuard client (the user's home server), one forwarded game port.
Every change is a manual `ansible-playbook` run with extra-vars.

This RFC defines **dyatel-core**: a small Go control plane that owns the
tunnel topology declaratively. Desired state lives in Postgres
(database `dyatel`); a **reconcile loop** renders and applies
`wg` peers, UFW rules, and Cloudflare DNS records. Human interfaces
(CLI `dyatelctl`, later a web panel) are thin clients over the core API.
The v1 Ansible roles are frozen at v1.0.1 and shrink to bootstrap-only.

Nothing in this RFC introduces a new database server, an authentication
stack, or a web framework: Postgres is the existing `postgresql@17-main`
cluster on **glacier** (Infra AGENTS.md §15), identity is Authentik
(also glacier), DNS is the existing Cloudflare zone, TLS is the
existing **nginx** (AGENTS.md §11) — no new reverse proxy.

Core language is **Go**, CLI is Go (cobra), panel is React+Vite+TS.
Rationale in §12.

### 1.1 Roles (canonical names)

| role | who it is | what it runs |
|---|---|---|
| **Server** (`сервер`) | control plane | PostgreSQL `dyatel` + the web panel (Authentik beside it) |
| **Proxer** (`проксер`) | public-address gateway | `dyatel-core`: terminates WG/AWG/VLESS, owns UFW/NAT/DNS, forwards public ports into a tunnel |
| **Client** (`клиент`) | NAT-behind machine the traffic is proxied to | only `wg-quick`/`awg-quick` and its own private key; owns the host row |
| **Consumer** (`потребитель`) | optional invited second user | its own BYOK peer dialing the same tunnel for private access |

One machine may hold several roles (production `glacier` is Server **and**
Proxer today). The core keeps a single host entity and never invents separate
subsystems for the roles.

## 2. Requirements

1. A registered user (Authentik) can register their server as a
   **host** (WireGuard peer behind berg).
2. A host has exactly one **owner** and exactly one **consumer**
   (a different user the owner trusts). No fan-out.
3. The **consumer** chooses which ports of the host to forward through
   berg and names them (`mc1.dyatel.example`).
4. DNS records are plain `A`/`AAAA` entries in the Cloudflare zone
   pointing at berg; the name is cosmetic, the proxy is L4.
5. The system is fully usable **without any UI**: core API + CLI.
6. Core applies state itself (`wg set`, `ufw`) — no Ansible in the
   data path. Ansible remains for server skeleton only (§9).
7. No backward compatibility with the v1 manual deploy: first
   reconcile **replaces** the hand-rolled `wg-dyatel.conf` and UFW
   rules (§8).
8. Reconcile is idempotent: drift (manual edits, reboot, lost rules)
   self-heals within one loop tick.

## 3. Data model

Postgres database `dyatel` on the existing instance. Migrations via
golang-migrate, files in `migrations/`.

### 3.1 users

| column | type | notes |
|---|---|---|
| id | uuid pk default gen_random_uuid() | |
| authentik_sub | text not null unique | OIDC `sub` claim; null for the break-glass admin |
| display_name | text not null | from Authentik profile |
| is_admin | bool not null default false | synced from the Authentik admin group on every login/token check |
| created_at | timestamptz not null default now() | |

Users are **provisioned lazily**: first successful token validation
inserts a row.

**Admins**: two sources, unioned.
1. **Authentik group membership** (config: `authentik_admin_group`):
   on every successful OIDC/PAT auth the core re-checks group
   membership via the Authentik token introspection / userinfo and
   syncs `is_admin` — removal from the group revokes admin on the
   next request.
2. **Break-glass admin** (works when Authentik is down): a single
   login + argon2id hash in the core env file
   (`DYATEL_FALLBACK_ADMIN_USER` / `..._HASH`), validated by the
   core itself, bypassing OIDC entirely. The panel offers both
   login methods. No DB row is needed; audit events mark auth
   method (`oidc` vs `fallback`).

Admin powers (moderation): list **all** hosts/forwards/users,
suspend/unsuspend any host, delete any object, read the full event
log. Admins act on top of §4, they do not replace owner/consumer
trust — they police it.

### 3.2 tokens (PAT)

| column | type | notes |
|---|---|---|
| id | uuid pk | |
| user_id | uuid not null references users | |
| secret_hash | bytea not null unique | sha256(token) — 256-bit random secret, lookup must stay exact |
| label | text not null | shown in CLI as `laptop`, `vps` |
| scope | text not null default `full` | `full` or `host_read` (migration 0007) |
| host_id | uuid null references hosts | set iff `scope = host_read`; `ON DELETE CASCADE` |
| created_at / last_used_at / revoked_at | timestamptz | |

Token format: `dyatel_<32 bytes base64url>`; only the hash is stored.
CLI sends `Authorization: Bearer dyatel_…`.

**Scopes.** `full` is the account credential: the panel, `dyatelctl` admin
commands and ops use it. `host_read` is the runtime credential of one client
machine (`~/.config/dyatel/env`): it may only `GET` its own host, that host's
rendered config and its forwards, plus `/me` and the filtered host list. Any
other method or path is `403`, even when the token's owner is an admin — scope
belongs to the credential, not to the person. The pairing `full ⇒ host_id
NULL`, `host_read ⇒ host_id NOT NULL` is a `CHECK`, so a malformed token
cannot exist.

**Trusted identity header** (`X-Dyatel-Sub`): an optional path for a
fronting proxy that authenticates users itself (nginx `auth_request`,
`oauth2-proxy`). It is **disabled unless `DYATEL_TRUST_SUB_HEADER=true`**,
because the header is plain text and attacker-controlled: honouring it by
default lets anyone who can reach the API sign in as anyone, including a
name from the Authentik admin group. A proxy that enables it must also
strip the header from inbound requests; the shipped panel vhost always
sends it empty.

### 3.3 hosts

| column | type | notes |
|---|---|---|
| id | uuid pk | |
| name | text not null unique | `[a-z0-9-]{2,32}`, used in DNS labels |
| owner_id | uuid not null references users | who runs the **client** machine |
| consumer_id | uuid not null references users | the invited **consumer** peer; `consumer_id = owner_id` means **no invitation** (single-owner host, migration 0005) |
| wg_public_key | text not null | client peer key — **supplied by the client (BYOK), never core-generated** |
| wg_preshared_key | text not null | generated at insert (core; shared secret of the pair) |
| gw_private_key | text not null | proxer-side keypair for this host, core-generated |
| gw_public_key | text not null | handed to the client and the consumer |
| tunnel_ipv4 | inet not null unique | `10.66.66.x/32` (WG) / `10.77.77.x/32` (AWG), unique per node |
| tunnel_ipv6 | inet not null unique | `fd66:66::x/128` (WG) / `fd77:77::x/128` (AWG), unique per node |
| endpoint | text | recorded dial-in `host:port` of the client (dynamic/NAT, may be null) |
| transport | text not null default 'wireguard' | `wireguard \| amneziawg \| xray-vless` (§3.4a) |
| listen_port | int not null unique | proxer-side listen port, allocated by core per host |
| params | jsonb not null default '{}' | transport-specific knobs |
| keepalive | int not null default 25 | |
| state | text not null default 'active' | `active \| suspended` |
| created_at / updated_at | timestamptz | |

Tunnel IPs are allocated from a free list inside the transport's network pair
(v2.3+: `10.66.66.0/24` + `fd66:66::/64` for WireGuard, `10.77.77.0/24` +
`fd77:77::/64` for AmneziaWG; staging uses its own disjoint pairs). `.1` is the
gateway on the proxer; other addresses are first-fit from `host_ip_min` upward
so memorable pins stay possible.

### 3.3a naming: host, interface, machine

Four different names describe one deployment, and they are not
interchangeable.

| space | example | set by | rules |
|---|---|---|---|
| **host name** | `gsix` | the user, at creation | `[a-z0-9-]{2,32}`, globally unique (`hosts.name`) |
| **interface name** | `awd-gsix` | `wireguard.InterfaceName` | `wgd-`/`awd-` + the host name, capped at **15** (the kernel's `IFNAMSIZ-1`); the name is cut, not hashed |
| **config file** | `/etc/wireguard/awd-gsix.conf` | derived from the interface | — |
| **firewall/DNS tag** | `Dyatel host=gsix`, `dyatel node=<n> host=<id>` | derived | comment-based ownership |
| **machine name** | `tiny`, `glacier`, `berg` | `Infra` inventory | outside the model entirely |

The prefix encodes the **transport**, not the role: `wgd-` is plain WireGuard
(kernel module), `awd-` is AmneziaWG (userspace `amneziawg-go` on a tun
device). `pruneOrphans` uses the prefix as its ownership marker, so the format
is a contract.

Because a 32-character host name is cut to 11 next to a 4-character prefix, two
long names can map to one interface (`moscow-game-1` and `moscow-game-2` both
become `awd-moscow-game`). `POST /hosts` refuses that with `409` before
allocating a port or an address: a silently truncated name would create a host
that comes up dead with only a reconcile error to explain it.

**Historical prefixes** (not managed by the core):

| generation | names | owner |
|---|---|---|
| v1 Ansible `mc_gateway` | `awg-mc`, `wg-mc` | `Infra/roles/mc_gateway` |
| v1 Dyatel `dyatel_gateway` | `awg-dyatel`, `wg-dyatel` | frozen role |
| v2 core | `awd-<host>`, `wgd-<host>` | `reconcile` |

An interface from an older generation is left untouched by `pruneOrphans`
(it only owns `wgd-*`/`awd-*`) and is removed by the Ansible role that created
it. A host whose name still carries the old transport suffix (`tiny-awg`) is
only a name: the transport it uses is `hosts.transport`, never the string.

Constraint `owner_id = consumer_id` marks a single-owner host (migration
0005); any other pair is a real invitation.

### 3.4 forwards

| column | type | notes |
|---|---|---|
| id | uuid pk | |
| host_id | uuid not null references hosts | |
| public_port | int not null check (1–65535) | port on berg |
| target_port | int not null | port on the host |
| proto | text not null check (proto in ('tcp','udp')) | |
| label | text not null | e.g. `minecraft` |
| created_at | timestamptz | |

Unique `(host_id, public_port, proto)`. **Created by the client** (the
machine being exposed); see the permission matrix in §4.

### 3.4a transports (multi-tunnel support)

Dyatel is transport-pluggable. Each **host** picks exactly one
transport and gets a **dedicated listen port on berg**, allocated
from a core-managed pool (like tunnel IPs):

| transport | listen port pool | applier on berg | notes |
|---|---|---|---|
| `wireguard` | 51820–51899/udp | `wg syncconf` | default, phase 1 |
| `amneziawg` | 51900–51999/udp | `awg syncconf` | phase 1b; same schema, AWG obfuscation fields in `hosts.params jsonb` |
| `xray-vless` | 5200–5299/tcp | xray API/grpc | phase 2; host row carries UUID+TLS params; forward = routing rule |

A port may be **pinned** out of the pool by the operator: `preferred_port`
(`POST /hosts`, `dyatelctl setup --preferred-port`, installer `--port`) wins
when it is a real port (1024–65535) and free on that node. Canonical pinned
values are `6666/udp` for WireGuard and `7777/udp` for AmneziaWG. Because a
port is unique per node, a pinned port means one client per transport per
proxer; the pool stays the default so a node with several clients keeps
working.

Tunnel addressing is per transport: each transport may live in its own
network pair (`DYATEL_TUNNEL_V4_WG/_V6_WG`, `_V4_AWG/_V6_AWG`), so a peer can
hold symmetric addresses on both transports without AllowedIPs or reply
routes colliding. Inside a network, `.1–.15` are reserved for gateways and
infrastructure; hosts are carved from `.16` upward. AWG pins its inner MTU to
1280 (obfuscation eats headroom and IPv6 has a hard 1280-byte floor); WG keeps
automatic MTU from the underlay.

Masquerade modes (`params.mode`, copied from the Infra Glacier/Floe pattern;
`tls` is the default):

- **`tls`** — xray owns the public pool port with real TLS (BYOK cert files
  or `{{DYATEL_CERT_PEM}}`/`{{DYATEL_KEY_PEM}}` placeholders); optional
  `fallback` (`host:port`) routes non-VLESS probes to a real local site
  (Floe). Inbounds get `sniffing.destOverride ["http","tls","quic"]`.
- **`nginx`** — xray listens on `127.0.0.1` only, transport VLESS over
  WebSocket with `security "none"` and a masquerade `ws_path` inside the
  real vhost URL space; TLS is terminated by the operator's nginx, which
  `proxy_pass`es the ws path to the loopback port (Glacier). `public_port`
  (default 443) is the vhost TLS port the consumer dials; cert_file/key_file
  are rejected in this mode.

REALITY is rejected at params-parse time everywhere (unusable in RU); WARP
egress, mail-port blocks and DoH DNS from the source pattern are
deliberately not ported.

Schema impact: `hosts` gains `transport text not null default 'wireguard'`,
`listen_port int not null unique` (allocated by core, freed on delete),
and `params jsonb not null default '{}'` for transport-specific knobs.
Each transport is a Go interface in core:

```go
type Transport interface {
    RenderClientConfig(h Host) ([]byte, error)    // client-side conf
    RenderConsumerConfig(h Host) ([]byte, error)  // consumer-side conf
    ApplyDesired(hosts []Host) error              // proxer-side apply
    Drift(hosts []Host) ([]Diff, error)          // parse live state
}
```

Phasing: WG ships in phase 1, AWG right after (it is a wg fork —
renderer differs, model identical), Xray is a later phase.

### 3.4b key custody (BYOK)

**The core never generates or sees a user-side private key.**
The client (`клиент`) and the consumer (`потребитель`) each generate
their own keypair locally (`dyatelctl genkeys`, or
`wg genkey` / `awg genkey` / xray `x25519` by hand) and submit
only public keys. What the core does generate and store:
- the **PSK** (it is a shared secret of the pair anyway);
- the **proxer-side keypair** (`gw_*` columns) — the core operates
  the proxer's tunnel interface, so its private key is the core's own,
  not a user secret.
Config rendering works on **public material only**: the core's
`GET .../config` returns a template with a `{{private_key}}`
placeholder; `dyatelctl` (or the Ansible role) fills it from the
locally generated key. A hand-rolled setup does the same with
`wg genkey`. The core could not leak a user private key because
it never had one.

**One key is one peer.** The client and the consumer are two peers on the
same interface, so their public keys must differ. Registering the client's
own key as the consumer's produced two `[Peer]` blocks sharing a
`PublicKey` with different `AllowedIPs`; WireGuard keeps a single peer, and
the tunnel handshakes while silently dropping every packet. The API refuses
that with `409`, and `RenderGWConfig` fails instead of writing such a
config, so a row written before the guard cannot turn into a dead interface.
A second device belonging to the same person is fine — the key is what has
to differ, not the identity.

### 3.4c bring-up paths (manual or Ansible, per side)

Both user sides (client and consumer) bring up their side either way;
identical rendered configs, identical transports:

| side | manual | Ansible role (`ansible/roles/…`) |
|---|---|---|
| client | `dyatelctl config <id> client` → fill the private key → `wg-quick up` / `awg-quick up` / `xray -c` | `dyatel_client` |
| consumer | `dyatelctl config <id> consumer` → same commands | `dyatel_consumer` |

| transport | package | config artifact | systemd unit |
|---|---|---|---|
| `wireguard` | `wireguard-tools` | `/etc/wireguard/dyatel.conf` | `wg-quick@dyatel` |
| `amneziawg` | `amneziawg-tools` | `/etc/amnezia/amneziawg/dyatel.conf` (AWG params from `hosts.params`) | `awg-quick@dyatel` |
| `xray-vless` | `xray` | `/etc/xray/dyatel.json` (UUID+TLS, masquerade mode) | `xray@dyatel` |

The roles are **thin deployers**: install the package, fetch the
rendered config (via `dyatelctl` with a PAT, or a template var
containing the rendered config), drop it at the path above, enable
the unit. Zero provisioning logic — rendering is always the
core's job; roles only deploy. This keeps the same matrix for
all three transports and both sides.

A third path exists for machines that must not depend on the control plane
at all: `dyatelctl hosts export <id>` (§4→5 quater) writes one file with the
config and the `# dyatel-forward:` directives, and `dyatelctl up --config`
runs it forever without a token, a daemon or an API.

### 3.4d one-command client bring-up (`dyatelctl setup`)

`dyatelctl setup` is the client-side accumulation of §3.4b/§3.4c, and it must
work **without root** (a personal laptop often has no `sudo`):

1. generate the BYOK keypair into `~/.config/dyatel/keys/<host>.key` (`0600`,
   `wireguard.GenerateKeypair`; no `wg`/`awg` CLI is required), or load it;
2. reuse the host matching that public key, or create one named after the
   machine (`[a-z0-9-]`, truncated so the `awd-`/`wgd-` interface stays within
   the kernel's 15-character namespace);
3. pull the rendered config and the forwards into the v2.8.0 cache;
4. prove the tunnel handshakes (`Runner.WaitHandshake`; a warning instead of a
   failure, because the proxer may still be reconciling);
5. obtain a credential: `--token`/`DYATEL_TOKEN` is used as-is, otherwise
   `setup` runs the OIDC device grant (§3.4e) and holds only the short-lived
   access token;
6. narrow it to a `host_read` token bound to this host (§3.2) and write
   **only** that to `~/.config/dyatel/env` (`0600`); a token already scoped to
   the same host is reused, so re-running `setup` is idempotent. A bootstrap
   PAT is never persisted and may be revoked in the panel afterwards;
7. install `~/.config/systemd/user/dyatel-up@.service`, enabled and restarted
   with `systemctl --user`. The unit runs `up <host>`, so it resolves the host
   from the cache when the API is down.

### 3.4e device sign-in (`GET /auth/info`, RFC 8628)

A machine with no browser should not need a PAT copied from the panel. The
core advertises `{issuer, client_id, scopes}` from a **public** OAuth2 client
`dyatel-cli` whose only grant is
`urn:ietf:params:oauth:grant-type:device_code`; the CLI discovers the device
and token endpoints from `{issuer}/.well-known/openid-configuration`, prints
`verification_uri` and `user_code`, and polls the token endpoint honouring
`interval`, `authorization_pending`, `slow_down`, `expired_token` and
`access_denied`.

The OIDC access token authenticates §3.2 like any other bearer; it is
short-lived and never written to disk. If the deployment has no device client
`/auth/info` answers `404` and the CLI tells the operator to pass `--token`, so
the PAT path never regresses. Authentik needs a `Stage Configuration` flow
linked as the default brand's `flow_device_code`; no stages are bound because
Authentik appends the code-entry stage and then runs the provider's
authorization flow.

Autostart before login needs one `loginctl enable-linger`; `--linger` performs
it via `sudo`, otherwise the command prints the hint and continues. Offline
mode (`--config FILE`) installs a concrete `dyatel-up-<name>.service` that
runs `up --config`, with no API at all. `scripts/install-client.sh` downloads
the signed release, verifies `SHA256SUMS`, installs the binary under
`~/.local/bin` and runs `setup` with the remaining arguments.

### 3.5 dns_records

| column | type | notes |
|---|---|---|
| id | uuid pk | |
| forward_id | uuid null references forwards | one per **forward**: that port only (migration 0006 made it nullable) |
| host_id | uuid null references hosts | one per **host**: the name covers every port it publishes |
| name | text not null unique (lower) | `mc1.dyatel.example` (zone fixed in config); one A record, so one owner |
| cloudflare_id | text | CF record id once created |
| created_at | timestamptz | |

`CHECK ((forward_id IS NULL) <> (host_id IS NULL))` — exactly one owner. A tunnel
is reached at one IP and the port selects the service, so a **host** record
(`gsix.nada.mu`) serves `:25502` and `:19134` alike, while a **forward** record
pins one port. Global uniqueness of the name stays: Cloudflare holds one A
record per name, and a second row for the same name could not be applied.
`A` berg_ipv4 + `AAAA` berg_ipv6 via CF API. Renaming = delete + create
(core handles the CF call).

### 3.6 events (audit log)

Append-only `{id, at, user_id, action, object_type, object_id, detail jsonb}`.
Written by core on every mutation. Powers `dyatelctl status` history
and, later, the panel activity feed.

## 4. Ownership and permission matrix

| action | owner | consumer | other | admin |
|---|---|---|---|---|
| create/delete/edit host (keys, consumer, endpoint) | ✔ | — | — | ✔ |
| create/delete forward on the host | ✔ | — | — | ✔ |
| create/delete DNS record on a forward or the host | ✔ | — | — | ✔ |
| download host wg config | ✔ | ✔ | — | ✔ |
| download consumer wg config | ✔ | ✔ | — | ✔ |
| suspend host | ✔ | — | — | ✔ |
| list all users / hosts / events | — | — | — | ✔ |

Rationale: forwards are published **by the client**, not the consumer —
the person who runs the service decides what of their machine is
exposed on the public gateway, and the firewall/NAT they own is what
gets opened. The consumer's role is to dial in and consume the tunnel;
they get read-only visibility of the forwards, not a publish button.
Implementation note: this matrix is what the code enforces
(`createForward`/`deleteForward` require `owner` or admin), and it
replaces the earlier draft that had the consumer publishing.
Both sides can fetch the WireGuard configs (they need them to bring up
either side). Admins are moderators: global visibility + override,
never needed for the happy path. Nobody else sees anything.

**How roles are acquired** (no self-service consumership):
- **client** (host owner) — self-service: `POST /hosts` with a WG public key
  (generated locally, §3.4b). You own what you created.
- **consumer** — invitation only: the client names another Authentik
  user as consumer at host creation (or later via `PATCH`). The
  named user becomes consumer of *that host*, nothing more.
  Inviting nobody is legal: leaving `consumer_id` empty creates a
  single-owner host where `consumer_id = owner_id` (migration 0005).
  `PATCH {"consumer_id": ""}` drops an invitation the same way, and
  `GET /config/consumer` answers `412` until a key is registered.
  `RoleOn` resolves ownership first, so the owner of a self-consumed
  host is never treated as its consumer.
- **admin** — Authentik group or break-glass creds (§3.1).
- A user can be client of their hosts and consumer of others' at
  the same time. Roles are per-host relations, not profile flags.

## 4a. Host provisioning flow (what "allocate port + IPs + config" means)

`POST /hosts` (owner action) triggers, in one transaction:

1. **Keys** (§3.4b BYOK): the client submits their **public** key
   (generated locally); the core generates the PSK and the
   proxer-side keypair. No user private key ever reaches the core.
2. **Allocation from core-owned pools** (config bounds, tracked in
   the `hosts` table, freed on delete):
   - `listen_port` — one UDP port on berg per host (per-host
     ports), e.g. 51820–51899;
   - `tunnel_ipv4` / `tunnel_ipv6` — one /32 and one /128 from the
     tunnel subnets.
3. **Render** both side configs (proxer + client, §3.4a) — public
   material only, private-key placeholder included.
4. Desired state is committed; the **reconcile loop** applies it
   within one tick: adds the `[Peer]` to berg's `wg-dyatel.conf`
   (`wg syncconf` — no bounce), opens `listen_port` in UFW with a
   `Dyatel host=<name>` comment.

The client's remaining work: §3.4c — manual
(`genkeys` → `config proxer` → `wg-quick up`) or the
`dyatel_proxer` Ansible role. Either way no user private key
touches the core, and no transport logic lives outside it.

## 5. API (REST, JSON, versioned under `/api/v1`)

Served by `dyatel-core` on berg bound to `127.0.0.1:8100`
(Infra port policy: application services > 8000 on loopback; IPv6
`...::8001`-style alias assigned at deploy). TLS terminated by the
existing **nginx** (Infra AGENTS.md §11) vhost
`api.dyatel.test.nada.mu` (staging). **Do not rely on the apex
wildcard `*.nada.mu`** — live check 2026-11-13: it resolves A to
glacier (195.58.153.219), not berg, and has no AAAA. The vhost
name gets an explicit DNS record at deploy time, inside the
AGENTS.md §10 whitelist. Auth via PAT bearer, OIDC bearer
(panel), or the break-glass admin login (§3.1).
403 semantics: client/consumer checks as §4.

```
POST   /api/v1/users/me                # idempotent provision on first auth
GET    /api/v1/users/me
GET    /api/v1/users?q=                # directory search (invitations)
POST   /api/v1/tokens                  # {label, scope?(full|host_read), host_id?} -> token shown ONCE
GET    /api/v1/tokens                  # list (metadata only, incl. scope/host_id)
DELETE /api/v1/tokens/{id}             # revoke (not rotate)
GET    /api/v1/me                      # identity + scope + host_id of the credential
GET    /api/v1/auth/info               # PUBLIC: {issuer, client_id, scopes} for device sign-in

GET    /api/v1/events?limit=           # own audit trail; admins see all

GET    /api/v1/hosts                   # mine as client + mine as consumer; host_read sees only its bound host
POST   /api/v1/hosts                   # {name, wg_public_key, consumer, transport (default amneziawg)}
PATCH  /api/v1/hosts/{id}              # endpoint, keepalive, consumer
DELETE /api/v1/hosts/{id}
GET    /api/v1/hosts/{id}/config/client    # rendered wg-quick conf (client side)
GET    /api/v1/hosts/{id}/config/consumer  # rendered wg-quick conf (consumer peer)

GET    /api/v1/hosts/{id}/forwards
POST   /api/v1/hosts/{id}/forwards      # client only (§4)
DELETE /api/v1/hosts/{id}/forwards/{fid}
GET    /api/v1/hosts/{id}/dns           # host record + per-forward records
POST   /api/v1/hosts/{id}/dns          # {name} -> name for every port + CF sync
DELETE /api/v1/hosts/{id}/dns
POST   /api/v1/forwards/{fid}/dns       # {name} -> record for one port + CF sync
DELETE /api/v1/forwards/{fid}/dns

POST   /api/v1/reconcile                # SIGUSR1-equivalent: trigger loop NOW
GET    /api/v1/status                   # drift report (last apply, diffs)
```

`host_read` allowlist: `GET /me`, `GET /hosts`, `GET /hosts/{id}`,
`GET /hosts/{id}/config/{client,consumer}`, `GET /hosts/{id}/forwards`, where
`{id}` is the token's binding. Everything else (mutations, DNS, tokens, users,
events, status, reconcile, other hosts) is `403`.

DNS records (`/hosts/{id}/dns` and `/forwards/{fid}/dns`, `dns_records`,
Cloudflare upsert/prune)
synchronize `A` (and optional `AAAA`) records for active hosts when
`DYATEL_CLOUDFLARE_TOKEN` is configured; when the token is absent, forwards
remain usable via `IP:port`. Records are owned by comment prefix `dyatel `
and are never taken over from another owner: a name already bound to another
forward fails with `409`, sync refuses to overwrite foreign records (the error
is surfaced under `_dns`), and pruning only touches `A`/`AAAA` records of this
node. Mutations sync immediately; a drift check runs every
`DYATEL_DNS_SYNC_SEC` (300s default), and the last attempt is reported under
`_dns` in `/status`.

All mutations are **optimistic**: core validates, writes to Postgres,
and returns `202 {reconcile_queued}`. Actual network application
happens in the loop (§6). `GET /status` tells whether desired ==
applied.

### 4→5 ter. Rootless client (`dyatelctl up`)

A machine behind NAT often has no root, and `wg-quick` needs
`CAP_NET_ADMIN`. `dyatelctl up` therefore runs the tunnel in user space:
an embedded `amneziawg-go` device with a `tun/netstack` (gVisor) stack,
so no `/dev/net/tun`, no firewall edits and no `sudo` are involved. The same
engine covers both transports — with AWG knobs it speaks AmneziaWG, without
them stock WireGuard. Forwards are bridged from the tunnel address to
`127.0.0.1:<target_port>` (TCP and UDP) and re-synced every `--poll` tick.

**The control plane is a convenience, never a dependency.** After the first
successful sync, everything the data plane needs lives on the client:

- `$XDG_CONFIG_HOME/dyatel/<host>.conf` (`0600`, previous version kept as
  `.bak`) — the last rendered config, private-key placeholder intact;
- `$XDG_STATE_HOME/dyatel/<host>.json` (`0600`) — host id/name, side,
  config digest, the last known forward set and the sync timestamp;
- both are written atomically (temp file + rename), so a power loss cannot
  leave a truncated config behind.

On startup `up` probes the API with a short bound (`--startup-timeout`,
default 3s). A healthy answer refreshes the cache and starts the tunnel from
it; an unreachable or failing daemon degrades to the cached material, logs
`degraded: control plane unreachable … starting from cache`, and keeps
forwarding. A later successful tick resumes syncing without a restart.

The steady-state tick re-fetches the **config**, not just the forwards:
endpoint, keepalive, PSK, peer and AWG obfuscation changes are applied with
`IpcSet` on the live device (`Runner.ApplyConfig`). Only a tunnel **address or
MTU** change is structural (the netstack owns those at creation), and the
process restarts the device in place and re-opens its listeners.
`--side` picks which end of the host the process is, because the two ends are
mirror images. A **client** serves the published forwards from a local
service: the proxer DNATs into the tunnel and the client answers on its tunnel
address. A **consumer** has nothing DNATed into it and its config routes only
the client, so `--side consumer` instead binds the forwarded ports on the
consumer's own machine and dials them across the tunnel to the client
(`tunnel.Runner.BridgeLocal`, TCP only — UDP has no bridge). Consumers pull
their side via `GET /hosts/{id}/config/consumer`, which needs the registered
BYOK key (§3.4b).

Rendered `Endpoint` values use the proxer's explicit public IPv4
(`DYATEL_PUBLIC_IPV4`) and only fall back to `DYATEL_PUBLIC_ENDPOINT`: local
fake-IP DNS proxies and AAAA-first resolvers must not hijack the tunnel's UDP
path. Servers keep the classic `wg-quick`/`awg-quick` path (Tier 0).

### 4→5 quater. One-file Tier 0 (`hosts export`)

`dyatelctl hosts export <id|name>` joins the rendered config and the published
forwards into **one** file: the tunnels parameters plus
`# dyatel-forward: <port>/<proto>` comments (wg-quick ignores them). The file
is self-contained — `dyatelctl up --config dyatel.conf` reads the directives
directly, so the Tier-0 path needs no flags, no token and no API. `--offline`
builds it from the local cache, `--with-key` substitutes the local private key
(BYOK) and `--side consumer` exports the mirror image. Re-exporting strips
old directives first, so the operation is idempotent.

### 4→5 bis. Rendering

Client-side wg-quick config (the client dials the proxer):

```ini
[Interface]
Address    = {tunnel_ipv4}/32, {tunnel_ipv6}/128
PrivateKey = {{PRIVATE_KEY}}   # filled in locally; the core never sees it
# (no DNS line: the tunnel is split, only the gateway is routed)

[Peer]
PublicKey     = {gw_public_key}
PresharedKey  = {wg_preshared_key}
AllowedIPs    = 10.66.66.1/32, fd66:66::1/128
Endpoint      = berg.example:{listen_port}
PersistentKeepalive = {keepalive}
```

Berg-side peers live in `wg-dyatel.conf` as `[Peer]` blocks, one per
host, rendered by core (not Ansible) from §3.3.

## 6. Reconcile loop

```
every 30s (and on POST /reconcile):
  desired  := read hosts(active) + forwards + dns from Postgres
  applied  := parse wg showconf + ufw status + CF zone records
  for diff in three-way(desired, applied):
    apply  (wg setconf / ufw route add|delete / CF upsert)
  record run in runs table {at, drift: bool, detail}
```

- **wg / awg**: core renders per-host interface configs
  `/etc/wireguard/wgd-<name>.conf` (WireGuard) and `awd-<name>.conf`
  (AmneziaWG), applying live changes with `syncconf ... <(wg-quick strip ...)`
  — no interface bounce, no dropped handshakes. Key files `chmod 600`,
  owned root. When the `amneziawg` kernel module is absent, `awd-*` falls
  back to userspace `amneziawg-go` supervised by a transient systemd unit
  `dyatel-awg-<iface>`. Each host listens on its **own** `listen_port`
  (§3.4a) — per-host ports, no shared 51820. Orphan interfaces (including
  userspace `tun` interfaces and their `dyatel-awg-*` units), stale
  rendered `.conf` files, IPv4/IPv6 `DYATEL-*` NAT chains + hook jumps,
  and UFW rules of deleted or suspended hosts are pruned each pass.
- **UFW ports**: each host's `listen_port` and each forward's
  `public_port` get `ufw allow proto {tcp,udp} to any port {port}`
  with comment `Dyatel host={name}` — reconcile deletes rules whose
  comment host is absent from Postgres (reuses the v1.0.1 lesson:
  parse `ufw status`, never blind-add).
- **UFW routes**: `route allow to {tunnel_ip} port {target_port}
  proto {proto}` with comment `Dyatel host={name} fwd={id}` — same
  comment-driven reconciliation, so stale IPs are impossible by
  construction.
- **Proxer-side UFW contract** (outside core ownership, verified in the
  awg-smoke staging run): the proxer/consumer host's *own* firewall must
  allow the gw transport replies explicitly — `allow in proto udp from
  {gw_public_ip} port {listen_port}` plus the LAN-path variant
  (`from {gw_lan_cidr} port {listen_port}`) when host and gw share a
  LAN. The gw's UDP replies source from its LAN address (route-selected),
  not the public IP the client dials, so conntrack never matches the
  reverse tuple and plain UFW default-drops them as unsolicited.
  Same shape as the v1.0.1 gw transport rules (§3.4c). The rendered
  client `Endpoint` is the configured public host (`PublicEndpointHost`),
  which must resolve to a reachable A record for dial-in clients —
  the awg-smoke run showed AAAA-first resolution sending handshakes
  into a dead v6 path (fix: IPv4 endpoint for smoke).
- **POSTROUTING MASQ**: forwarded packets keep the client's internet
  source IP after DNAT, which the host's wg cryptokey routing
  (AllowedIPs = gw /32 only) silently drops. Core adds a per-iface
  `-po` chain (`DYATEL-<ifname>-po`) hung off POSTROUTING with
  `MASQUERADE -o <ifname> -d {tunnel_ip}/32`; the return path un-NATs
  via conntrack. Matching on the post-DNAT destination is the only
  correct form here: `--ctorigdst` still carries the pre-DNAT public
  IP in POSTROUTING (never matches), and `--ctstatus DNAT` is rejected
  by iptables-nft 1.8.9 ("Bad ctstatus").
- **before.rules NAT**: core maintains a marked block
  `# BEGIN DYATEL CORE` … `# END` with DNAT rules only; v1.0.1-style
  blockinfile content is *removed* on first run (§8).
- **DNS**: idempotent upsert by record name; orphaned CF records with
  our comment tag but no matching forward get deleted.
- **IPv6 ingress**: each forward also installs a parallel ip6tables
  DNAT/MASQUERADE pair against the host's inner v6 address, so a v6 player
  reaches the same service. NAT stays inside its own family — v6→v4 would be
  NAT64, not DNAT, and no tunnel can translate families by itself.
- **Ingress binding (v2.12.0)**: every DNAT rule carries `-d <addr>`, one rule
  per ingress address per forward, taken from `DYATEL_INGRESS_IPV4` /
  `DYATEL_INGRESS_IPV6` (default: `DYATEL_PUBLIC_IPV4` / `_IPV6`). Before this
  the chain matched only `-p proto --dport`, so a packet to *any* local address
  of the proxer — another service's `::port` address on `lo`, or an address
  reached through a tunnel interface — was rewritten into the client. A node
  that configures no ingress address keeps the destination-agnostic rule shape
  rather than publishing nothing.
- **Degraded mode**: when the database is unreachable the loop does not go
  dark — it re-asserts the rendered configs already on disk (bring-up only,
  never removal or reconfiguration, since that authority needs live desired
  state). A data-plane node rebooting during a control-plane outage keeps or
  restores its tunnels.
- **Dry-run**: `dyatelctl status` calls `GET /status` which runs the
  diff but applies nothing.

Loop tick ordering: wg/awg + ufw/nat → xray → prune orphans. A suspended
host has its interface (and any userspace `dyatel-awg-*` unit), rendered
config, NAT chains, and UFW rules torn down so degraded mode never
resurrects it and visible-but-dead forwards are impossible.

## 7. Security notes

- Core runs as root on berg (needs wg/ufw). systemd unit with
  `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`,
  `ProtectSystem=strict` + `ReadWritePaths=/etc/wireguard`,
  `NoNewPrivileges=yes`, `CapabilityBoundingSet=CAP_NET_ADMIN
  CAP_NET_RAW`.
- DB creds via systemd `EnvironmentFile=/etc/dyatel/core.env` 0600.
- Cloudflare token: scoped **Zone:DNS:Edit** on the one zone only.
- All secrets (gw private keys, PSKs) at rest in Postgres; database
  `dyatel` lives in the existing `postgresql@17-main` cluster on
  **glacier**, reached by core (on berg) over the wireguard mesh —
  separate role, no cross-grants to other DBs.
- PAT tokens stored as SHA-256 digests (a 256-bit random secret has no
  dictionary, and the digest must be indexable for auth); a leaked token is
  revoke-not-rotate.
- Audit events cover every mutating call (§3.6).

## 8. No backward compatibility (explicit)

The first reconcile run on berg:

1. stops and deletes the v1 `wg-quick@wg-dyatel` unit usage (the unit
   file stays — it is how core's interface comes up),
2. deletes **all** UFW rules commented `Dyatel …` (the v1.0.1 cleanup
   regexes ship as `migrations/0001`-era helper),
3. replaces `/etc/ufw/before.rules` Dyatel NAT block with the core
   block,
4. imports the current production pair (berg ↔ user's home server)
   as the first host row.

The existing tunnel goes down for exactly the duration of step 4 —
one loop tick, seconds. Accepted by owner.

## 9. What happens to Ansible

The `dyatel_gateway` role is **frozen** at v1.0.1 semantics for the
skeleton and gains new `dyatel_core` role:

| task | owner |
|---|---|
| packages (wireguard-tools, amneziawg-tools, postgres client) | Ansible |
| sysctl forwarding drop-in | Ansible |
| `/etc/wireguard` dir + `wg-quick@wg-dyatel` unit enable | Ansible |
| core binary install, `dyatel-core.service`, env file | Ansible |
| `dyatel` db + role on glacier `17-main` (one-shot) | Ansible |
| nginx vhost `api.<base_domain>` → `127.0.0.1:8100`, cert | Ansible |
| peers, transports, UFW ports/routes, NAT, DNS | **core** (hands off) |

Postgres provisioning runs against **glacier** (where `17-main`
lives); the rest of the role targets berg. Vault placeholders
(`vault_dyatel_db_password`, `vault_dyatel_cloudflare_token`) are
added by agent with `CHANGE_ME` values — the user fills real values
via `ansible-vault edit` (Infra §6: agent never touches secrets).

Infra repo conventions stay: symmetric uninstall, idempotent re-runs,
`[firewall]`/`[uninstall]` tags. A `sleep`-based smoke test validates
that core answered `/status` after deploy.

## 10. Deliverables and phasing

| phase | deliverable | done when |
|---|---|---|
| 0 (this doc) | RFC merged | user says ok |
| 1 core (wg) | `cmd/dyatel-core`, migrations, reconcile, `/api/v1`, WG transport | **done**: the proxer reconciles host `gsix-tunnel`; the client LXC `gsix` handshakes and pings `10.66.66.1` + `fd66:66::1` end-to-end |
| 1b core (awg) | AWG transport plugin | same, via AWG client |
| 2 CLI | `dyatelctl` over the API: PAT auth, hosts/forwards/DNS/tokens, `up` | **done**: the whole cycle from a terminal, no curl |
| 3 web | React+Vite+TS panel + Authentik OIDC | **done**: hosts, forwards, configs, PATs, audit feed, EN/RU |
| later | `xray-vless` transport | proxer-side render and `dyatelctl gen xray` exist, but the transport is **not selectable**: `POST /hosts` accepts `xray-vless` while `dyatelctl hosts create`, `dyatelctl up` and the panel do not offer it, so no supported path creates such a host |

Deployment topology: **one binary, two core daemons, one shared
Postgres**. Staging/production split is by node column, not by host:
`test` Incus VM on berg runs node `test` (API 127.0.0.1:8100, db over the
local socket), berg itself runs node `berg` (API 127.0.0.1:8100, db over
incusbr0 to the test VM, scram-sha-256). Port/IP allocators are global
(wg 51820–51899/udp, awg 51900–51999/udp, xray 5200–5299/tcp; tunnel nets
`10.66.66.0/24` + `fd66:66::/64` for WG, `10.77.77.0/24` + `fd77:77::/64` for
AWG; gateway `.1`, then first-fit host/client/consumer addresses).
`DYATEL_NODE` selects which hosts a node reconciles; `/status` reports
per-node state. The existing `dyatel` DB on test is reused ("we do not
own Postgres"). Node roles (v2.3): one **management node** (glacier) runs the panel and owns
the Postgres database; **proxer nodes** (berg, and further gateways) run the
same binary with no panel and no database process, reaching the management
database over the mesh; **targets** run no Dyatel software at all — only
their BYOK keys and a rendered config. The data path never touches the
database: existing tunnels keep forwarding while the control plane is down.

The legacy `dyatel_gateway` on test is decommissioned
(frozen v1.0.1). Testbed-first and idempotency (`changed=0`) rules apply
throughout.

Phase 1 alone already satisfies "usable without UI" (§2.5).

## 11. Open questions

1. ~~Public berg port per host~~ — **resolved: per-host ports** (§3.4a).
2. ~~IPv6 endpoint dials~~ — moot: endpoint is a DNS name resolving
   to both A and AAAA.
3. ~~DNS zone for forward records~~ — **resolved**: staging stays on
   `dyatel.test.nada.mu`. Production zone decision (dedicated
   `dyatel.nada.mu` wildcard vs §10 whitelist extension) is the
   user's call at the release gate; no production deployment
   without explicit user approval. Note the existing apex wildcard
   resolves to glacier, not berg — do not rely on it.
4. ~~Base domain for the core API vhost~~ — **resolved**: staging
   `api.dyatel.test.nada.mu`; production `api.dyatel.nada.mu` on
   berg (existing nginx+ACME → `127.0.0.1:8100`), deployed only at
   the user-approved release gate.

## 12. Stack decision

| layer | choice | why |
|---|---|---|
| core | **Go** (chi, pgx v5, golang-migrate, cloudflare-go, x/crypto argon2) | single static binary, first-class `wg`/exec ecosystem, fastest path to a correct reconcile loop; Rust rejected: lower iteration speed for a CRUD+loop daemon |
| CLI | **Go** (cobra, carapace, OpenAPI-generated client) | shares types with core, single binary for user's servers |
| web | **React + Vite + TypeScript** (shadcn/ui, tanstack-query, oidc-client-ts) | static dist served by existing nginx, stateless, auth fully outsourced to Authentik |

Go vs Rust was raised: for a control plane that is 90% DB + REST +
`wg syncconf` calls, Go's development speed and pgx/chi maturity
outweigh Rust's runtime-safety edge; the daemon is memory-safe
enough behind nginx, UFW, and a Postgres role.
# Dyatel — Project Agent Rules

Dyatel is a tunnel/proxy control panel: a Go core daemon reconciling WireGuard /
AmneziaWG / Xray tunnels from Postgres state, with CLI and web panel as thin
API clients. Read `docs/RFC-core.md` for the domain contract before touching the
core, and update the affected sections of `docs/RFC-core.md` in the same PR
when changing DB schema, `/api/v1`, addressing rules, or reconcile invariants.

## Non-Negotiables

- **Global rules apply**: `~/Projects/Agent/AGENTS.md` is the user-global ruleset
  (auth delegation, break-glass admin, core → CLI → GUI order, secrets policy).
  When in doubt, it wins over local convenience.
- **No user private keys in the core** (BYOK): clients generate their keypair
  locally and submit the public key only. The core generates only the PSK and
  its own proxer-side keypair.
- **No local user store**: authentication is Authentik (OIDC) + PATs issued by
  the core on top of it; exactly one break-glass admin (`authentik_sub = null`).
- **We do not own Postgres**: the core runs against an existing PG instance; it
  never provisions or manages the database server itself.
- **Roles are for humans** — and the names are fixed:
  - **Server (`сервер`)** — the control-plane host: runs PostgreSQL (`dyatel`)
    and the web panel (Authentik lives beside it).
  - **Proxer (`проксер`)** — the node with a public address that runs
    `dyatel-core`, terminates the tunnels, owns UFW/NAT and the Cloudflare
    records, and forwards public ports into a tunnel.
  - **Client (`клиент`)** — the NAT-behind machine the traffic is proxied *to*;
    it owns the host row and publishes forwards.
  - There is no invited second peer: the pre-v3 **consumer** role was removed
    in v3.0.0 (migration `0008_drop_consumer`). Anyone outside reaches a host
    through its published forwards.
  - One physical machine may hold several roles (production `glacier` is both
    Server and Proxer); the core never invents separate subsystems for them.
- **AmneziaWG is the default transport**, plain WireGuard is first-class
  (`--transport wireguard`). The API/CLI/panel fall back to `amneziawg` when a
  transport is omitted, because plain WG UDP is filtered on several RU routes.
- **No backward compatibility**: break the API freely inside a milestone, bump
  semver, document in `CHANGELOG.md`.

## Module Boundaries

1. `cmd/dyatel-core` — core daemon (API `/api/v1` on 127.0.0.1:8100 only,
   reconcile loop every 15s, embedded migrations).
2. `internal/*` — storage, auth (Basic fallback / Bearer OIDC / PAT
   `dyatel_*` / trusted `X-Dyatel-Sub`), reconcile (wg syncconf, per-iface nat
   chains, ufw want-map sync, orphan pruning), DNS.
3. `cmd/dyatelctl` — CLI consumer (cobra + carapace), talks to the daemon API.
   Never imports reconcile internals.
4. Web panel — React, phase 3; same API, no daemon internals.

The core never imports interface code; interfaces never bypass the API.

## Ansible

- Deployment lives in `ansible/`: role `dyatel_core` (Ansible's job — files,
  units, drop-ins), playbooks `core.yml`. Runtime peers/transports/UFW/NAT/DNS
  stay in core code, never in Ansible templates.
- `dyatel_gateway` on test is FROZEN at v1.0.1 — do not modify without the
  user's explicit say-so.
- Testbed-first: everything lands on `test` (Berg) and reaches `changed=0`
  idempotency before merge; production deploys only via signed tags + CHANGELOG.
- Verification contours: staging is `test` (Server+Proxer) ← `tiny` and
  `berg`; production is `glacier` (Server+Proxer) ← `tiny`, then the real
  client `agent@Danya` (personal laptop behind home NAT, reached through the
  `agent-gate` reverse SSH from `berg:2222`, see `Infra/inventory/workstations`).
- Secrets only via `Infra` vault (`CHANGE_ME_*` placeholders here); never in
  this repo. UFW, not raw iptables. systemd units, not cron.

## CI/CD

- GitHub Actions only. `ci.yml` (gitleaks, go-test with Postgres, web-build,
  ansible-lint, cross-build) runs on every push and PR; `release.yml` runs on
  `v*` tags and publishes cross-platform binaries, the panel bundle and the
  source archive with `SHA256SUMS`, OpenTimestamps and Sigstore provenance.
- The shared, secret-free catalog `Danyanadamu/Workflows` is pinned by `@v1`
  (`release-precheck`, `sast`, `protection-audit`, `ots`); every third-party
  action is pinned by full commit SHA.
- **CI never deploys Dyatel.** `dyatel-core` and the panel reach servers
  through Ansible (`Infra`), which is the only party that can capture the
  previous artifact and roll back; CI's job is to make the shipped bytes
  verifiable. Releases never ride on plain commits to `main`.
- Protection drift is audited against `.github/protection-expected.json`
  weekly; release tags are immutable (`v*` ruleset: no deletion, no
  force-move), so a tag is cut exactly once, on the merge commit.

## Conventions

- Go toolchain matches `go.mod` (`go test -race ./...`, `go vet ./...`);
  Postgres-backed integration tests in `internal/api` and `internal/client`
  run when `DYATEL_TEST_DSN` is set.
- Web panel (`web/`): strict TypeScript (`cd web && npm ci && npm run build`).
- Commits: Conventional Commits, English, SSH-signed (`danya-git`),
  `git -c user.name=Danya -c user.email=git@nada.mu commit`.
- Docs: bilingual `docs/en/` + `docs/ru/` for user-facing material; RFC and
  code comments in English.
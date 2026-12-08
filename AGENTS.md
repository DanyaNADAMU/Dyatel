---
project: Dyatel
ruleset: 2
class: service
staging: test
production: glacier
summary: Tunnel and proxy control panel — a Go core reconciling WireGuard, AmneziaWG and Xray from Postgres, with CLI and web panel as API clients.
---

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

## Routing

| Before you… | Read |
|---|---|
| touch `ansible/`, deploy, or verify a contour | `docs/procedures/deploy.md` |
| change a workflow, pin, or the release path | `docs/procedures/ci.md` |
| change DB schema, `/api/v1` or reconcile invariants | `docs/RFC-core.md` |

## Conventions

- Go toolchain matches `go.mod` (`go test -race ./...`, `go vet ./...`);
  Postgres-backed integration tests in `internal/api` and `internal/client`
  run when `DYATEL_TEST_DSN` is set.
- Web panel (`web/`): strict TypeScript (`cd web && npm ci && npm run build`).
- Commits: Conventional Commits, English, SSH-signed (`danya-git`),
  `git -c user.name=Danya -c user.email=git@nada.mu commit`.
- Docs: bilingual `docs/en/` + `docs/ru/` for user-facing material; RFC and
  code comments in English.

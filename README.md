# Dyatel (Дятел) 🪵

[![Bitcoin Timestamped](https://img.shields.io/badge/OpenTimestamps-Anchored-blue.svg)](https://opentimestamps.org)
[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue.svg)](https://www.gnu.org/licenses/agpl-3.0.html)

> **Multi-transport game proxy & NAT traversal control plane**  
> Drill through residential CGNAT walls and expose your self-hosted game servers to the world through a public gateway, with an obfuscated transport that survives DPI and a low-latency L4 data path.

---

## English | [Русский](README.ru.md)

---

## 🌟 Overview

Hosting dedicated game servers (such as **Minecraft**, Palworld, Rust, or Valheim) from a home workstation or homelab behind residential Internet Service Providers is challenging:
* **Carrier-Grade NAT (CGNAT)**: No public IPv4 address and blocked inbound ports.
* **Security & DDoS Risks**: Exposing home IP addresses risks ISP throttling, home network scanning, or local connection drops.
* **Censorship & DPI Filtering**: Standard UDP VPN handshakes are increasingly degraded or blocked by deep packet inspection (DPI) middleboxes.

**Dyatel** (*"The Woodpecker"*) solves this cleanly. It creates an isolated, bidirectional tunnel between your home server and a public VPS gateway, forwarding incoming players transparently into your local game instance with **zero client-side mods or VPN software required for players**.

```text
[ Players Everywhere ]
        │  (connect to: play.example.com:25565)
        ▼
┌────────────────────────────────────────────────────────┐
│               DYATEL INGRESS GATEWAY                   │
│   - Public Dual-Stack VPS (IPv4 + Routed IPv6)        │
│   - L4 DNAT / Direct IPv6 Forwarding                   │
│   - TCP MSS Clamping (PMTU aligned, zero fragmentation)│
│   - Strict Perimeter Isolation (Host ports protected)  │
└──────────────────────────┬─────────────────────────────┘
                           │
       =========================================
       Encrypted Tunnel (one transport per host)
         - AmneziaWG: UDP 51900-51999 (default, DPI-resistant)
         - WireGuard: UDP 51820-51899 (plain, lowest overhead)
       =========================================
                           │
                           ▼
┌────────────────────────────────────────────────────────┐
│               DYATEL CLIENT MACHINE                    │
│   - Self-Hosted Machine behind Residential NAT         │
│   - `dyatelctl up` runs the tunnel in user space       │
│     (amneziawg-go + gVisor stack): no root, no TUN     │
│     device, no firewall edits                          │
│   - Forwards are bridged to 127.0.0.1:25565            │
│   - Optional root path: wg-quick / awg-quick           │
└────────────────────────────────────────────────────────┘
```

---

## 🚀 Quickstart

The control plane is the product: one daemon per proxer keeps Postgres, the
firewall, NAT and DNS in sync, and you drive it from the panel or `dyatelctl`.

### Step 1: Bring up the control plane
On the machine that will hold Postgres and the panel — from an `Infra` checkout,
where the vault already has the secrets:

```bash
cd Infra
ansible-playbook playbooks/dyatel.yml -i inventory/dyatel/production.yml
```

### Step 2: Open the panel
`https://dyatel.<domain>` — sign in through Authentik (or the single
break-glass admin), then mint a personal access token under **Tokens**.

### Step 3: Attach your machine (one command, no root)
On the home machine behind NAT — no token to copy:

```bash
curl -fsSL https://raw.githubusercontent.com/DanyaNADAMU/Dyatel/main/scripts/install-client.sh \
  | sh -s -- --api https://dyatel.<domain>
```

`setup` prints a short code that you approve in Authentik on any device (OIDC
device grant); `--token dyatel_…` remains for non-interactive scripts. The
installer downloads the signed release, verifies `SHA256SUMS`, generates the
BYOK keypair locally, creates a host named after the machine, caches the
config and forwards, proves the handshake and installs a systemd **user**
service (`dyatel-up@<host>`) that survives reboots. The machine keeps only a
read-only token bound to its own host. No `sudo` is involved;
for boot-without-login run `sudo loginctl enable-linger $USER` once (or pass
`--linger`). After this point the server is optional: the client keeps
forwarding from its cache while the control plane is down.

Everything friends can reach is a published forward — they need no tunnel
client of their own.

### Step 4: Publish a port
```bash
dyatelctl forwards create <host-id> --public-port 25565 --target-port 25565 --proto tcp --label minecraft
dyatelctl forwards dns set <forward-id> mc1.<domain>   # optional A/AAAA on the Cloudflare zone
```

Players now connect to `<proxer-ip>:25565` or `mc1.<domain>` with the stock
game client — no mods, no VPN. Point the game at `127.0.0.1` (or
`server-ip=0.0.0.0` in `server.properties`) and let `dyatelctl up` bridge it.

### Standalone installer (legacy v1)

`scripts/install-legacy.sh` still exists for a single gateway ↔ single node pair
configured by hand, with no database, no panel, no CLI and no DNS management:

```bash
curl -fsSL https://raw.githubusercontent.com/DanyaNADAMU/Dyatel/main/scripts/install-legacy.sh | sudo bash -s -- --role gateway
```

It is the pre-v2 path. Use it only when you cannot run the control plane;
everything above (multiple hosts, forwards, DNS, audit, drift healing) needs
the daemon.

---

## 🧩 Modularity & Pluggability

Transports are pluggable modules. A **host** (the machine behind NAT) picks
exactly one, and gets its own public listen port from the daemon's pool:

| Transport Module | Port | Protocol | Best For |
| :--- | :--- | :--- | :--- |
| **AmneziaWG** (default) | `51900–51999/udp` | Obfuscated UDP | Bypassing DPI / TSPU handshake blocking using junk packets (`Jc`) & magic headers (`H1–H4`). Default because plain WG UDP is filtered on several RU routes. |
| **WireGuard** | `51820–51899/udp` | UDP | Maximum throughput, lowest possible tick latency — on routes that do not filter plain WG. |

Both pools are the default and allow many clients per proxer. A host may pin its
transport port instead (`--port 7777` / `--preferred-port 6666`); a pinned port
is unique per proxer, so it serves one client per transport — useful when only a
few UDP ports are reachable. Service forwards (the ports you publish) are
independent of the transport port and are unaffected by pinning.
| **Xray VLESS** | not selectable yet | VLESS over TLS | Roadmap: the proxer-side renderer and `dyatelctl gen xray` exist, but a host cannot choose it yet — `hosts create`, `dyatelctl up` and the panel do not offer it. |

AmneziaWG and WireGuard are end-to-end proven on staging and production. The
Xray row is a roadmap note, not a supported setup today.

---

## 🛠️ Ansible Deployment

**Managed (recommended):** `Infra/playbooks/dyatel.yml` deploys `dyatel-core`
and the panel through the shared infra roles, with secrets taken from the
vault and a rollback path. That is what step 1 above runs.

**Standalone roles** for a proxer you operate yourself:

| Playbook | What it installs |
| :--- | :--- |
| `ansible/playbooks/core.yml` | `dyatel-core` binary, systemd unit, env file, unit drop-ins |
| `ansible/playbooks/panel.yml` | panel bundle + nginx vhost + API proxy |
| `ansible/playbooks/site.yml` | the **legacy v1** gateway + node pair (`dyatel_gateway` / `dyatel_node`, frozen) |

```bash
cd ansible
cp inventory.example.yml inventory.yml
ansible-playbook playbooks/core.yml -i inventory.yml    # playbooks/panel.yml for the panel
```

The roles are deliberately thin: packages, units, directories and env files.
Peers, per-host listen ports, UFW rules, NAT chains and DNS are runtime state
owned by `dyatel-core` — never Jinja templates.

---

## 📦 Releases

Every signed tag publishes ready `dyatelctl` binaries (Linux, macOS, Windows),
the `dyatel-core` binaries, the panel bundle and the source archive, each with
`SHA256SUMS`, an OpenTimestamps proof and Sigstore provenance:
[github.com/DanyaNADAMU/Dyatel/releases](https://github.com/DanyaNADAMU/Dyatel/releases/latest).

## 🎛️ Control Plane (v2)

The declarative path: one `dyatel-core` daemon per proxer reconciles the
whole topology from Postgres — peers, firewall rules, NAT and rendered
configs — while the CLI and the web panel stay thin API clients
([RFC](docs/RFC-core.md)). Roles: **server** (Postgres + panel), **proxer**
(public gateway) and **client** (the NAT-behind machine being published).

```bash
# CLI: personal access token from the panel, no admin password in scripts
export DYATEL_API=https://dyatel.example.com
dyatelctl tokens create --label laptop     # printed once
dyatelctl hosts list
dyatelctl forwards create <host-id> --public-port 25565 --target-port 25565 --proto tcp

# Managed deployment (core + panel) from the Infra checkout
cd Infra
ansible-playbook playbooks/dyatel.yml -i inventory/dyatel/production.yml
```

Panel: `https://dyatel.<domain>` — hosts, forwards, rendered configs,
PAT management, audit feed. Step-by-step operator guide:
[Attach your machine](docs/en/attach-your-machine.md) (RU:
[подключение своей машины](docs/ru/attach-your-machine.md)).

---

## 🔒 Security & Privacy Guarantees

* **Zero Leakage**: Your home IP address is completely shielded behind the public VPS gateway.
* **Perimeter Defense**: The client node firewall allows incoming game traffic **strictly** from the encrypted tunnel interface, protecting your server against home network malware and port scanners.
* **Host Protection**: The gateway firewall unconditionally drops any connection attempt from the game tunnel to private infrastructure networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) or management daemons (`22`, `80`, `443`).

---

## 📜 Cryptographic Proofs & Verification

Every commit and tag in Dyatel is cryptographically signed using SSH Ed25519 keys (`.allowed_signers`) and mathematically anchored into the Bitcoin blockchain via **OpenTimestamps**.

---

## 📄 License

Dyatel is licensed under the **GNU Affero General Public License v3.0**
([`LICENSE`](LICENSE)). Running a modified Dyatel as a network service obliges
you to offer the modified source to that service's users — plain GPL would not,
because a server is not a distribution.

Releases published before this licence change remain available under the MIT
license they carried at the time.

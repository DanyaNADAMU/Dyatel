# Attaching Your Machine to Dyatel

This guide walks a **client** (the person who runs the machine behind NAT
that will be exposed) and a **consumer** (the invited person who dials the
tunnel privately) from zero to a working public endpoint. Two paths exist for
both sides: the **Tier-0 offline path** (no daemon, no database, no account —
just rendering and `wg-quick`) and the **Tier-1 managed path** (the daemon
tracks state, opens firewall rules and re-applies drift).

Terminology (RFC §1.1):

| role | who it is |
|---|---|
| **Server** (`сервер`) | the control plane: PostgreSQL + the web panel (Authentik beside it) — you do not set it up here |
| **Proxer** (`проксер`) | the public-address gateway that receives your traffic and forwards it into the tunnel — run by the operator |
| **Client** (`клиент`) | **your** machine behind NAT: it owns the host row and publishes forwards |
| **Consumer** (`потребитель`) | an optional invited peer that dials the same tunnel for private access |

**Transports:** AmneziaWG is the default (`--transport amneziawg` is implied);
plain WireGuard is a first-class alternative (`--transport wireguard`). Pick
WireGuard only when the route to the proxer passes unfiltered UDP — several RU
networks drop plain WG handshakes while AWG's obfuscation gets through.

---

## 0. Install `dyatelctl`

Every release publishes ready binaries for Linux (amd64/arm64), macOS
(amd64/arm64) and Windows (amd64), with `SHA256SUMS`, an OpenTimestamps
proof and Sigstore provenance:

```bash
curl -fsSLo dyatelctl \
  https://github.com/DanyaNADAMU/Dyatel/releases/latest/download/dyatelctl-v2.7.0-linux-amd64
chmod +x dyatelctl && sudo install -m 0755 dyatelctl /usr/local/bin/
dyatelctl version            # dyatelctl v2.7.0 (linux/amd64)
dyatelctl --version
```

Verify before trusting it: compare against the release's `SHA256SUMS`
(or `gh attestation verify dyatelctl --repo DanyaNADAMU/Dyatel`). On a
machine without root the binary also runs straight from `~/.local/bin`.

## Fast path: one command

The installer and `setup` fold the whole client checklist into one command:

```bash
curl -fsSL https://raw.githubusercontent.com/DanyaNADAMU/Dyatel/main/scripts/install-client.sh \
  | sh -s -- --api https://dyatel.<domain>
```

No token to copy: `setup` prints a short code, you approve it in Authentik on
a phone or another browser (OIDC device grant, RFC 8628), and the machine
stores only a read-only token for its own host. For scripts, `--token
dyatel_…` still works and skips the prompt.

It downloads the signed release and verifies `SHA256SUMS`, generates the BYOK
keypair in `~/.config/dyatel/keys/<host>.key` (`0600`), creates a host named
after the machine (or reuses one matching the key), caches the config and the
forwards, proves the tunnel handshake, and installs
`~/.config/systemd/user/dyatel-up@.service`. Enable it for this host with
`systemctl --user enable --now dyatel-up@<host>` — `setup` does that already.

- Reuse an existing host: add `--host <name>` (its private key must already be
  on the machine, or pass `--key FILE`).
- Consumer side: `--host <name> --side consumer` after the key is registered.
- Boot without login: `--linger` (runs `sudo loginctl enable-linger` once) or
  run that command yourself later; `setup` prints the hint otherwise.
- No control plane at all: `--config <exported.conf>` and no token.
- No service (just keys, cache and config): `--no-service`.
- Fixed transport port: `--port 7777` (`amneziawg`) or `--port 6666`
  (`wireguard`), or `setup --preferred-port N`. Without it the port comes from
  the proxer's pool and changes nobody's plan; with it the tunnel always
  listens on that number.

### Fixed versus dynamic transport ports

A host's transport port is the UDP port the proxer listens on for that host;
the ports you publish for services are separate and unaffected.

* **Dynamic (default)** — allocated from the pool (`51820–51899` for WireGuard,
  `51900–51999` for AmneziaWG). Any number of machines can join one proxer.
* **Fixed (`--port`)** — the number you choose, e.g. `6666` for WireGuard and
  `7777` for AmneziaWG. A port is unique per proxer, so a pinned port means
  **one client per transport per proxer**: the second machine on the same
  proxer must use a dynamic port or another node.

Fixed ports are useful when the network in front of the proxer only lets a few
well-known UDP ports through, or when a firewall rule must be written once.
Everything else — forwards, IPv4/IPv6, TCP/UDP — behaves identically.

`setup` narrows whatever signed it in — a bootstrap PAT or the short-lived
OIDC access token — into a **host_read** token bound to the new host and
stores only that in `~/.config/dyatel/env` (`0600`). A PAT is never written to
disk and can be revoked in the panel right after.
The runtime token can read just that host's config and forwards — no
mutations, no DNS, no other hosts — so a stolen laptop credential is not an
account takeover. Re-running `setup` with the same scoped token reuses it.

The unit runs `dyatelctl up <host>`, reads the token from
`~/.config/dyatel/env` (`0600`) and keeps forwarding from the local cache
when the control plane is unreachable. Logs: `journalctl --user -u
dyatel-up@<host> -f`.

The sections below are the manual path, kept for rootful `wg-quick` setups and
for understanding what `setup` did.

## 1. Client: expose a server behind CGNAT

### 1.1 Generate the keypair locally (BYOK)

The private key never leaves your machine; only the public half is
submitted to the daemon (RFC §3.4b).

```bash
wg genkey | tee /etc/dyatel-client.key | wg pubkey
chmod 600 /etc/dyatel-client.key
cat /etc/dyatel-client.key.pub   # 44-char public key
```

For AmneziaWG use `awg genkey | tee ... | awg pubkey`.

### 1.2 Create the host

**Managed (panel).** Sign in at `https://dyatel.<domain>`, press **Add
host**, paste the public key, pick the consumer from the directory and choose
the transport (AmneziaWG is preselected).

**Managed (CLI).**

```bash
export DYATEL_TOKEN=dyatel_…        # from the panel: Tokens -> Mint token
export DYATEL_API=https://dyatel.<domain>

dyatelctl hosts create --name tiny-mc \
  --wg-pubkey "$(cat /etc/dyatel-client.key.pub)" \
  --transport amneziawg             # or wireguard; the default is amneziawg
  --consumer-id <consumer-uuid>     # `dyatelctl users list <name>`
```

**Tier 0 (no daemon at all).** Render all sides offline:

```bash
dyatelctl gen wireguard --help     # flags: --name, --transport, --client-pubkey, …
```

### 1.3 Render the client config

```bash
dyatelctl hosts config <host-id> client --out /etc/wireguard/dyatel.conf
```

For AmneziaWG write it under `/etc/amnezia/amneziawg/dyatel.conf`. The daemon
returns a config with a `{{PRIVATE_KEY}}` placeholder — it never had your
private key. Fill it in:

```bash
sed -i "s|{{PRIVATE_KEY}}|$(cat /etc/dyatel-client.key)|" /etc/wireguard/dyatel.conf
```

### 1.3a Rootless alternative: `dyatelctl up` (no root, no wg-quick)

On a machine where you have no root (a laptop, a shared host, an invitee),
skip `wg-quick` entirely: the tunnel runs inside `dyatelctl` with an embedded
userspace device — no `/dev/net/tun`, no firewall edits, no `sudo`.

```bash
wg genkey > ~/.config/dyatel.key && chmod 600 ~/.config/dyatel.key   # BYOK key
wg pubkey < ~/.config/dyatel.key        # this is what the host registers (BYOK)
dyatelctl up <host-id> --key ~/.config/dyatel.key
```

For an invited **consumer** the key is registered first:
`dyatelctl hosts register-consumer-key <host-id> --wg-pubkey "$(wg pubkey < key)"`,
then the same `up` command runs; the daemon serves `/config/consumer`.

`up` pulls the rendered config, re-syncs the published **config and forwards**
every 15s and keeps the tunnel alive on its own; forwards are bridged to
`127.0.0.1:<target>` (change with `--target-host`). Both transports are
supported — AmneziaWG is the default, `--endpoint` overrides the proxer address
if your local DNS hands out fake IPs.

The control plane is a convenience, not a dependency. `up` caches the config
and the last known forward set under `~/.config/dyatel/` and
`~/.local/state/dyatel/` (both `0600`), and after a reboot with the server
down it starts from that cache, keeps forwarding and reconnects by itself.
A config change made in the panel (endpoint, keepalive, PSK, AWG knobs) is
applied to the running tunnel without a restart; only a tunnel address change
restarts the in-process device.

### 1.3b One-file export (Tier 0, no server at all)

To detach a machine from the control plane completely, export everything into
one file:

```bash
dyatelctl hosts export <host-id> --out dyatel.conf            # from the daemon
dyatelctl hosts export <host-id> --offline --out dyatel.conf  # from the cache
dyatelctl hosts export <host-id> --with-key ~/.config/dyatel.key --out dyatel.conf
```

The file carries the tunnel parameters plus `# dyatel-forward: <port>/<proto>`
comments. Bring it up with no token, no daemon and no flags:

```bash
dyatelctl up --config dyatel.conf --key ~/.config/dyatel.key
```

Forwards published later are not in a frozen file — use managed mode (or
re-export) when you want them to follow the panel. Offline mode also accepts
extra `--forward PORT[/tcp|/udp]` flags.

### 1.4 Bring the tunnel up

```bash
wg-quick up dyatel                     # awg-quick up dyatel for AmneziaWG
systemctl enable wg-quick@dyatel       # optional: survive reboots
```

### 1.5 Open the client-side firewall (RFC §6 contract)

The proxer's UDP replies are source-routed from its **LAN** address, not the
public IP you dialed, so conntrack never matches the reverse tuple and a
default-deny UFW drops them as unsolicited:

```bash
ufw allow in proto udp from <proxer-public-ip> to any port <listen_port>
# when the proxer and your machine share a LAN, add the LAN path too:
ufw allow in proto udp from <proxer-lan-cidr> to any port <listen_port>
```

### 1.6 Publish a service

**The client publishes forwards** (RFC §4): the person who runs the machine
decides what is exposed.

```bash
dyatelctl forwards create <host-id> --public-port 25565 --target-port 25565 --proto tcp --label minecraft
# optional DNS name (Cloudflare A/AAAA published by the daemon):
dyatelctl forwards dns set <forward-id> mc1.<domain>
```

Within one reconcile tick the proxer opens `25565/tcp` in UFW, DNATs it to
your tunnel IP and masquerades the reply path. Check the result:

```bash
dyatelctl status          # admin-only drift report
dyatelctl events          # your recent actions
```

Players now connect to `<proxer-ip>:25565` or the DNS name you bound.

---

## 2. Consumer: consume a tunnel privately

1. The client invites you as the host's consumer (panel: directory picker;
   CLI: `--consumer-id`). A host has exactly one consumer.
2. Generate your keypair locally and register the public half:

   ```bash
   wg genkey | tee /etc/dyatel-consumer.key | wg pubkey
   dyatelctl hosts register-consumer-key <host-id> --wg-pubkey "$(cat /etc/dyatel-consumer.key.pub)"
   ```

3. Fetch your config, fill in the key, bring it up:

   ```bash
   dyatelctl hosts config <host-id> consumer --out /etc/wireguard/dyatel-consumer.conf
   sed -i "s|{{PRIVATE_KEY}}|$(cat /etc/dyatel-consumer.key)|" /etc/wireguard/dyatel-consumer.conf
   wg-quick up dyatel-consumer
   ```

4. Verify the handshake and reach the client's tunnel IP:

   ```bash
   wg show dyatel-consumer latest-handshakes   # non-zero timestamp = healthy
   ping -c3 <client-tunnel-ip>
   ```

Your config's `AllowedIPs` is the client's tunnel address only, so normal
internet traffic keeps using your own uplink — the tunnel is a private path
to that one machine.

### 2a. Rootless consumer: `dyatelctl up --side consumer`

On a machine where `wg-quick` needs a root you do not have, `up` runs the
consumer side in user space — and it is a **mirror image** of the client side:

```bash
wg genkey > ~/.config/dyatel-consumer.key && chmod 600 ~/.config/dyatel-consumer.key
dyatelctl hosts register-consumer-key <host-id> --wg-pubkey "$(wg pubkey < ~/.config/dyatel-consumer.key)"
dyatelctl up <host-id> --side consumer --key ~/.config/dyatel-consumer.key
```

A client *serves* the forwarded ports: the proxer DNATs public traffic into
the tunnel and the client answers on its tunnel address. A consumer cannot do
that — nothing DNATs into it, and the only route its config carries is the
client's address. So `--side consumer` does the opposite: it listens on the
forwarded ports **on the consumer's own machine** and dials them across the
tunnel to the client. With the game server on `127.0.0.1:25565` on the
client's side, `nc localhost 25565` on the consumer's machine reaches it.

The bridge is TCP only; a UDP forward is skipped with a line in the log. Just
like the client path, it pulls the forward list every `--poll` tick, keeps the
last known set when the API is unreachable, and needs no firewall edits.
---

## 3. Troubleshooting

| symptom | cause | fix |
|---|---|---|
| handshake OK, no echo reply | missing route, or client-side UFW dropped the reply | §1.5; check `ip route get <peer-tunnel-ip>` on the proxer |
| no handshake at all | wrong endpoint/port, public port not open, or plain WG filtered on the route | `dyatelctl status`, then `ufw status` on the proxer; retry with `--transport amneziawg` (default) |
| config says `{{PRIVATE_KEY}}` | placeholder never substituted | fill it from your local key file |
| `412: consumer key not registered` | the consumer has not submitted a BYOK public key | §2 step 2 |
| TCP works, UDP over IPv4 silent, IPv6 UDP fine | a forwarded datagram arrived with a stale UDP checksum (deferred by the sender, adjusted by DNAT) | fixed in v2.12.0 by the client; upgrade `dyatelctl` |
| forward created but nothing listens | reconciler has not ticked yet | `dyatelctl reconcile` |

---

## 4. Cheat sheet

```bash
dyatelctl me                                  # who am I, which auth
dyatelctl hosts list                          # my hosts (as client or consumer)
dyatelctl hosts config <id> client            # client-side wg-quick config
dyatelctl hosts config <id> consumer          # consumer-side wg-quick config
dyatelctl hosts edit <id> --keepalive 15      # mutable knobs only
dyatelctl tokens create --label laptop        # mint a full PAT (shown once)
dyatelctl tokens create --label runtime --scope host_read --host my-mc  # read-only token for one host
dyatelctl tokens list / rm <id>               # audit / revoke
dyatelctl users list dima                     # invitation directory
dyatelctl events --limit 20                   # audit trail
dyatelctl reconcile                           # force a loop pass
dyatelctl hosts export <id> --out dyatel.conf # one-file Tier 0 (no API)
```
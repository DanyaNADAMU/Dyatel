# Deploy and verification contours

How Dyatel reaches a server, and what counts as evidence that it did.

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


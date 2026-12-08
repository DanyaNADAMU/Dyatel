# CI and release pipeline

What runs on a push, what runs on a tag, and what CI deliberately never does.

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


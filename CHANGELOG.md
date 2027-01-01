# Changelog

## [Unreleased]

### Deferred

- Real-VPS idempotence run of the Ansible role over SSH. The Ubuntu runner used
  an existing lab certificate. Public DNS, Let's Encrypt issuance and renewal
  still need verification on a real VPS. See the [VPS guide](docs/VPS.md).

## [0.1.0] - 2027-01-01

### Added

- A Docker lab with an Nginx HTTPS edge, a private Node.js API and a key-only
  SSH bastion with fail2ban. Published ports bind to loopback by default.
- An optional [Cloudflare Tunnel](docs/TUNNEL.md) for public access to the edge
  without opening an inbound port. The edge counts each visitor by their own
  address. The quick tunnel was tested. A named tunnel on a real domain still
  needs verification.
- A 34-check audit and a baseline comparison with JSON and Markdown reports.
  The [three-minute demo](docs/DEMO.md) shows how to reproduce the comparison.
- A traffic report, certificate and audit status, and an optional Loki, Alloy
  and Grafana log viewer.
- An Ubuntu 24.04 Ansible role, [threat model](docs/THREAT-MODEL.md),
  [architecture diagrams](docs/ARCHITECTURE.md) and [runbook](docs/RUNBOOK.md).
- CI lint, tests, secret and configuration checks, advisory image scans,
  a live smoke test and a weekly fresh-clone check.

### Security

- Both edge containers mount only the TLS leaf directory. The CA key and
  operator's private SSH key stay on the host.
- Existing labs migrate their leaf pair on the next `up` or `certs` run.
  The generator stops for an incomplete CA before moving legacy files.

[Unreleased]: https://github.com/vuongnguyen-se/application-hardener/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/vuongnguyen-se/application-hardener/releases/tag/v0.1.0

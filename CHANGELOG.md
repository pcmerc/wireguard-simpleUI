# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.1] - 2026-12-10

### Added
- Container images published to GitHub Container Registry (`ghcr.io/pcmerc/wireguard-simpleui`) for `linux/amd64` and `linux/arm64`, including `-amneziawg` variants. Each release publishes `X.Y.Z`, `X.Y` and `latest`; images carry an SBOM and build provenance.
- README instructions for running the prebuilt images: quick start without cloning, image tags, upgrading, external databases and AmneziaWG.

### Changed
- The Docker build cross-compiles the Go binary on the build host, so multi-arch images build faster.

### Note
- v0.1.0 has no published container images; use 0.1.1 or later.

## [0.1.0] - 2026-12-10

This is the first release of **wireguard-simpleUI**: an all-in-one WireGuard server with a web UI, written in Go. It supports multiple users with role-based access control (RBAC) and filters traffic with either iptables or nftables.

### Highlights
- **Access control:**
  - Four roles (admin, operator, viewer, user), with access limited by group and by client ownership.
  - Users with the user role can create their own clients up to a quota.
- **Authentication:**
  - Passwords are hashed with Argon2id and checked against a password policy.
  - TOTP 2FA rejects reused codes and comes with recovery codes.
  - Failed logins are rate-limited and lock the account.
  - Single sign-on with Google, GitHub or generic OIDC (Authelia, Authentik), with an allowlist and claim mapping onto roles and groups.
- **Security hardening:**
  - Secrets are encrypted at rest with AES-256-GCM.
  - Sessions are stored only as hashes.
  - Forms have CSRF protection, and pages send a strict Content-Security-Policy.
- **Clients:**
  - Create, edit, delete, enable and disable clients, with search, filter, sort, pagination and bulk actions.
  - Keys are generated on the server, or the device registers its own public key.
  - Configs can be downloaded or copied, or exported as a QR code or PNG.
  - Supports key rotation, preshared keys, one-time links and expiry by date and time.
- **Networking:** IPv6 and arbitrary CIDRs.
- **Firewall:**
  - The backend is iptables, nftables or auto.
  - Per-client filtering works on both backends.
  - Rules stay in place on shutdown, so traffic is never left unfiltered.
- **Monitoring:** per-client Tx/Rx charts, and metrics for Prometheus and as JSON.
- **Storage and TLS:**
  - SQLite by default, with MySQL and PostgreSQL as options.
  - TLS can be off, use a certificate file, or use ACME.
- **Interface:** Go templates and htmx, light and dark mode, Gravatar avatars, and 10 languages.
- **Docker:**
  - Hardened production compose files, plus a development setup.
  - Experimental AmneziaWG image (build target `amneziawg`).

### Getting started
See the [README](README.md) for the Docker quick start, installing without Docker, and configuration. See [SECURITY.md](SECURITY.md) for the hardening checklist.

### Known limitations
- AmneziaWG support is experimental. It has been built and smoke-tested in CI but not tested against a real peer.
- This is a 0.x release, so configuration and database schema may still change.

[Unreleased]: https://github.com/pcmerc/wireguard-simpleUI/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/pcmerc/wireguard-simpleUI/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/pcmerc/wireguard-simpleUI/releases/tag/v0.1.0

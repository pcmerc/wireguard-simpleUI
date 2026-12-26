# CLAUDE.md

Guidance for Claude Code when working in this repository.

## Commits and authorship

- Author and commit as the maintainer, not as Claude:
  ```bash
  git config user.name pcmerc
  git config user.email 7016277+pcmerc@users.noreply.github.com
  ```
- Do not add `Co-Authored-By: Claude` or `Claude-Session:` trailers to commit messages.

## Project

wireguard-simpleUI is an all-in-one WireGuard server and web UI written in Go. The module path is `github.com/pcmerc/wireguard-simpleui`.

- `cmd/wireguard-simpleui`: entry point.
- `internal/`: `auth`, `config`, `core`, `firewall` (iptables/nftables), `i18n`, `metrics`, `rbac`, `secure`, `store` (SQLite/MySQL/PostgreSQL), `web`, `wg`.
- `web/`: Go templates, static assets (htmx, Chart.js vendored) and `locales/` (10 languages).

## Commands

- `make build`: build the binary into `bin/`.
- `make dev`: run locally with the mock WireGuard device and no firewall.
- `make test`: run the tests with the race detector.
- `make test-db`: run the command, store, core, cluster and web tests against PostgreSQL and MySQL.
- `make lint`: gofmt and go vet.
- `make vuln`: govulncheck.

## Releases

- A release is a merged PR that adds `## [X.Y.Z] - YYYY-MM-DD` to `CHANGELOG.md` (keep `## [Unreleased]` above it). `.github/workflows/release.yml` tags the commit, creates the GitHub release from that section and publishes the images once CI passes on `main`; don't push tags by hand.
- Update the version references in `README.md` and `.env.example` in the same PR.

## Conventions

- Security is the top priority. Keep the CSP free of inline scripts, check RBAC scope on every object access (return 404 when out of scope), and encrypt secrets at rest.
- Every UI string goes through i18n, with the key added to all 10 catalogs in `web/locales/`. `internal/i18n` tests fail on missing keys.
- Firewall rules must fail closed: never remove them while the WireGuard interface is up.

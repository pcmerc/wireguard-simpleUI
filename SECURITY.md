# Security

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
**Security → Report a vulnerability** on this repository rather than in a
public issue. Include the affected version, a description and, if possible,
steps to reproduce.

## Security model

wireguard-simpleUI runs with network administration privileges and holds VPN
private keys, so the web UI is treated as a high-value target.

### Authentication
- Passwords are hashed with **Argon2id** (t=3, 64 MiB, p=2). Hashing runs
  behind a concurrency limit so login floods cannot exhaust memory.
- Policy: at least 12 characters from three character classes, or a passphrase
  of 20+ characters; common passwords and passwords containing the username are
  rejected.
- Failed logins are rate-limited per IP and per username, and accounts lock
  with exponential backoff (1 minute up to 1 hour). Login errors are generic,
  and unknown usernames take as long as known ones (no user enumeration).
- **TOTP 2FA** (RFC 6238) with replay protection: each time step is accepted
  at most once. Ten single-use recovery codes are stored as keyed HMACs.
  Administrators can make 2FA mandatory per role (admins by default).
- Disabling 2FA or regenerating recovery codes requires re-authentication.
- **SSO** uses the authorization code flow with PKCE (S256), `state` and
  `nonce`, verified ID tokens, and requires a verified email. Users must match
  an allowlist (emails, domains, GitHub organizations or mapped groups).

### Sessions
- 256-bit random session tokens. Only their SHA-256 hash is stored, so a
  database leak does not leak sessions.
- Cookies are `HttpOnly`, `SameSite=Lax`, and `Secure` with the `__Host-`
  prefix when served over HTTPS.
- Idle (30 min) and absolute (12 h) timeouts. The session ID is rotated at
  login and after 2FA. Password changes, role changes and account disabling
  end the user's other sessions.

### Authorization
- Every route checks a permission from a fixed role matrix, and every client
  object is checked against the subject's scope (groups and ownership). List
  queries are scoped in SQL.
- Objects outside the subject's scope return 404, not 403.
- Form fields the role may not change (state, group, owner, network,
  firewall rules) are ignored server-side, not just hidden in the UI.
- The last active administrator cannot be removed, disabled or demoted.

### Request protection
- **CSRF**: double-submit token (`SameSite=Strict` cookie plus form field or
  header), verified in constant time, together with Go's `CrossOriginProtection`
  (Fetch Metadata / Origin checks). Login is also protected.
- **Content Security Policy** without `unsafe-inline` or `unsafe-eval`
  (`default-src 'none'`), plus `X-Frame-Options: DENY`,
  `frame-ancestors 'none'`, `nosniff`, `Referrer-Policy: no-referrer`, COOP/CORP,
  HSTS over HTTPS, and `Cache-Control: no-store` on dynamic pages.
- Output is escaped by Go's `html/template`. Redirect targets are restricted
  to local paths (no open redirects).
- `X-Forwarded-For` is honoured only from configured trusted proxies.

### Secrets at rest
- WireGuard private keys, preshared keys and TOTP secrets are encrypted with
  **AES-256-GCM** using keys derived (HKDF) from a master key. Each ciphertext
  is bound to its record (associated data), so values cannot be swapped
  between rows.
- The master key comes from `WGSUI_SECRET_KEY(_FILE)` or a generated
  `secret.key` (mode 0600) in the data directory. Keep it out of database
  backups if you can (use the `_FILE` option with a Docker secret).
- One-time link tokens are 256-bit random values stored as SHA-256 hashes.
  They expire, and they are consumed atomically, only on an explicit download
  or QR request (link previews do not consume them).
- Devices can keep their own private key (*register device key*); the server
  then never sees it.

### System interaction
- No shell is ever invoked. `ip`, `wg`, `nft` and `iptables-restore` are run
  with argument vectors; all values (interface names, keys, CIDRs, ports,
  protocols, IDs) are parsed into typed values and validated before rendering.
- WireGuard configuration is written to a 0600 temporary file in a 0700
  directory and removed immediately after `wg syncconf`.
- Firewall rules are applied atomically and stay in place while the service is
  stopped, so per-client filtering does not fail open during restarts.

### Auditing
Every security-relevant action is written to the audit log with actor, IP,
target and a description (never secrets).

## Hardening checklist

- [ ] Put the UI behind HTTPS (reverse proxy or built-in ACME) and set `WGSUI_BASE_URL=https://…`.
- [ ] Do not expose port 5000 publicly; bind it to localhost or a management network.
- [ ] Set `WGSUI_TRUSTED_PROXIES` to your proxy's address only.
- [ ] Keep 2FA mandatory for admins (and consider operators).
- [ ] Use SSO allowlists and a low `default_role` for auto-provisioned users.
- [ ] Store `WGSUI_SECRET_KEY` as a secret separate from the data volume, and back it up.
- [ ] Use a dedicated metrics token, and scrape over TLS or a private network.
- [ ] Prefer device-held keys for high-value clients.
- [ ] Review the audit log regularly; adjust retention in Settings.
- [ ] Keep the image up to date (`make vuln` runs `govulncheck`).

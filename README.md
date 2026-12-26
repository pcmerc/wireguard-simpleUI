# wireguard-simpleUI

[![Release](https://img.shields.io/github/v/release/pcmerc/wireguard-simpleUI?sort=semver)](https://github.com/pcmerc/wireguard-simpleUI/releases/latest)
[![CI](https://github.com/pcmerc/wireguard-simpleUI/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/pcmerc/wireguard-simpleUI/actions/workflows/ci.yml)
[![License: GPL v3 or later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](LICENSE)

An all-in-one WireGuard server and web UI written in Go, with **role-based
access control** for teams. It ships as a single static binary (or Docker
image) that runs the VPN interface, the firewall rules and a modern web UI.

**Latest release: [v0.14.9](https://github.com/pcmerc/wireguard-simpleUI/releases/tag/v0.14.9)**:
a security fix so a connected client can no longer keep another from
connecting, with fixes for the browser's *Back* button, the email and profile
forms, and the settings; upgrading is recommended. Coming from 0.14.5 or
earlier, it also brings further security and reliability fixes. Read the
[notes](#upgrading) first, above all if you make backups with `backup -` in a
terminal, with distributed mode and, coming from 0.14.3 or earlier, with single
sign-on that gives roles or groups, PostgreSQL, a second Docker Compose file,
workers, or a network that reaches the server by two interfaces. Coming from
0.11.2 or earlier, **clients of disabled accounts stop working** (since
0.12.0).

New since 0.14.0: an existing WireGuard server can be
[taken over](#taking-over-a-wireguard-server) with its clients from its
`wg0.conf`, and the devices go on without a change. The server can also make
the routes to [networks behind clients](#networks-behind-clients), and it
leaves the interfaces of other WireGuard servers on the host alone.

![Dashboard](docs/screenshots/dashboard.png)

| Clients | Client detail | Dark mode, Japanese |
|---|---|---|
| ![Clients](docs/screenshots/clients.png) | ![Client](docs/screenshots/client.png) | ![Dark](docs/screenshots/clients-dark-ja.png) |

## Features

**Clients**
- List, create, edit, delete, enable and disable clients.
- Search, filter (status, group), sort and paginate; bulk enable, disable and delete.
- Generate keys in the app, let the device make its own through a one-time link, or register its public key by hand. In the last two cases the private key never leaves the device, and a setting makes that the rule.
- Download or copy the full configuration, or a template when the device holds the key.
- QR code and PNG export when the app manages the private key. A configuration too large for a QR code can be downloaded; trying does not use up a one-time link.
- Rotate key pairs; add, rotate or remove preshared keys.
- One-time download links with expiry. Opening a link does not consume it, so link-preview bots cannot burn it. New keys or a new preshared key revoke a client's links.
- Client expiry with date and time; expired clients are disabled automatically.
- **Unused clients** are disabled automatically after a number of days you choose, with a warning to their owners before.
- IPv4 and IPv6 dual stack, CIDR addressing with automatic allocation, site-to-site with
  [networks behind clients](#networks-behind-clients).
- **Per-client firewall filtering**: allowed destinations by CIDR, protocol and port.
- **Access by group**: name what is behind the VPN ("NAS", "Git server") and tick which groups reach it. A change applies to all their clients at once, and each client's page says what it can reach and why.
- **Regular sign-in**: the clients of a group work only for some hours after their owner signed in and unlocked them, so a lost laptop or a copied configuration stops working by itself.
- **When someone leaves**: disabling an account cuts off its clients at once, everywhere, and deleting it disables them.

**Monitoring**
- Live dashboard of connected clients, per-client Tx/Rx charts.
- **History**: when and from which address each client connected, first connections from a new network, data moved per day and month, and clients that nobody uses.
- **Alerts** by email, Slack, Microsoft Teams or signed webhook when a worker is offline, settings cannot be applied, a scheduled backup fails, the audit log is not forwarded, or accounts are locked; and when it works again.
- Prometheus `/metrics` and JSON `/api/v1/metrics`, protected by a bearer token.

**Users and security**
- Users and groups with RBAC: admin, operator, viewer and self-service user roles; access scoped by group.
- CSV import of users, with email invitations or single sign-on, and an optional first client per user.
- CSV import of clients, with or without an owner, and optional emailed one-time links.
- [Taking over an existing WireGuard server](#taking-over-a-wireguard-server) from its `wg0.conf`: the devices go on without a change.
- Local accounts (Argon2id), two-factor authentication with passkeys (WebAuthn) or an authenticator app (TOTP), recovery codes, and mandatory 2FA or passkeys per role.
- Limits of data per day, week or month and of speed, per group, user or client: when the data is used up, the clients are cut off, slowed down or only told.
- Administration only from networks you choose, such as the VPN: a stolen password is not enough from elsewhere.
- Passwordless sign-in with a passkey, which proves both factors at once.
- Password and 2FA changes (passkeys included), new recovery codes, a new role, and an administrator's disable or *Unlink SSO*, sign the account out of its other sessions.
- Sign-in with Google, GitHub or any OpenID Connect provider (Authelia, Authentik, Keycloak, …), with allowlists and claim-to-role/group mapping.
- Audit log of every change, failed sign-in and password reset request; those
  from the public pages are recorded within limits, so nobody can fill the
  database through them. A failed sign-in is recorded and counts towards the
  lockout even when the browser closes the connection early. Viewing or
  downloading a client configuration, QR code or backup, also through a
  one-time link, is always recorded, and refused when it cannot be; so is
  creating or emailing a one-time link.
- Audit log filters by topic and date, export as CSV or JSON, and optional
  forwarding of every entry to a syslog server or the service's output.
- Active sessions: users see where they are signed in and end one session or
  all others; administrators do the same for any account.
- Encrypted backups of the database and the secret key: scheduled, downloaded by administrators or made on the command line, and restored with one command, also onto a new server or another database.

**Email (SMTP)**
- Invite users by email: they choose their own password through a single-use link.
- Self-service password reset ("Forgot password?") with rate limits and no account enumeration.
- Email a client its one-time link to the configuration or to set up its own key (the configuration itself is never attached).
- Send alerts to an email address.
- Security notices for password, 2FA, passkey and email address changes and account lockouts.
- Warnings before a client expires, is disabled because nobody uses it, or has used up its data.

**Platform**
- Firewall backends: **nftables**, **iptables** or **auto** (prefers nftables). Switchable at runtime.
- Storage: SQLite (pure Go, no CGO), MySQL/MariaDB or PostgreSQL.
- TLS: behind a reverse proxy (default), certificate files, or automatic Let's Encrypt (ACME).
- Experimental AmneziaWG support (obfuscation parameters, `awg`/`amneziawg-go`).
- Optional Gravatar avatars, automatic light/dark mode, 10 languages: English, German, French, Spanish,
  Chinese, Japanese, Russian, Portuguese, Italian, Dutch.
- **Distributed mode**: one main server manages WireGuard servers in other locations; clients get a configuration per location they may use.
- Docker configurations for production and development.

## Quick start (Docker)

Prerequisites: Docker with the Compose plugin, a Linux host with WireGuard
support (kernel module, or `/dev/net/tun` for the userspace fallback), and UDP
port 51820 reachable from the internet. The container cannot load kernel
modules. On kernels before 5.6, or for the AmneziaWG kernel module, load the
module on the host (`sudo modprobe wireguard`, and add it to
`/etc/modules-load.d/` so it loads at boot).

Prebuilt images are published to GitHub Container Registry for `linux/amd64`
and `linux/arm64`, so you don't need to clone the repository or install Go.

```bash
mkdir wireguard-simpleui && cd wireguard-simpleui
curl -fsSLO https://raw.githubusercontent.com/pcmerc/wireguard-simpleUI/main/docker-compose.yml
curl -fsSL -o .env https://raw.githubusercontent.com/pcmerc/wireguard-simpleUI/main/.env.example
chmod 600 .env   # it can hold passwords
```

Edit `.env`: set `WGSUI_ENDPOINT` (the public host name or IP clients connect
to), `WGSUI_BASE_URL`, and the image to run:

```bash
WGSUI_IMAGE=ghcr.io/pcmerc/wireguard-simpleui:latest
```

Then start it and read the initial administrator password:

```bash
docker compose pull
docker compose up -d --no-build
docker compose logs wireguard-simpleui | grep -A3 "initial administrator"
```

The first start creates the `admin` account and prints a random password
**once** to the log. Set `WGSUI_ADMIN_PASSWORD` (or `_FILE`) to choose it
yourself. You must change it at first sign-in, and administrators must enrol in
2FA (a passkey or an authenticator app) before doing anything else
(configurable in Settings).

The UI listens on `127.0.0.1:5000`. Publish it through a TLS reverse proxy
(see [TLS](#tls)), or use the built-in ACME mode.

### Image tags

Images are at `ghcr.io/pcmerc/wireguard-simpleui`:

| Tag | Contents |
| --- | --- |
| `latest` | The latest release (see the note below) |
| `X.Y.Z`, `X.Y` | A specific release, or the latest patch of a minor release |
| `main` | The latest build of the `main` branch (unreleased; not for production) |
| `sha-<commit>` | The build of a specific commit |
| any of the above + `-amneziawg` | The same build with AmneziaWG (experimental), e.g. `latest-amneziawg` |

Pin a release tag such as `0.14.9` in production so upgrades happen only when
you change it. A floating tag such as `latest` or `0.2` moves on the registry
with each release, but Docker keeps using the copy it already downloaded:
`docker compose up` doesn't check for a newer one, so run `docker compose pull`
to update it (see [Upgrading](#upgrading)). v0.1.0 has no published images; 0.1.1 is the first release on
the registry. Each image carries an SBOM and build provenance, which you can
inspect:

```bash
docker buildx imagetools inspect ghcr.io/pcmerc/wireguard-simpleui:latest --format '{{ json .Provenance }}'
docker buildx imagetools inspect ghcr.io/pcmerc/wireguard-simpleui:latest --format '{{ json .SBOM }}'
```

### Upgrading

Change `WGSUI_IMAGE` in `.env` if you pin a version, then:

```bash
docker compose pull
docker compose up -d --no-build
```

With PostgreSQL, MySQL or a worker, `COMPOSE_FILE` in `.env` must name the
files that you started with first, for example
`COMPOSE_FILE=docker-compose.yml:docker-compose.postgres.yml`: these commands
do not know of files that were given with `-f`, and would start a new and
empty server instead. `docker compose config | grep DB_` shows whether the
database is there.

Run `docker compose pull` with a floating tag such as `latest` too: without it,
Docker keeps running the copy it already has. The version in the page footer
shows which release is running. If it is older than expected, check which image
compose uses:

```bash
docker compose config | grep image:
```

It must start with `ghcr.io/pcmerc/`. Without `WGSUI_IMAGE` in `.env`, compose
uses `wireguard-simpleui:latest`, the name of an image built locally from
source, which `docker compose pull` doesn't update; a local build without a
version argument shows `dev`. Always start with `--no-build` when you use a
published image, so compose never builds one in its place.

The database schema is migrated automatically at start. Data lives in the
`wgsui-data` volume; make a backup before upgrading (see
[Backup and restore](#backup-and-restore)).

**Going back to an earlier version.** When the later version changed the
database, as the notes below say, the earlier one does not start on it and
does not restore a backup over it either. Stop the service and move the
database away first: with SQLite, `wireguard-simpleui.db` and the files that
end in `-wal` and `-shm` in the data directory; with MySQL or PostgreSQL,
let the earlier version use a new, empty database. Then
[restore](#backup-and-restore) the backup made before the upgrade with the
earlier version. What was changed since then is lost.

**Upgrading to 0.14.9.** A security fix (what clients send by UDP no longer
leaves from the port that WireGuard listens on) and fixes for the web
interface. The database does not change: 0.14.1 to 0.14.8 can use it again.
Update the main server and the workers in any order; there is nothing to do.
Coming from 0.14.7 or earlier, read the notes for 0.14.8 below too.

**Upgrading to 0.14.8.** Fixes for the web interface, emails and memory. The
database does not change: 0.14.1 to 0.14.7 can use it again. Update the main
server and the workers in any order; there is nothing to do. Pages that are
open during the upgrade go on working. Stopping the service can take up to 8
seconds longer while emails wait. Coming from 0.14.6 or earlier, read the notes
for 0.14.7 below too.

**Upgrading to 0.14.7.** Fixes and corrected translations. The database does
not change: 0.14.1 to 0.14.6 can use it again. Update the main server and the
workers in any order; there is nothing to do. Coming from 0.14.5 or earlier,
read the notes for 0.14.6 below too.

**Upgrading to 0.14.6.** Security and reliability fixes. The database does not
change: 0.14.1 to 0.14.5 can use it again. Update the main server and the
workers in any order. Coming from 0.14.4 or earlier, read the notes for 0.14.5
below too.

- **Backups made on a terminal** with `backup -`, such as with
  `docker exec -it … backup - > wgsui.wgsbk`, cannot be restored as they are:
  the terminal changed them. Make a new one, without `-t` or with the name of a
  file. A file that has the text `Backup written to` at its end is such a one.
  If you need it, this repairs it:

  ```bash
  perl -0777 -pe 's/\r\n/\n/g; s/^.*?(?=WGSUIBK1)//s; s/(?:(?:Note: |warning: |time=)[^\n]*\n)*Backup written to .*\z//s' wgsui.wgsbk > repaired.wgsbk
  ```
- **Expiry dates**: a year typed with two digits, such as 27, was saved as no
  expiry date. Look for clients without one that should have one.
- **Clients of accounts that no longer exist** are disabled at the first start;
  the log and the audit log name them. Give those that are still needed an
  owner, or none, and enable them.
- `WGSUI_ADMIN_PASSWORD_FILE` is not needed once there is an account. Take the
  setting out together with the file, and with its volume or secret: Docker
  makes a directory in place of a file that is missing, and the server does not
  start with that. An empty file can stay.
- **Workers**: one whose secret key is missing or damaged disconnects its
  clients before it stops. If the key comes from a file on a volume that is
  mounted late, start the worker after it.
- A **main server** that no worker can join, with `certificate has expired or is
  not yet valid` in the worker's log although all clocks are right, was started
  first with a wrong clock. If no worker ever joined, stop it, run
  `DELETE FROM app_settings WHERE name IN ('cluster_key', 'cluster_cert')` in its
  database, start it, and make a new join token. With SQLite, the database is
  the file `wireguard-simpleui.db` in the data directory or volume; the image
  has no `sqlite3` command, so use one of the host.
- **Email**: a new SMTP server needs the password to be entered again. If you
  changed the server before without entering it, that server got the password of
  the one before: change this password.
- An `.env` file that you copied from the repository can be read by every user
  of the host: `chmod 600 .env`.
- **Clocks**: a server whose clock is more than 10 minutes behind what it saved
  last counts no data until the clock is set, or for an hour. That can happen
  once after the upgrade if the clock was ahead before.
- **Several main servers with one database** need host names that differ and
  clocks that agree: see [SECURITY.md](SECURITY.md#several-servers-with-one-database).
- **Audit log forwarding**: when the service stops, its log can say that the log
  server did not close the connection in time. Some of the last entries may be
  missing there; the audit log has them.

**Upgrading to 0.14.5.** Security and reliability fixes. The database does not
change: 0.14.1 to 0.14.4 can use it again. Coming from 0.14.3 or earlier, read
the notes for 0.14.4 below too.

- **Distributed mode**: a server that runs without `WGSUI_CLUSTER_MODE=main`,
  but was a main server before, no longer serves the clients that may not use
  it. If you see this in the log or on the dashboard, set the mode again, or go
  [back to one server](#distributed-mode) as described there. A server that
  never had locations is not affected.
- **Preshared keys**: if a client could not connect after its preshared key was
  removed, it can after the upgrade.
- **Clients with restricted access**: the check of the interface by which a new
  connection to one of them arrives also covers the tunnel. A client with
  [networks behind it](#networks-behind-clients) opens such connections only
  from networks that this host reaches through the tunnel.
- The log names settings that have no effect, such as misspelt `WGSUI_`
  variables: look at it after the first start.
- **Workers**: the file with the spent join token is no longer needed. Before
  you go back to an earlier version, take `WGSUI_CLUSTER_JOIN_TOKEN_FILE` out
  too if you removed the file.

**Upgrading to 0.14.4.** Security and reliability fixes; upgrading is
recommended. The database does not change: 0.14.1 to 0.14.3 can use it again.
Coming from 0.14.2 or earlier, read the notes below too.

- **Single sign-on**: a role is taken from the provider at each sign-in only
  when the provider has `role_mappings`. Without them, the role that an
  administrator chose stays. A group that `group_mappings` names and that does
  not exist is created as a [restricted](#access-by-group) one, whose clients
  reach nothing until you allow it. When the provider does not tell somebody's
  groups at that moment, and roles or groups depend on them, the sign-in is
  refused instead of taking them away. Large providers leave the groups out for
  members of very many of them: let yours send only the groups that the
  application needs. When you take all `role_mappings` out of the
  configuration, the accounts keep the roles they have: check them. A
  `default_role` that is none, such as a mistyped one, is now `user`, and the
  log names it at the start, as it does a mapping to a role that is none. See
  [Claim mapping](#single-sign-on).
- **Docker Compose with PostgreSQL, MySQL or a worker**: name the files in
  `COMPOSE_FILE` in `.env` before you upgrade, as described above.
- **Clients with restricted access**: a new connection *to* one of them, or a
  packet that looks like one, is accepted only on the interface by which this
  host reaches the sender, and nothing is accepted from outside the VPN with an
  address of the VPN. Networks whose traffic arrives on one interface and
  leaves by another, such as a second internet connection, and hosts that also
  bridge virtual machines, may need a rule or a setting of the host: see the
  notes about the [firewall](#firewall). The kernel needs the modules
  `nft_fib_inet` (nftables), or `ipt_rpfilter` and `ip6t_rpfilter` (iptables),
  which most distributions load on demand; the log says when they are missing.
- **Expiry dates**: earlier versions moved the expiry of a client by an hour
  each time its form was saved, when the clocks change between that day and the
  expiry. The form shows the time that is stored: check the clients whose
  access ends at a certain time.
- **PostgreSQL**: version 14 and older are no longer supported by the
  database driver. With `sslmode=verify-ca` and no `sslrootcert`, the name in
  the database's certificate is checked too.
- **Restore**: the record of a server that a crash of its host left, or one
  that a version before 0.14.4 left when it was killed, no longer counts as
  stopped by itself. Let the service run for some minutes and stop it, or pass
  `-force`.
- **Names** with format characters, which are invisible or change the
  direction of the text, stay as they are until they are saved again, and lose
  these characters then.
- **Data limits**: update the workers too. The main server can tell a late
  report from a new one, and a client that was made again from its
  predecessor, only when the worker says it. Main server and workers can be
  upgraded in any order.
- **Distributed mode**: when the log says at the start that distributed mode is
  off although the data has [locations](#distributed-mode), set
  `WGSUI_CLUSTER_MODE=main`. Until then 0.14.4 serves every client, also
  those that may use only other locations.
- With `docker-compose.yml` or `docker-compose.worker.yml` on a host whose
  kernel has no WireGuard, take over the two new lines under `tmpfs`: the
  userspace implementation keeps its socket there.
- When the name of the data directory has a `?`, `#` or `%`, earlier versions
  made the SQLite database at another place, outside of it. The server does
  not start then, and says which file to move.
- Giving a group another name asks administrators to confirm their identity
  when they last did so more than 10 minutes ago.
- The program does not start with a command that it does not know. Earlier
  versions ignored it and started the server: check a unit of your own.

**Upgrading to 0.14.3.** Security and reliability fixes. No configuration
changes are needed, and the database does not change: 0.14.1 and 0.14.2 can
use it again. Coming from 0.14.0 or earlier, read the notes for 0.14.1 below
too.

- **Two installations of wireguard-simpleUI on one host**: only the one that
  serves clients first does so now, also when their interfaces have different
  names. The other one says so on its dashboard. Their firewall rules have the
  same names, so each replaced those of the other. Give each a network of its
  own, as in a container, or put all clients into one of them, and upgrade or
  stop all installations on the host: an older one goes on replacing the rules.
  Workers count as installations too.
- If you run several servers with one database, update all of them: only then
  does each apply the changes of the others within seconds.
- In distributed mode, main server and workers can be upgraded in any order.
- With `docker-compose.yml`, take over the change to `WGSUI_BASE_URL` and
  `WGSUI_TRUSTED_PROXIES` when you set these in `config.yaml` and not in
  `.env`: the old file replaced them with nothing. Check the values first, as
  they begin to count: with a base URL of `https://`, signing in over plain
  HTTP stops working.
- Administrators are asked to confirm their identity for more changes to
  accounts and groups, and everyone when they sign out their other sessions.

**Upgrading to 0.14.2.** No configuration changes are needed, and the database
does not change: 0.14.1 can use it again. Coming from 0.14.0 or earlier, read
the notes for 0.14.1 below too.

- Creating or deleting a group or a resource, and changing
  [what groups can reach](#access-by-group), asks administrators to confirm
  their identity when they last did so more than 10 minutes ago.

**Upgrading to 0.14.1.** Security and reliability fixes. No configuration
changes are needed; the database gains a column, created automatically at
start.

- If several servers share a MySQL or PostgreSQL database, stop all of them
  before you start the first one on the new version. A server that upgrades
  the database now names others that use it in its log.
- To go back to 0.14.0, restore a backup made before the upgrade
  [into an empty database](#upgrading): 0.14.0 does not start on a database
  that 0.14.1 has used.
- A backup made by 0.14.1 can be restored only by 0.14.1 or later; backups
  from earlier versions restore as before.
- Behind a reverse proxy in `WGSUI_TRUSTED_PROXIES` that does not say from
  which address a request comes, a limit of
  [administration to some networks](#administration-from-some-networks-only)
  can no longer be set, and an address in `X-Forwarded-For` that cannot be
  read counts as outside of the networks. Have the proxy send the address: the
  log has a warning when it does not.
- A second installation of wireguard-simpleUI on the same host that uses the
  same interface name serves no clients any more and says so on its
  dashboard. Give it a network of its own, as in a container: since 0.14.3,
  another name in `WGSUI_WG_INTERFACE` is not enough.
- [Emails about clients](#email) no longer go to the address of a client
  whose owner may not choose whom the server writes to. Give accounts with the
  role user or viewer an email address: without one, nobody is told before a
  client of theirs expires or is disabled.
- When several servers share a database, keep their clocks the same: one that
  is more than five minutes behind another signs people out.
- In distributed mode, main server and workers can be upgraded in any order.
  What a client moved in the last moments before a worker removed it counts
  once the worker is updated too.

**Upgrading to 0.14.0.** Adds the way to
[take over an existing WireGuard server](#taking-over-a-wireguard-server). No
configuration changes are needed, and the database schema stays as it is: you
can go back to 0.13.0, and backups can be exchanged with it. If several
servers share a database, stop all of them before you start the first one on
the new version. In distributed mode, main server and workers can be upgraded
in any order. Coming from
0.12.0 or earlier, read the notes below too.

- If you made routes to networks behind clients yourself, they go on to
  work. The server can now [make them](#networks-behind-clients); 0.13.0
  does not.
- An interface with the name in `WGSUI_WG_INTERFACE` that belongs to another
  WireGuard server on the host is now left alone, instead of being used.
  The server's own interface has the alias `wireguard-simpleui`
  (`ip link show wg0`). One that 0.13.0 left there is known by its key. If
  the server's key has changed since, for example with a restored backup of
  another server, remove the interface before you start 0.14.0
  (`sudo ip link del wg0`).
- Run only one installation of wireguard-simpleUI on a host, unless each has a
  network of its own, as in a container: their firewall rules have the same
  names, so that each replaces those of the other. A server that finds the
  interface of another installation, with clients, now says so on the
  dashboard and changes nothing until that interface is removed. This
  includes one left over from an earlier installation with another key.

**Upgrading to 0.13.0.** Adds limits of data and speed and a notice about new
versions. Both are off until you turn them on, and no configuration changes
are needed. The database gains five columns and a table, created
automatically at start.

- What clients and users move is counted from the upgrade on, so the first
  day, week and month of a [limit of data](#limits-of-data-and-speed) begin
  with it.
- In distributed mode, main server and workers can be upgraded in any order,
  but a worker of 0.12.0 or earlier limits no speeds. It does cut off clients
  whose data is used up.
- If several servers share a MySQL or PostgreSQL database, stop all of them
  before you start the first one on the new version.
- To go back to 0.12.0, restore a backup made before the upgrade
  [into an empty database](#upgrading): 0.12.0 does not start on a database
  that 0.13.0 has used.
- A backup made by 0.13.0 can be restored only by 0.13.0 or later; backups
  from earlier versions restore as before.
- Coming from 0.11.2 or earlier, read the notes for 0.12.0 below too:
  **clients of disabled accounts stop working**.

**Upgrading to 0.12.0.** Ties VPN clients to their owner's account, and adds
the automatic disabling of unused clients and administration from some
networks only. The last two are off until you turn them on. No configuration
changes are needed; the database gains four columns and a table, created
automatically at start.

- **Clients of accounts that are disabled stop working with the upgrade.**
  Until now, a disabled account's clients went on. Before you upgrade, look
  at the disabled accounts on the **Users** page: enable the ones whose
  clients are still needed, or give those clients another owner. Servers and
  other shared devices that belong to someone's account can be exempted
  after the upgrade (*Works without its owner* on the client's edit page).
- **Deleting an account disables its clients**; before, they went on without
  an owner.
- One-time links of a client that is cut off do not work, and those made
  before the account was disabled end with it.
- If several servers share a MySQL or PostgreSQL database, stop all of them
  before you start the first one on the new version.
- To go back to 0.11.2, restore a backup made before the upgrade
  [into an empty database](#upgrading): 0.11.2 does not start on a database
  that 0.12.0 has used.
- A backup made by 0.12.0 can be restored only by 0.12.0 or later; backups
  from earlier versions restore as before.
- In distributed mode, main server and workers can be upgraded in any order.

**Upgrading to 0.11.2.** Security and reliability fixes. The database schema
stays as it is, and no configuration changes are needed, unless you use one of
the two sample secrets below.

- **The sample token of `.env.example`** (`generate-with-openssl-rand-hex-24`)
  is no longer accepted as `WGSUI_METRICS_TOKEN`: with it, the server does not
  start. Generate one with `openssl rand -hex 24`. If you set up an account
  with the sample password that this page showed for installing without Docker,
  change that password.
- With SQLite, the first start rewrites the database file once, without what
  versions before 0.11.1 left of deleted data. That needs free space of about
  twice the size of the file, and usually takes a few seconds. If it fails,
  the server starts as usual, logs a warning and tries again at the next start.
- Creating, changing and deleting a [location](#distributed-mode) needs a
  recent sign-in.
- **Operators** who own a client in a group that is not one of theirs, or in
  none, can do with it what a user can: they no longer enable it, move it or
  change its networks and rules (see [Roles and access](#roles-and-access)).
- Users, viewers and operators can make up to 300 changes and see client
  configurations up to 300 times an hour. Everyone can change their own email
  address up to five times a day, and a client can have up to 20 one-time
  links that work at a time.
- The server's networks can no longer be changed to ones that overlap a
  network routed to a client.
- In distributed mode, main server and workers can be upgraded in any order.

**Upgrading to 0.11.1.** Security and reliability fixes. No configuration
changes are needed, except perhaps in the host's own firewall; the database
gains three columns and an index, created automatically at start.

- **With the iptables backend, check what restricted clients use on the
  server itself**, such as a DNS server at its tunnel address or a web page.
  Their own rules, or those of their group, no longer let them past the
  host's `INPUT` chain. If that blocks connections by default, as with ufw or
  firewalld, allow them there as you do for other clients, for example
  `ufw allow in on wg0 to any port 53`. Nothing changes for forwarded traffic, for
  clients that are not restricted, or with nftables.
- Webhooks to an address of the server itself, also a public one, need
  `WGSUI_ALERTS_ALLOW_PRIVATE_WEBHOOKS=true`.
- An open dashboard no longer keeps you signed in past the idle timeout
  (30 minutes unless `WGSUI_SESSION_IDLE_TIMEOUT` says otherwise).
- That a client got another owner before the upgrade is known only when the
  history has a connection of the one before. For others, what their live
  statistics show from before can be seen until the device connects again;
  give the client a new key pair to be sure.
- If several servers share a MySQL or PostgreSQL database, stop all of them
  before you start the first one on the new version.
- To go back to 0.11.0, restore a backup made before the upgrade
  [into an empty database](#upgrading): 0.11.0 does not start on a database
  that 0.11.1 has used.
- A backup made by 0.11.1 can be restored only by 0.11.1 or later; backups
  from earlier versions restore as before.
- Update the main server and the [workers](#distributed-mode) in any order;
  the firewall fixes work on a worker once it is updated.

**Upgrading to 0.11.0.** Adds keys made on the device, alerts, and a history
of connections. No configuration changes are needed; the database gains
tables and two columns, created automatically at start.

- **The [history of connections](#history-of-connections) is on after the
  upgrade** and kept for 90 days. It holds the addresses that clients
  connect from, which are personal data: tell your users, or change or turn
  it off on the Settings page (0 days) before they connect. Nothing from
  before the upgrade is in it.
- Nobody gets an alert until an administrator adds a channel, and keys are
  made as before unless you choose otherwise.
- A one-time link now ends when its client gets another owner or group or
  the account that made it is deleted, and does not work while that account
  is disabled or may not make links for that client. Create a new one where
  that applies.
- If several servers share a MySQL or PostgreSQL database, stop all of them
  before you start the first one on the new version.
- To go back to 0.10.0, restore a backup made before the upgrade
  [into an empty database](#upgrading): 0.10.0 does not start on a database
  that 0.11.0 has used.
- A backup made by 0.11.0 can be restored only by 0.11.0 or later; backups
  from earlier versions restore as before. No backup holds the history.
- Update the main server and the [workers](#distributed-mode) in any order.

**Upgrading to 0.10.0.** Adds VPN access that needs a
[regular sign-in](#regular-sign-in). No configuration changes are needed; the
database gains a table and two columns, created automatically at start.

- Nothing changes for your clients until you turn it on for a group, or for
  the clients without one.
- If several servers share a MySQL or PostgreSQL database, stop all of them
  before you start the first one on the new version. An earlier version left
  running does not know which clients are locked and connects them.
- To go back to 0.9.0, restore a backup made before the upgrade
  [into an empty database](#upgrading): 0.9.0 does not start on a database
  that 0.10.0 has used. No client needs a sign-in
  then.
- A backup made by 0.10.0 can be restored only by 0.10.0 or later; backups
  from earlier versions restore as before. After a restore, every client
  that needs a sign-in is locked until its owner unlocks it again.
- Update the main server and the [workers](#distributed-mode) in any order:
  workers on earlier versions disconnect locked clients too.

**Upgrading to 0.9.0.** Adds access by group, active sessions, and audit log
export and forwarding. No configuration changes are needed; the database
gains three tables, created automatically at start.

- Nothing changes for your clients until you restrict a group, or the
  clients without one, on the **Groups** and **Resources** pages.
- If several servers share a MySQL or PostgreSQL database, stop all of them
  before you start the first one on the new version. An earlier version left
  running does not know which groups are restricted and lets their clients
  reach everything.
- To go back to 0.8.1, restore a backup made before the upgrade
  [into an empty database](#upgrading): 0.8.1 does not start on a database
  that 0.9.0 has used. Groups restrict nothing then;
  only the clients' own rules do.
- A backup made by 0.9.0 can be restored only by 0.9.0 or later; backups
  from earlier versions restore as before.
- Firewall rules now apply to connections that are already open: a client
  whose access is narrowed, or client isolation turned on, ends them.
- With the iptables backend, the rules that restrict clients are now in the
  `mangle` table, before the rules of Docker and others in the `filter`
  table. If you remove the rules by hand, use the commands under
  [Firewall](#firewall), also after going back to 0.8.1, which does not know
  the new chains. A host whose kernel has no `mangle` table for iptables can
  still serve clients, but not restrict or isolate them: use nftables there.
- If you use a connection tracking helper with restricted clients, such as
  the one for FTP, the extra connections it expects now need a rule too.
- Update the main server and the [workers](#distributed-mode) in any order,
  but update the workers before you restrict large groups: a main server on
  0.9.0 sends the access of groups to workers on 0.8.1 as rules of each
  client, which they enforce, but slowly when there are thousands. A client
  whose own rules and group together make more than 1024 rules reaches less
  than they allow there, and a change does not cut connections that are
  already open.
- If you change the name of the WireGuard interface (`WGSUI_WG_INTERFACE`),
  the interface with the old name is now removed at the next start, as the
  rules that restrict its clients go. One that you manage yourself stays, and
  its clients are disconnected.

**Upgrading to 0.8.1.** Security and reliability fixes. No configuration
changes are needed; the `passkeys` table gains a column, added
automatically at start.

- If several servers share a MySQL or PostgreSQL database, stop all of them
  before you start the first one on the new version, as for every upgrade
  that changes the database: an earlier version left running does not know
  the new data. One from before 0.8.0 lets users with a passkey, but no
  authenticator app, in without a second factor, and saving the settings on
  it removes the *Require a passkey* rule.
- A backup made by 0.8.1 can be restored only by 0.8.1 or later; backups
  from earlier versions restore as before.
- Each passkey now records the host name it was made for. Passkeys added
  under 0.8.0 are taken to be for the host name of `WGSUI_BASE_URL` at the
  first start of 0.8.1, so upgrade first and change that name afterwards. A
  passkey for another name is marked on its owner's 2FA page and no longer
  counts: a user whose role requires a second factor or a passkey, and who
  has no other, is asked to add one.
- Users who must use their passkey can no longer confirm a sensitive change
  with an authenticator app code; they use their password or a passkey.
- To require a passkey for administrators, the administrator who saves the
  setting must have one.
- An IPv4 network in `WGSUI_TRUSTED_PROXIES` written as IPv6, such as
  `::ffff:10.0.0.0/104`, now is the IPv4 network it names (`10.0.0.0/8`).
  Until now it matched nothing. One shorter than `/96` stops the server at
  start: write it as an IPv4 network.
- Update the main server and the [workers](#distributed-mode) in any order.

**Upgrading to 0.8.0.** Adds passkeys. No configuration changes are
needed; the database gains a `passkeys` table, created automatically at
start.

- Passkeys are on only when `WGSUI_BASE_URL` is an `https://` address with
  a host name, such as `https://vpn.example.com` (or `http://localhost`
  for testing). Without it the passkey buttons are hidden and everything
  works as before. Set it to the name users open the UI with: passkeys are
  bound to it and stop working when it changes (see
  [Two-factor authentication and passkeys](#two-factor-authentication-and-passkeys)).
- A backup made by 0.8.0 can be restored only by 0.8.0 or later; backups
  from earlier versions restore as before.
- An administrator's **Reset 2FA** also removes the user's passkeys. The
  authenticator app can now be turned off while a passkey remains; the 2FA
  page's *Disable 2FA* button became *Disable the authenticator app*.

**Upgrading to 0.7.16.** No configuration or database schema changes.

- A users or clients import, or a bulk action on clients, now stops when
  its sender is signed out or disabled, or their role or groups change,
  while it runs. What it did until then is kept and recorded in the audit
  log; the sender is sent to the sign-in page.
- Making new 2FA recovery codes now signs the account out of its other
  sessions, and an administrator's **Unlink SSO** signs the account out of
  all of them (the administrator's own session stays when they unlink
  their own account).
- An IPv4 network entered in its IPv4-mapped IPv6 form, such as
  `::ffff:10.0.0.0/104`, is stored as the IPv4 network it is
  (`10.0.0.0/8`), and one shorter than `/96` is refused. A network that
  an earlier version stored as `invalid Prefix` from such an entry stays
  as it is: enter it again.
- With `secret_key_file` set, a warning at start now says when group or
  others can read that file; make it readable by the service's user only.

**Upgrading to 0.7.15.** No configuration or database schema changes.

- Enabling or turning off 2FA now signs the account out of its other
  sessions, as a password change does. The session that made the change
  stays signed in.
- An administrator who resets their own password or 2FA on the Users page
  is signed out everywhere else too.
- A form is checked against the session once its whole body has arrived.
  A body over the 1 MiB limit is refused with status 413 before anything
  else is done with it.

**Upgrading to 0.7.14.** No configuration or database schema changes.

- Disabling or enabling an account now also revokes its pending
  invitation and password links, and a link no longer works while its
  account is disabled. After enabling an account, send it a new link.
- A user or group form refused because someone else changed one of the
  same fields now names those fields and shows them as they are now,
  keeping your other changes: check them and save again.

**Upgrading to 0.7.13.** No configuration, database schema or behaviour
changes. From this release on, wireguard-simpleUI is licensed under the GNU
General Public License v3.0 or later instead of the MIT License (see
[License](#license)).

**Upgrading to 0.7.12.** No configuration or database schema changes.

- A user or group form that was open in a browser during the upgrade
  cannot be saved: reload it and make the change again. A form opened after
  the upgrade saves only the fields changed in it, and is refused only when
  someone else changed one of those fields to another value meanwhile.
- A worker with a saved configuration it cannot apply, such as one saved by
  an earlier version with laxer checks, now disconnects its clients at once
  instead of at the offline limit, until the main server sends one it can
  apply.

**Upgrading to 0.7.11.** No database schema changes.

- An `allowed_emails` or `allowed_domains` entry of a sign-in provider that
  lower-casing would turn into another address or domain (such as one with
  `İ`, U+0130, or fullwidth letters) now stops the server at start, with an
  error that names it; correct or remove the entry. Entries are otherwise
  normalized like the addresses they are compared with (`@Example.COM`
  becomes `example.com`), and an internationalized domain matches in either
  spelling (`bücher.example` or `xn--bcher-kva.example`).
- A user form that was open in a browser during the upgrade cannot be
  saved: reload it and make the change again. The same happens when the
  account or its groups changed after the form was opened.
- A sign-in whose provider sends an email address that is not a single
  plain address is refused.
- Accounts whose addresses differ only in the spelling of an
  internationalized domain keep them, but no other account can take either
  spelling.

**Upgrading to 0.7.10.** No database schema changes. Some values that
were accepted before are now refused:

- With MySQL or MariaDB, each connection adds `STRICT_ALL_TABLES` to the
  server's SQL mode. If `WGSUI_DB_DSN` sets `sql_mode` itself, it must
  include `STRICT_ALL_TABLES` or `STRICT_TRANS_TABLES`, or the server does
  not start; remove `sql_mode` from the DSN or add one of them.
- An email address with a character that lower-cases to an ASCII letter
  (such as `İ`, U+0130, or the Kelvin sign, U+212A), or a domain not written in its
  normal form, is refused in forms, imports and single sign-on. An account
  that already has such an address keeps it, but it must be changed when
  the account is next saved; until then, a user with the *user* role cannot
  email client links to it.
- A single sign-on identity is no longer linked by email to an account that
  already has an identity from the same provider. If someone's identity at
  the provider changed, an administrator first removes the old one with
  *Unlink SSO* on the user's page. A subject with surrounding white space is
  refused.
- The server addresses, DNS servers and allowed IPs, of the server and of
  each location, hold at most 64 entries each. Existing settings keep
  working; shorten a longer list when you next save it.
- When the settings cannot be read, every role must use 2FA until they can.

**Upgrading to 0.7.9.** No configuration or database changes. The server
now warns at start about an entry of `WGSUI_TRUSTED_PROXIES` whose interface
this host does not have by that name, such as `fe80::1%eth0,` or
`fe80::1%2`: such an entry trusts nobody. Write the interface as the host
names it (`ip link`).

**Upgrading to 0.7.8.** An entry of `WGSUI_TRUSTED_PROXIES` with an
interface (`%name`) must be a single IPv6 link-local address, such as
`fe80::1%eth0`. The server now refuses to start with any other entry that
has one and names it; remove the interface from that entry. A
[worker](#distributed-mode) whose clock starts behind its last contact with
the main server, such as a board without a real-time clock that starts in
1970, serves no clients until its clock is set and the main server answers:
let such a host set its clock at boot, before the worker starts.

**Upgrading to 0.7.7.** A [worker](#distributed-mode) now disconnects its
clients while it restarts, so upgrading it interrupts them for a few seconds;
they reconnect on their own when it is back. A link-local address in
`WGSUI_TRUSTED_PROXIES` must now carry its interface, such as
`fe80::1%eth0`; without one it trusts nobody, and the server says so in a
warning at start.

### New versions

The server can look once a day whether there is a newer release: turn on
**Settings → Look once a day whether there is a new version**. It is off by
default. When there is one, administrators see it on the dashboard with a link
to its notes, and [alert channels](#alerts) that want it get a message. The
server never downloads or installs anything by itself: see
[Upgrading](#upgrading).

It asks `https://api.github.com` for the latest release of this project. The
request does not say which version you run or anything else about your server,
but GitHub sees the address it comes from. Without a connection there, the
settings page shows why it failed, and nothing else changes. To hear of
releases without it, watch the repository on GitHub (*Watch → Custom →
Releases*).

### Other deployments

PostgreSQL or MySQL instead of SQLite: download the matching override file,
set `POSTGRES_PASSWORD` or `MYSQL_PASSWORD` in `.env`, and name both files
there in `COMPOSE_FILE`. Every `docker compose` command then uses both, also
those for [upgrading](#upgrading) and [restoring](#backup-and-restore).
Without the second file, a new and empty server on SQLite would start.

```bash
curl -fsSLO https://raw.githubusercontent.com/pcmerc/wireguard-simpleUI/main/docker-compose.postgres.yml
echo COMPOSE_FILE=docker-compose.yml:docker-compose.postgres.yml >> .env
docker compose up -d --no-build
```

```bash
curl -fsSLO https://raw.githubusercontent.com/pcmerc/wireguard-simpleUI/main/docker-compose.mysql.yml
echo COMPOSE_FILE=docker-compose.yml:docker-compose.mysql.yml >> .env
docker compose up -d --no-build
```

AmneziaWG (experimental): use the `-amneziawg` image and switch the
implementation in `.env`:

```bash
WGSUI_IMAGE=ghcr.io/pcmerc/wireguard-simpleui:latest-amneziawg
WGSUI_WG_IMPLEMENTATION=amneziawg
```

### Building the image yourself

To build from source instead, clone the repository and leave `WGSUI_IMAGE`
unset. Compose then builds the image locally:

```bash
git clone https://github.com/pcmerc/wireguard-simpleUI.git
cd wireguard-simpleUI
cp .env.example .env    # set WGSUI_ENDPOINT and WGSUI_BASE_URL
chmod 600 .env          # it can hold passwords
docker compose up -d --build

# AmneziaWG (experimental)
WGSUI_BUILD_TARGET=amneziawg WGSUI_WG_IMPLEMENTATION=amneziawg docker compose up -d --build
```

## Installing without Docker

Each release has standalone Linux binaries for `amd64` and `arm64`, built with
the same pinned Go toolchain as the images. An archive holds the static binary,
a hardened systemd unit, a tmpfiles snippet, the example configuration, the
docs and the license. The server runs on Linux only; clients on any platform
use the official WireGuard apps.

Host requirements: `iproute2`, `wireguard-tools` (`wg`) and `nftables` or
`iptables`. The WireGuard kernel module (built into Linux 5.6 and later) is
used when present; otherwise `wireguard-go` is started if it is installed.
For AmneziaWG (experimental), install `awg` and `amneziawg-go` (or its kernel
module) and set `WGSUI_WG_IMPLEMENTATION=amneziawg`. If IPv6 is turned off on
the host, the first start uses IPv4-only server addresses and DNS; clients
still route IPv6 into the tunnel, so it does not leak around the VPN.

**1. Download and verify.** Check the checksum, and the signed build
provenance with the [GitHub CLI](https://cli.github.com/):

```bash
VERSION=0.14.9
ARCH=amd64   # or arm64
BASE=https://github.com/pcmerc/wireguard-simpleUI/releases/download/v$VERSION
curl -fsSLO "$BASE/wireguard-simpleui_${VERSION}_linux_${ARCH}.tar.gz"
curl -fsSLO "$BASE/SHA256SUMS"
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify "wireguard-simpleui_${VERSION}_linux_${ARCH}.tar.gz" --repo pcmerc/wireguard-simpleUI
tar -xzf "wireguard-simpleui_${VERSION}_linux_${ARCH}.tar.gz"
cd "wireguard-simpleui_${VERSION}_linux_${ARCH}"
```

**2. Install** the binary, the unit and the tmpfiles snippet (it creates the
iptables lock that the service shares with the host):

```bash
sudo install -m 0755 wireguard-simpleui /usr/local/bin/
sudo install -m 0644 wireguard-simpleui.service /etc/systemd/system/
sudo install -m 0644 wireguard-simpleui.tmpfiles /etc/tmpfiles.d/wireguard-simpleui.conf
sudo systemd-tmpfiles --create /etc/tmpfiles.d/wireguard-simpleui.conf
```

**3. Enable IP forwarding.** The service cannot change kernel settings, so set
them on the host:

```bash
printf 'net.ipv4.ip_forward = 1\nnet.ipv6.conf.all.forwarding = 1\n' |
  sudo tee /etc/sysctl.d/99-wireguard-simpleui.conf
sudo sysctl --system
```

**4. Configure.** Settings go in `/etc/wireguard-simpleui/env` (mode `0600`),
with the same `WGSUI_*` variables as [`.env.example`](.env.example):

```bash
sudo install -d -m 0700 /etc/wireguard-simpleui
sudo install -m 0600 /dev/null /etc/wireguard-simpleui/env
sudoedit /etc/wireguard-simpleui/env
```

```bash
WGSUI_ENDPOINT=vpn.example.com
WGSUI_BASE_URL=https://vpn.example.com
# Behind a reverse proxy; or use WGSUI_TLS_MODE=acme.
WGSUI_LISTEN=127.0.0.1:5000
```

The first start prints a random administrator password to the log, unless you
set `WGSUI_ADMIN_PASSWORD`.

To use a YAML file instead, put it in `/etc/wireguard-simpleui/config.yaml`
and add `WGSUI_CONFIG=/etc/wireguard-simpleui/config.yaml` to the env file.
Data (the database and the secret key) is kept in
`/var/lib/wireguard-simpleui`; the unit sets this and it overrides `data_dir`.

**5. Start:**

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now wireguard-simpleui
journalctl -u wireguard-simpleui -f
```

To upgrade, verify and install the new binary, then
`sudo systemctl restart wireguard-simpleui`. Stopping or restarting the
service leaves the firewall rules in place. With the kernel module the
interface stays up too; with `wireguard-go` it stops with the service and
clients reconnect when it is back. A worker disconnects its clients when it
stops, whichever WireGuard it uses, and they reconnect when it is back.

**The sandbox.** The service runs as root, because it manages the interface
and the firewall, but only with `CAP_NET_ADMIN`, `CAP_NET_RAW` and
`CAP_NET_BIND_SERVICE`. The filesystem is read-only except
`/var/lib/wireguard-simpleui`; `/home` is hidden; `/tmp` and `/run` are
private (only the WireGuard sockets, the iptables lock and the resolver
configuration are shared), so systemd's and D-Bus's control sockets are out
of reach; kernel settings and modules are off limits; and system calls are
filtered. `systemd-analyze security wireguard-simpleui` rates it about 2.1
("OK"). Files the service only reads, such as TLS certificates in
`/etc/letsencrypt`, work as they are; to keep data elsewhere, override the
unit with `systemctl edit` rather than editing it.

To build from source instead, run `make build` (Go 1.27.5 or later) and use
`bin/wireguard-simpleui` with the unit from
[`deploy/systemd/`](deploy/systemd/).

## Development

Prerequisites: Go, Docker, VS Code (recommended extensions are in `.vscode/`).
No root or kernel access is needed: the `mock` implementation simulates
WireGuard peers and traffic.

```bash
make dev          # http://127.0.0.1:5000  admin / Dev-Secret-Passw0rd!
make test         # unit + HTTP integration tests (SQLite, race detector)
make test-db      # the command, store, core, cluster and web tests against PostgreSQL and MySQL in Docker
make lint         # gofmt + go vet
make docker-dev   # the dev stack in Docker
```

VS Code: *Run and Debug → "Run (mock WireGuard, no root)"*, and tasks for
build, test, lint and the dev server.

To try passkeys locally, start the dev server with
`WGSUI_BASE_URL=http://localhost:5000 make dev` and open
`http://localhost:5000` (not `127.0.0.1`: passkeys need a host name).

## Roles and access

| Permission | Admin | Operator | Viewer | User |
|---|:-:|:-:|:-:|:-:|
| View clients | all | own groups + owned | own groups + owned | owned only |
| Create clients | ✓ | ✓ (into own groups) | – | ✓ (within quota) |
| Edit name, email, notes | ✓ | ✓ | – | ✓ |
| Download config, QR, keys, PSK, one-time links | ✓ | ✓ | – | ✓ |
| Enable/disable, expiry, group, owner | ✓ | ✓ (own groups) | – | – |
| Addresses, AllowedIPs, routes, DNS, **firewall rules** | ✓ | ✓ (own groups) | – | – |
| Delete clients | ✓ | ✓ | – | ✓ |
| Import clients from CSV | ✓ | – | – | – |
| Users, groups, resources, settings, audit log | ✓ | – | – | – |

- **Groups** scope access. A client belongs to at most one group and may have an
  owner. Operators and viewers see their groups' clients and clients they own.
  Operators can only assign clients to groups they belong to.
  With a client they own that is not in one of their groups, or in no group,
  operators can do what a user can: not enable or move it, for example, which
  an administrator does then.
  An operator in several groups can move a client from one to another, which
  also changes what it can reach when a group is
  [restricted](#access-by-group).
- **Concurrent changes**: saving a client's form is refused when the client,
  or its locations, changed in any way after the form was opened, for example
  by another user: reload the page and make the changes again. A form that is
  opened again with the browser's *Back* shows what is stored now, not what was
  typed before. Changing a client's keys or preshared key changes only the
  keys, so it never undoes another change. When a client was moved to another
  group or owner meanwhile, deleting, enabling or disabling it checks your
  access to it again, and a one-time link for it is refused.
- **Account and group changes**: the user and group forms save only what was
  changed in them: the fields edited, and the groups or members ticked or
  unticked. A change someone else made after the form was opened, for
  example by another administrator, by the user or by a sign-in that synced
  the user's role or groups, is kept. A save is refused only when someone
  else changed one of the same fields to another value meanwhile: the page
  then names those fields and shows them as they are now, keeping your other
  changes, so check them and save again. A user's own changes (the profile,
  a password change, a password set through an invitation or reset link, a
  2FA enrolment, a new passkey, new recovery codes) write only what they
  change, so they never undo an administrator's change made meanwhile, such
  as disabling the account, a new role, a password reset or a 2FA reset; a
  password change started before an administrator reset the password is
  refused. A sign-in that runs while an administrator disables the account,
  resets its password or resets its 2FA gets no session, and neither does a
  sign-in through a single sign-on identity that an administrator unlinks
  meanwhile.
- **Settings changes**: saving the general settings or the email settings is
  refused when someone else changed that form's settings after the page was
  opened: the page then shows the current ones, so make your changes again.
- **Active sessions**: **Profile** lists where you are signed in (browser,
  address, and when), and ends one session or all others.
  Administrators see and end the sessions of any account on its user page.
- **Sessions end with account changes**: a password change or reset, a 2FA
  enrolment, reset or removal, a passkey added or removed, new recovery
  codes, a new role, a disable or **Unlink SSO** set on the Users page, and a
  new role from [single sign-on](#single-sign-on) end the account's sessions
  in the same transaction as the change, except the session that made it.
  That includes a sign-in still waiting for its second step, and an
  administrator who resets their own password or 2FA is signed out everywhere
  else too. A sign-in without the second step that read the account just
  before its 2FA was enabled gets no session: sign in again. A passkey sign-in gets a session only while the passkey still
  belongs to the account, so one that runs while the passkey is removed
  starts none. A request is checked against its sender's session and account
  once its whole body has arrived, so a request held back while its sender
  was disabled, demoted or signed out is refused. An import or a bulk action
  checks again before each user or client and stops, keeping what it did,
  once its sender is signed out, disabled or given another role or groups, or
  sets a new password. A request body over 1 MiB, or 64 KiB without a session, is refused with
  status 413. A sign-out that cannot
  end the session shows an error instead of seeming to succeed.
- **Wrong passwords and codes**: the second step of a sign-in can be tried 10
  times an hour per account. Confirming your identity and the page for
  changing the password share a limit of 10 attempts an hour in each session,
  and 30 in all sessions of the account. A new password that is refused, for
  example because it is too short, does not count. Lifting the lock of an account
  after wrong passwords (**Unlock** on its user page) needs a recent sign-in.
  Attempts at sign-in and those of someone who is signed in count apart, so
  a stranger cannot use up yours, and neither can whoever has one of your
  sessions: you still change the password in another one, which ends theirs. If
  they have a copy of the cookie of your own session, you share its attempts:
  sign in again and change the password there. Passwords for one name are
  checked one after the other.
- **Limits**: users, viewers and operators can make up to 300 changes an hour
  and see or download client configurations up to 300 times an hour. Changes
  to the own account, such as a new password or ending sessions, count apart:
  up to 100 an hour in each session. A client can have up to 20 one-time
  links that work, and everyone can change their own email address up to five
  times a day; removing it always works. When a limit is reached, the page
  says so. When several servers share a database, each counts for itself.
- **Self-service users** see only clients they own. Their limit comes from the
  user, else the highest group limit, else the default (Settings, default 3).
  It is counted in the same transaction that creates the client, so it also
  holds for creations sent at the same moment.
- Out-of-scope objects return *404 Not Found*, so existence is not revealed.
- The last active administrator cannot be deleted, disabled or demoted,
  also when two administrators change each other at the same moment.
  Administrators cannot change their own role, disable their own account or
  delete it.

### Importing users

Administrators can create many users at once on **Users → Import users**, by
uploading or pasting a CSV file (up to 500 users, 256 KiB). The first row names
the columns; only `username` is required:

```csv
username,email,display_name,role,groups,client
alice,alice@example.com,Alice Example,user,Engineering,alice-laptop
bob,bob@example.com,,operator,Engineering|Support,
```

- **Columns**: `role` is `user` (default), `viewer` or `operator`;
  administrators can't be imported and are created one by one. `groups` lists
  existing group names separated by `|`; a name may differ in case only if it
  matches exactly one group. `client` names the user's first client
  (default: the username). Commas or semicolons can separate the columns, as
  spreadsheets export them.
- **Sign-in**: each user either gets an emailed invitation to choose a password
  (needs email, an address on every row and `WGSUI_LOCAL_LOGIN`), or no password
  and signs in with single sign-on (needs a provider). Passwords are never part of the file.
- **Clients**: optionally create one client per user, owned by that user, and
  email each user a one-time link to its configuration. Emailed links count
  toward the daily limit for client links. These clients have no group, whatever
  groups the users are in: [what they can reach](#access-by-group) is what
  clients without a group can.
- **All or nothing**: every row is checked first (usernames and addresses not in
  use or repeated, valid roles and groups). If any row has a problem, the page
  lists them by line and creates nothing.
- Importing needs a recent sign-in, like creating a single user, and each
  created user, invitation, client and emailed link is in the audit log.
  The import checks its sender again before each row and stops, keeping
  what it created, once they are signed out or disabled or given another
  role or groups; the audit log says so.

### Importing clients

Administrators can create many clients at once on **Clients → Import clients**,
from a CSV file in the same format (up to 500 clients, 256 KiB). Only `name` is
required:

```csv
name,owner,email,group,notes,expires
alice-laptop,alice,alice@example.com,Engineering,,2030-06-30
lobby-kiosk,,,,Front desk,
```

- **A client needs no account.** The device only uses its configuration file;
  nobody signs in to the web UI for it. `owner` is optional: it names an
  existing user who may also manage the client and download its configuration.
  Without an owner, administrators (and the group's operators, if `group` is
  set) manage it.
- **Columns**: `name` (at most 64 characters, not used by another client, so an
  import can't run twice by mistake), `owner` (an existing username), `email`,
  `group` (an existing group, matched as in the user import), `notes` and
  `expires` (`YYYY-MM-DD` or `YYYY-MM-DD HH:MM` in the browser's time zone; a
  date alone expires at the start of that day).
- **Keys and network settings can't be imported.** Each client's key pair is
  generated on the server and its private key encrypted at rest, as for a client
  created on the form; when private keys are only made on the devices, each
  client waits for its [device to make one](#keys-made-on-the-device).
  Addresses come from the pool, and allowed IPs, DNS, MTU
  and keepalive use the server defaults. Columns such as `private_key` or
  `addresses` are refused.
- **One-time links**: optionally email each client a one-time link to its
  configuration, at the row's `email` (then required on every row). Links count
  toward the daily limit for emailed client links; the configuration itself is
  never emailed. Otherwise hand out configurations from each client's page.
- **All or nothing**: every row is checked first. If any row has a problem, the
  page lists them by line and creates nothing. A row can still fail later, for
  example when the address pool runs out; the results say which. The clients
  are applied to the interface and firewall once, after they are all created.
- Importing needs a recent sign-in, and each created client and emailed link is
  in the audit log. The import checks its sender again before each row and
  stops, keeping what it created, once they are signed out or disabled or
  given another role or groups; the audit log says so.

### Taking over a WireGuard server

If you run a WireGuard server already, set up with `wg-quick`, a script such
as angristan's or Nyr's, PiVPN or wg-easy, this server can take its place.
The devices keep their configuration and do not notice, provided that this
server answers at the old one's address and port.

An administrator uploads or pastes the old server's configuration, usually
`/etc/wireguard/wg0.conf`, on **Settings → Take over a WireGuard server**
(256 KiB, up to 1000 peers). A preview shows what will happen; nothing is
stored until you confirm it, for which you have an hour. If the file has
`SaveConfig = true`, run `sudo wg-quick save wg0` first, so that it has every
peer.

- **The server**: its private key, address and network, port and MTU, and the
  obfuscation parameters of AmneziaWG, replace those of this server. This is
  possible only while this server has no clients: they know it by its key.
- **The peers** you tick become clients without an owner, with their public
  and preshared keys, their addresses in the VPN and the
  [networks behind them](#networks-behind-clients). If the file has
  `Table = off` or another table, the old server made no usual routes to
  these networks, and this one makes none either until you add them. Names, and email
  addresses, come from the comments that the tools above write. You can
  change the names in the preview. All of them get the group you choose, and
  its rules hold at once.
- **The devices' private keys** are only on the devices. The configuration of
  such a client has a placeholder where its key belongs; give it
  [new keys](#keys-made-on-the-device) if you need a complete one.
- **Left out** are DNS servers and `PostUp` or `PostDown` commands, which are
  never run. This server lets clients through and hides their addresses with
  its [own rules](#firewall). It does not answer DNS queries: if the devices
  use the old server's VPN address for DNS, as with PiVPN and Pi-hole, a DNS
  server has to answer there.

Then switch over:

1. Copy the old server's configuration to a safe place: with
   `SaveConfig = true`, stopping the server writes the file again, without
   the comments and the peers that you left out. Then stop the old server and
   keep it from starting again, for example with
   `sudo systemctl disable --now wg-quick@wg0`.
2. Make sure that the UDP port in the devices' `Endpoint` reaches this
   server. It is usually the `ListenPort` of the old configuration; with
   wg-easy or another container it is the port that the container was
   published on. In the Compose setup this server's container goes on to
   listen on port 51820: tick *Keep listening on port 51820* in the preview,
   set `WGSUI_WG_PORT` in `.env` to the port of the devices and run
   `docker compose up -d`. On another host, change the DNS name or the port
   forwarding.
3. In the settings, check the public address for new clients, with that port,
   and their DNS servers.
4. See on the dashboard whether the devices connect. If this server is on
   another host, nothing has changed for them until the first two steps, and
   starting the old server again brings them back.
5. Delete the old configuration and its copies: whoever has its private key
   can pretend to be your server.

**On the old server's own host** ([without Docker](#installing-without-docker)),
the switch happens as soon as you confirm:

- Install this server while the old one runs. An interface `wg0` that belongs
  to the old server is left alone, and the dashboard says so until you take
  the server over. While both are installed, the name is free only when the
  old server is stopped: this server takes it after 5 minutes, or at once
  when it starts. The [systemd unit](#installing-without-docker) starts after
  `wg-quick@wg0`. To keep both for longer, give this server another name in
  `WGSUI_WG_INTERFACE`.
- When you confirm, this server goes on with that interface, and the devices
  stay connected. The first step above then removes it together with the
  rules of `PostDown`, and this server makes it again within about 10
  seconds. The devices connect again by themselves, which takes up to half a
  minute for one that sends something, and up to about two for an idle one.
- With another name in `WGSUI_WG_INTERFACE`, the old interface is removed as
  soon as you confirm, since two interfaces cannot share a key and a port. The
  firewall rules of `PostUp` then stay until you remove them or restart the
  host.
- To go back, stop this server, remove its interface and its firewall rules,
  which would go on to restrict the devices (see
  [*To remove everything*](#firewall)), put the copy of the old configuration
  back and start the old server.

The same file can be uploaded again later, for example to add peers that you
left out: this server has its key then, and only clients that are not here yet
can be added. None is ticked then, as clients that you deleted here are in the
file too. A peer cannot be ticked while a client has its address or its
network. A preview can be confirmed once: for more peers, upload the file
again. If anything in the file cannot be taken over as it is, such as an
address that two peers have, the page lists it by line and changes nothing. Uploading needs a recent sign-in, and the audit log records the
settings and every client, but no secret keys.

In [distributed mode](#distributed-mode) this is about the main server's own
location, which the group you choose must be allowed to use. Workers keep
their keys.

### Networks behind clients

A client can connect a whole network, such as the one of a branch office
(site-to-site). Two settings belong together:

- On the client, *Routed networks* lists the networks behind it. Its peer may
  then use their addresses.
- In **Settings → Networks behind clients**, an administrator lists the
  networks that this server sends into the VPN, up to 256. One larger network
  can stand for several, such as `192.168.0.0/16`. Without a route, neither
  this host nor other clients reach anything behind a client.

The routes are made on the VPN interface and removed with the setting. Only
administrators can choose these networks, because traffic of the host and of
all clients follows them. The device at the other end has to forward packets,
and the devices behind it need a route back to the VPN's network. Other
clients also need the network in their *Allowed IPs*, unless they send
everything into the tunnel.

As always with routes, the smaller network goes first:

- Routes that the host has to the same network or to one in it go before
  those of this server. A network inside one that the host is in gets no
  route, and the dashboard names it; nothing else is affected.
- A network that you list goes before the host's default route, and before
  its routes to larger networks. Do not list one with something in it that
  the host has to reach otherwise, such as a mail server, workers, or the
  public address of a client, whose connection would end. A network that
  contains the address you are connected from, also through a proxy on this
  host, or that of the database, is refused, and taking over a server leaves
  it out. The same goes for the
  VPN's own networks. When the name of the database's host cannot be
  resolved, no network can be added.

If the interface is not managed here (`WGSUI_WG_MANAGE_INTERFACE=false`), and
on [workers](#distributed-mode), no routes are made: add them to the host
yourself.

### Keys made on the device

By default the server makes a client's key pair and keeps the private key,
encrypted, so that the configuration can be downloaded again. For the
private key to exist only on the device, choose *Set up on the device* for a
new client, or tick *The device makes its own key* before you create a
one-time link for an existing one, and give the link to whoever has the
device. On the page behind it:

- The browser makes the key pair, sends the public half and puts the private
  one into the configuration, which the user downloads or scans as a QR code.
  The server never receives the private key.
- Do this on the device itself. When a phone scans the QR code from a
  computer's screen, the key has been on that computer too.
- The configuration cannot be shown again once the page is closed. When it is
  lost, create a new link; the device then gets a new key.
- An existing client keeps its key until the link is used. Then the old key
  stops working within seconds, a private key that the server kept is
  deleted, and so are the client's other links. On a device that is connected
  with the old key the VPN stops with it: turn it off, import the new
  configuration and connect again. If the page says that there was no answer,
  turn the VPN off and try again without closing it; for 15 minutes the same
  page gets the same configuration. A client with a [regular
  sign-in](#regular-sign-in) is locked until its owner unlocks it.
- The page needs HTTPS and a browser from 2025 or later (Chrome and Edge from
  133, Firefox from 130, Safari from 17). An older one says so and leaves the
  link unused.
- The address, and the preshared key if the client has one, still come from
  the server.

A client whose device has not made its key yet is marked **Key pending**, and
nobody can connect with it.

*Settings → Private keys are only made and kept on the devices* makes this
the rule: the server no longer makes keys, imported clients wait for their
device, and every link to a client whose key is still stored here replaces
that key. Links created before you turn it on keep working. Keys that are
stored already stay until their client is set up again, and in the backups
made until then.

What this protects against is someone who later gets the database, a backup
or an administrator's account: none of them gives them a private key. It does not
protect against a server that is already in somebody's hands while the page
is open, because the page comes from that server.

### Access by group

By default a connected client reaches everything the VPN server can reach. On
a server at a cloud provider that includes the metadata service at
`169.254.169.254`, which can hand out credentials of the server: restrict the
clients there, or see that it answers only the server itself (on AWS, require
IMDSv2 with a hop limit of 1). To limit what clients reach by group:

1. On **Resources**, name each server or network and list its destinations,
   in the form used for [per-client filtering](#firewall): for example `NAS`
   with `192.168.1.10 tcp 445`.
2. On a group's page, tick *Clients can reach only the resources ticked
   below* and tick its resources.
3. On **Resources → Clients without a group**, decide the same for clients
   without one. Clients that users create themselves have no group, so this
   is what applies to them; the page warns while some groups are restricted
   and these clients are not.

![Resources](docs/screenshots/resources.png)

Everything else is blocked for the clients of a restricted group, as with
per-client filtering. A few things to know:

- The **client's** group counts, not the groups of its owner.
- A client's own rules (*Restrict this client*) narrow the group's further,
  never widen them: it reaches only what both allow. An operator who may
  edit a client can therefore never give it more than its group. The one
  exception is DNS on the VPN server itself: a client that has one of the
  server's tunnel addresses as its DNS server may ask it (port 53), when the
  host's own [firewall](#firewall) lets it.
- If the clients use a DNS server other than the VPN server, make it a
  resource too (`udp 53` and `tcp 53`), or names stop resolving.
- A destination that includes the VPN's own network also opens the VPN
  server and, with client isolation on, the other clients, and one that
  includes an address the server has in your LAN opens the server there. List
  only what is meant.
- Changes apply at once on the main server and on
  [workers](#distributed-mode), also to connections that are already open.
- They need a recent sign-in, and so does creating or deleting a group or a
  resource. When the last one is more than 10 minutes ago, you confirm your
  identity first and then make the change again. So do adding members to a
  group and giving it another name. The limits of a group can be changed, and
  members taken out, without it.
- A resource alone restricts nobody, and a new group starts unrestricted. One
  that did not exist when a [single sign-on](#single-sign-on) assigned it is
  created restricted, without resources.
- A restricted group with clients is deleted only when they would not reach
  more without it; move them to another group first.
- With the firewall backend `none`, clients of restricted groups are not
  connected, since nothing would enforce the rules.
- Up to 1000 resources with 64 destinations each, and 512 destinations per
  group. A packet is compared with the destinations of its client one after
  the other, so one wide destination is faster than hundreds of small ones.

### When someone leaves

Disabling an account signs its user out everywhere and cuts off the VPN
clients they own, at every location: within seconds when you do it on the
**Users** page, and within about 10 seconds when another server with the same
database did it. A [worker](#distributed-mode) that has no contact with the
main server learns it when it has again, and stops by itself after the time
set in the settings (24 hours by default). The clients keep their settings and keys and
work again as soon as the account is enabled, or when they get another
owner. A client that you leave without an owner is disabled instead, until
you enable it. The user's page lists the clients, so you see what you cut off, and
so does the audit log. On the **Clients** page, the filter *Owner disabled*
finds them.

Deleting an account disables its clients for good: they are kept without an
owner until an administrator enables, reassigns or deletes them. One-time
links to them end in both cases.

A server, a site-to-site client or a shared printer should not stop because
the person who set it up has left. An administrator ticks *Works without its
owner* on its edit page, or gives it no owner at all. In a group that needs a
[regular sign-in](#regular-sign-in) it needs *Works without a sign-in* as
well, since nobody can sign in for it. The exemption ends when someone who is
not an administrator gives the client another group or owner.

Two things that go on: a client with no owner, and a copy of a configuration
that belongs to another account. If a leaver could see configurations of
others, such as an operator, give those clients new key pairs. An administrator
could also download a [backup](#backup-and-restore), which has every secret of
the server: the audit log says who did (`backup.downloaded`).

With [single sign-on](#single-sign-on), someone who is removed from the
provider can no longer sign in through it, but the server is not told about it.
**Disable their account here as well.** Until then:

- Their VPN clients go on. In a group that needs a
  [regular sign-in](#regular-sign-in) they stop when their owner cannot sign
  in any more.
- A password or a passkey that they gave their account here still signs them
  in, with the role and groups they had, and unlocks their clients. With
  `WGSUI_LOCAL_LOGIN=false` nobody signs in with those, only through the
  provider; a session that is open ends after 12 hours at most
  (`WGSUI_SESSION_ABSOLUTE_TIMEOUT`).

Someone whose account you delete while the provider still lets them in gets a new
one at their next sign-in, when `auto_create` is on. Disable the account
instead. If it never signed in through the provider, and has another email
address here than there or none, that does not keep them out either: they get
a second account, with nothing of the first. Take them off the provider, or
out of what it allows here.

### Unused clients

A client that nobody uses is a key that nobody misses when it is stolen.
Set **Settings → Disable unused clients after** to a number of days (7 to
365; 0, the default, turns it off), and clients that did not connect for
that long are disabled. Nothing is deleted: whoever may enable a client
enables it again, and it then has the whole time anew.

- Its owner, or without one the client's own address, gets an
  [email](#email) a number of days before (7 by default; 0 sends none), once. Connecting once is enough
  to keep the client.
- The client's page and **Activity → Unused clients** show how many days are
  left, so you can see who will be affected before anything happens.
- Every client has at least the days of the warning (or one day) left from
  the moment it is known that it will be disabled: also after you turned this
  on or chose fewer days, and when its exemption ended.
- *Never disabled for not being used* on a client's edit page exempts it, for
  example an emergency access. Only administrators can tick it, and the
  exemption ends when someone else gives the client another group or owner.
- A day counts only when the server was watching: one on which the service
  or, in [distributed mode](#distributed-mode), the worker of a location the
  client may use did not run at all, had no contact or reported an error does
  not. So a location that is offline for good keeps its clients from being
  disabled: delete or disable it.
- It uses the [history of connections](#history-of-connections), which must
  be on, but may be shorter than the number of days here.
- Clients that expired, are disabled or are cut off with their owner are left
  as they are. Days on which a client was cut off because its
  [data](#limits-of-data-and-speed) was used up do not count.

### Limits of data and speed

An administrator can limit how much and how fast clients send and receive, so
that one user does not take the whole connection or the traffic you pay for.
Data and speed are separate, and each is optional.

| Where | Holds for |
|---|---|
| A group's page, *Each client* | each client in the group by itself |
| A group's page, *Each user* | each member with all their clients together, whichever groups those are in |
| **Resources → Clients without a group** | the same for clients and users without a group |
| The page of a user, or a client's edit page, *Own limits instead of those of the groups* | only that one; with nothing filled in, it has no limit |

The limits of a client and those of its owner both hold: the one that is
reached first counts. A user in several groups gets the highest of their
limits. Limit users rather than only clients where people make their own
clients: a new client begins with a new count.

**Data** is what is received and sent together, per day, week or month. Days
begin at midnight UTC and weeks on Monday. When it is used up, until the
period ends:

- *Disconnect* cuts the clients off at every location, or
- *Slow down* limits them to the speed you set, or
- *Only tell the user* changes nothing.

Users see on their profile and their clients' pages what is used, and get an
[email](#email) when most of it is (at 80 % by default, see Settings) and when
all of it is. The audit log records the latter. An administrator can start the
count from zero on the page of the client or user (*Count anew*), and a
changed limit holds at once. The filter *Data used up* on the **Clients** page finds
who is cut off or slowed down.

- It is counted about once a minute, so a fast client can get somewhat more
  than its limit. The count is that of WireGuard, with its own overhead. New
  keys, another address or a new client do not lose what was moved since the
  last count.
- [Restoring a backup](#backup-and-restore) sets the counts back to those in
  it, and a backup made before 0.14.1 to zero.
- It is counted together with the
  [history of connections](#history-of-connections), which must be on and
  cannot be turned off while there is a limit of data.
- The count of a client goes on when it gets another owner, so that operators
  cannot start it from zero. The new owner sees the limit, but not how much
  was used, until the next period. The limit of a user counts what clients
  move while they are that user's, and what one moved just before it was given
  away counts for the owner it had, or for nobody when a worker had no contact
  at that time: an operator who takes a client from its
  owner takes it out of that limit, and one who gives them a client puts what
  it moves from then on into it. What a deleted client moved
  stays in the count of its owner; one that is made again, also with the same
  key, only begins its own. The audit log names the clients that moved
  the most when a user's data is used up, and the user's page and their
  profile show them.
- In [distributed mode](#distributed-mode) all locations count together. A
  worker without contact to the main server goes on with what it had. What
  its clients moved is counted when it is back, for the day on which contact
  was lost, and the same holds for the time in which the service was stopped:
  nobody begins a new day or month with it.

**Speed** is limited by the [firewall](#firewall), nftables or iptables, on
each server: packets above the limit are dropped, which makes connections
slow down to about that speed. *Upload* is what a client sends.

- Each location limits by itself, so a user with clients at two locations
  can get the speed twice.
- With iptables, IPv4 and IPv6 are also counted apart. With nftables they are
  not.
- With iptables, each packet is compared with the limits one after the other,
  which costs time when there are thousands of them. Use nftables then: it
  looks the client up.
- With the firewall backend `none`, or when the host's kernel cannot do it
  (iptables needs the `hashlimit` module), speeds are not limited. The
  dashboard, or the location's page, then says so, and so does an
  [alert](#alerts) about settings that are not applied. Nobody is
  disconnected because of it.

### Administration from some networks only

By default, whoever has an administrator's password and second factor can use
the account from anywhere. With **Settings → Administration only from these
networks**, administrators can do so only from the addresses and networks
listed there, for example the VPN's own `10.8.0.0/24`. *Operators too* limits
operators in the same way.

From elsewhere, they can still sign in, but see only their own clients,
without the configurations, and [unlock](#regular-sign-in) them. That is
enough to get into the VPN with a device that is set up, and to administer
from there. A page they may not use says why. The limit is checked with
every request, so it also holds for sessions that move, and a sign-in from
elsewhere is marked in the audit log.

- **Behind a reverse proxy**, set `WGSUI_TRUSTED_PROXIES` first: otherwise
  every request has the proxy's address. The proxy has to send the address
  of the client in `X-Forwarded-For`, as Caddy, nginx and Traefik do when they
  are set up for it; with a port is fine. The settings page shows the address
  your request came from, refuses networks that do not include it, and
  refuses to save when it finds a proxy it does not trust or one that does
  not say where the request comes from. Nothing refuses networks in
  `WGSUI_ADMIN_NETWORKS`, but the log has a warning in that case.
- **Check both ways** before you rely on it. Connect to the VPN and look at
  the address on the settings page: when the UI is reached at its public
  address through the tunnel, NAT can replace the client's address with one
  of the server or the Docker network. Then look at it without the VPN. If
  both show the same address, the limit tells nobody apart: let VPN clients
  open the UI at its address inside the tunnel (with [HTTPS](#tls) there,
  too), or without NAT.
- **To get back in** when nobody can use an allowed network, set
  `WGSUI_ADMIN_NETWORKS`, or `admin_networks` in the YAML file, and restart.
  It replaces the networks of the settings page, which then shows it but
  cannot change it: `0.0.0.0/0,::/0` allows every network. Setting the
  networks there from the start has the advantage that no administrator can
  change them in the UI. The variable counts more than the file, also when it
  is set but empty: remove it to use the file's.
- It limits people, not programs: the metrics have their token, and workers
  their own port.

### Regular sign-in

A WireGuard configuration works for as long as it exists: whoever has the
device, or a copy of the file, is on the VPN. To make a group's clients
depend on a sign-in, tick *Clients work only for some time after their owner
signed in* on the group's page and choose the hours (1 to 2160, 12 by
default). The same can be set for clients without a group on
**Resources → Clients without a group**.

![Unlock devices](docs/screenshots/unlock.png)

The owner of a client then signs in on `/unlock`, with a passkey or 2FA if
they use it, and unlocks the devices in use, one by one. A device that
nobody unlocks, such as a lost laptop, stays blocked. When the time is up,
the client is disconnected within about 10 seconds, also on workers and also
while the database or the main server cannot be reached, until its owner
unlocks it again. Unlocking it earlier starts the time again. While the
service itself does not run, the interface stays as it was and nobody is
disconnected.

Before you turn it on:

- **The web UI must be reachable without the VPN**, over HTTPS, or nobody can
  unlock anything. Set `WGSUI_BASE_URL`: the pages and one-time links name
  the address.
- **People who send all their traffic through the VPN** have to switch it off
  to reach the page: a locked device gets no answer from the VPN server, so
  no page opens while it is on.
- **Clients without an owner** can be unlocked by nobody. The group's page
  lists them. For servers and site-to-site clients, an administrator ticks
  *Works without a sign-in* on the client's edit page.
- **Clients without a group** need a sign-in only when you say so for them
  too; the Resources page warns while those of some groups need one and
  these do not.
- **All clients of the group are disconnected** when you save it, until they
  are unlocked.

A few things to know:

- Only the owner can unlock a client, not an administrator, and only within
  10 minutes of proving who they are; otherwise the page asks again.
- Whatever ends a user's other sessions also locks their devices: *Sign out
  everywhere else*, a changed or reset password, a changed second factor,
  an administrator's *Sign out everywhere*, *Disable*, *Unlink SSO* or
  change of the role, and a new role from single sign-on. Ending a single
  session, signing out and an idle session do not.
- A new key pair or another owner locks the client. A new preshared key does
  not. An exemption ends when someone who is not an administrator gives the
  client another group or owner.
- Fewer hours count at once, also for a client that moves to a group with
  fewer; more hours count from the next unlock on.
- A group with sign-in hours that still has clients is deleted only when
  clients without a group need a sign-in at least as often.
- Unlocking and locking are recorded in the audit log.
- The server's clock decides. Keep it synchronised, on workers too.

### Audit log

The **Audit log** page filters by text, topic and date, and exports what it
shows as CSV or JSON. An export needs a recent sign-in, is limited to 20 an
hour and is itself recorded. In the CSV, an apostrophe stands before every
character that a spreadsheet would take for the start of a formula. An
export that cannot be finished shows as a failed download, never as a
complete file. How long entries are kept is set on the Settings page.

The entry of a change to a client, an account or the settings names the
fields with their old and new values, and that of a bulk action all its
clients. That of a location names its fields and groups in the same way.
Notes and the mail server's user name and password are only named as
changed. A value that is empty, could be taken for more than one or has
characters that are not shown is in quotes.

`WGSUI_AUDIT_FORWARD` sends a copy of the entries to another place as they
are written, which someone who takes over this server cannot change
afterwards:

| Value | Where |
|---|---|
| `tls://logs.example.com:6514` | Syslog (RFC 5424) over TLS (RFC 5425), default port 6514; the certificate is verified, with `WGSUI_AUDIT_FORWARD_CA_FILE` for a private CA |
| `tcp://192.0.2.10:601` | Syslog over TCP, default port 601, **unencrypted** |
| `udp://192.0.2.10:514` | Syslog over UDP, default port 514, **unencrypted**, and lost entries go unnoticed |
| `stdout` | The service's output, for `docker logs`, journald or a log collector |

The message is the entry as JSON (`id`, `time`, `actor`, `actor_id`,
`action`, `target`, `details`, `ip`). Entries contain names and addresses, so
use `tls://` across a network; an unencrypted target is warned about at
start. Client certificates are not supported. The `backup` and `restore`
commands forward what they record too, except to `stdout`.

Forwarding never delays or refuses an action, so the audit log of the server
stays the complete record:

- While the log server cannot be reached, up to 4096 entries wait. Then the
  oldest are left out, and an entry says how many. Entries still waiting
  when the service stops are not sent; the service's log says how many. It
  also says when the log server did not close the connection within a second
  after the last entries: it may still read them, or not have them.
- Syslog has no acknowledgements. When the log server closes a connection,
  the entries of the last 15 seconds are sent again on the next one, with
  the same `id`, so an entry can arrive twice. Let the log server keep idle
  connections open for longer than that.
- An entry about many things at once can have up to about 27 KB. Raise the
  limit of a log server that takes less, such as rsyslog, which takes 8 KB
  unless `maxMessageSize` says otherwise.
- The Audit log page shows the target and the last error. An
  [alert](#alerts) about it stays open until an entry was sent, also when the
  service is restarted meanwhile.

### History of connections

The **Activity** page shows when each client connected, from which address
and at which location, until when it was last seen and how much data it moved,
and has a page for the data per client and month and one for enabled clients
that have not connected for a while. Each client's page shows its own.
Everybody sees the clients they may see otherwise: users their own,
operators those of their groups. Of a client that had another owner before,
its new owner sees only what happened since: also on the client's page, where
the traffic is then left out, as WireGuard's counters run on. Whoever sees all
clients of its group, such as an operator, sees all of it. Give the client
a new key pair when the last owner still has the old one; everything
is counted anew then. A restored backup that gives a client back to an
earlier owner counts as a new owner too, and so does a change of owner that
another server with the same database makes.

- **It is on after an installation or upgrade and kept for 90 days.** Change
  that on the Settings page, up to 365 days; 0 turns it off and deletes what
  was recorded. The addresses are personal data, so tell your users and keep
  them no longer than you need.
- **New network** marks the first connection of a client from a network (a
  /24 for IPv4, a /48 for IPv6) it has not used in the time kept. A phone on the
  move does this all the time; a server at a fixed place does not.
- A client that is back at the same address within 15 minutes continues its
  connection. WireGuard has no sign-off, so the end is when the client was
  last seen, to within about 3 minutes.
- Beyond 100 new connections a day of a client at a location, the rest count
  as one without an address.
- When a client was last connected is kept until the client is deleted or the
  history is turned off, however long ago it was: that is how the page knows
  the clients nobody uses. They can be
  [disabled automatically](#unused-clients).
- The history does not say where in the network a client went, and the
  server does not record it anywhere else.
- Deleting a client deletes its history. No backup holds the history.
- Days and months are counted in UTC. In distributed mode the workers report
  what they see; while one has no contact, its connections are missing, but
  the data is counted once it is back, unless the worker was restarted
  meanwhile: then what it moved since the restart is counted, or only what
  goes beyond the last count if that is more.

### Alerts

On the **Alerts** page an administrator adds channels that get a message when
something stops working, and another one when it works again:

| Problem | A message is sent |
|---|---|
| Location without contact (distributed mode) | about 7 minutes after the last contact, or 10 when its main server is lost too and another one tells |
| Settings not applied: the VPN or firewall settings of a server failed, or it cannot limit speeds | after 1 minute |
| Scheduled backup failed | at once |
| Audit log not forwarded | after 5 minutes |
| Accounts locked after wrong passwords | at once, then no more until it was quiet for an hour |
| New version available | once for each version, if the server [looks for them](#new-versions) |

A problem is over when it is gone for 5 minutes, so one that comes and goes
is told once. When a location is turned off or deleted, or backups or the
forwarding of the audit log are turned off, their problems end without a
message. When several servers share a database, each one reports its own
problems, with its host name, and no other says that they are solved; those
of one that stops go on when it is started again under the same name, or
when another one is started after it, and otherwise end without a message.
This server cannot tell you that it is down itself: watch `/healthz` from
elsewhere for that.

A channel is an email address (this needs [email](#email)), a Slack incoming
webhook, a Microsoft Teams workflow ("When a Teams webhook request is
received") or any other webhook. It has its own language and choice of
problems; *Send test message* tries it out. A message that cannot be delivered is
tried again for a day, and the page shows since when it fails.

Messages go through the services of others, so they name the location or the
accounts and the problem, but no addresses, keys or error texts. Those are
on the Alerts page.

A plain webhook gets JSON:

```json
{
  "id": "msg_1f0c…",
  "type": "alert.raised",
  "timestamp": "2026-12-23T10:15:00Z",
  "server": "https://vpn.example.com",
  "text": "wireguard-simpleUI: Problem: The location Frankfurt has had no contact …",
  "data": {"alert": "9b2e…", "kind": "worker_offline", "location": "Frankfurt", "raised_at": "2026-12-23T10:10:00Z"}
}
```

`type` is `alert.raised`, `alert.resolved` or `alert.test`. For
`update_available`, `data` has a `version` instead of a location. The request is
signed as [Standard Webhooks](https://www.standardwebhooks.com) describes:
`webhook-signature` is `v1,` and the Base64 HMAC-SHA256 of
`{webhook-id}.{webhook-timestamp}.{body}` with the channel's secret, which
is shown once (`whsec_…`, decode the Base64 after the prefix). Check it, and
refuse old timestamps. The same `webhook-id` means the same message.

Webhooks need `https://` with a valid certificate and go only to public
addresses; redirects are not followed. For a receiver in your own network,
or on this server, also at a public address,
set `WGSUI_ALERTS_ALLOW_PRIVATE_WEBHOOKS=true`. Loopback and link-local
addresses and the metadata services of cloud providers, which hand out
credentials, are refused also then.

## Two-factor authentication and passkeys

Each user sets up two-factor authentication on **Profile → Two-factor
authentication**, with one or more passkeys, an authenticator app, or both.
The first one set up shows ten single-use recovery codes, which work when
the others are lost.

- **Passkeys** (WebAuthn) are kept by the device: a phone or computer
  unlocked with a fingerprint, face or PIN, a password manager, or a
  security key. The device always checks the user (user verification is
  required), so a passkey proves both factors. *Sign in with a passkey* on
  the sign-in page needs no username or password; a passkey also works as the
  second step after a password or a single sign-on, and to confirm your
  identity before a sensitive change. Each user can have up to 20, and can
  rename or remove them.
- **Authenticator app** codes (TOTP) work as the second step after a
  password or a single sign-on.
- **Settings → Security** has two rules, each a list of roles: *Require
  two-factor authentication for* (either factor meets it; admins by
  default) and *Require a passkey for*. Users in a role that requires a
  passkey must add one before doing anything else, and once they have one,
  an authenticator app code no longer signs them in or confirms a sensitive
  change; their recovery codes still sign them in. Neither rule lets a user
  remove the last factor it requires. An administrator must have a passkey
  before they require one for administrators.
- *Sign in with a passkey* is shown only while password sign-in is allowed
  (`WGSUI_LOCAL_LOGIN`, on by default). Users who sign in with
  [single sign-on](#single-sign-on) can still add passkeys and use them as
  their second step.
- An administrator's **Reset 2FA** on the Users page removes the user's
  passkeys, authenticator app and recovery codes. A new password, or
  *Unlink SSO*, leaves passkeys as they are: use *Reset 2FA* as well when
  an account may be in the wrong hands.

Passkeys need `WGSUI_BASE_URL` to be an `https://` address with a host name
(not an IP address), such as `https://vpn.example.com`, or
`http://localhost:<port>` for local testing. Without it, passkeys are off:
the passkey buttons are hidden, and a role that requires a passkey requires
2FA with an authenticator app instead. A passkey is bound to the host name
of `WGSUI_BASE_URL`: when that name changes, also after restoring a backup on
a server with another name, existing passkeys no longer work, nor meet the
rules above, until the old name is back. Their users then sign in with a
recovery code or an authenticator app after their password, never with the
password alone, or an administrator resets their 2FA, and they add new
passkeys. The 2FA page marks the ones for another name.

## Configuration

Configuration is read from an optional YAML file (`-config` or `WGSUI_CONFIG`;
see [config.example.yaml](config.example.yaml)), then `WGSUI_*` environment
variables. Every secret can also be read from a file (`*_FILE`). Settings that
change at runtime (addresses, port, DNS, MTU, firewall backend, NAT, isolation,
2FA policy, quotas, link lifetime, history, unused clients, networks for
administration, where keys are made, email, AmneziaWG) live in the database and are edited on the **Settings** page.

| Variable | Default | Description |
|---|---|---|
| `WGSUI_CONFIG` | – | Path to the YAML file |
| `WGSUI_LISTEN` | `:5000` | HTTP(S) listen address |
| `WGSUI_BASE_URL` | – | Public URL of the UI (SSO callbacks, one-time links, secure cookies, passkeys) |
| `WGSUI_DATA_DIR` | `/data` | Database, master key, runtime files |
| `WGSUI_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `WGSUI_TRUSTED_PROXIES` | – | CIDRs allowed to set `X-Forwarded-For`; a link-local proxy with its interface, such as `fe80::1%eth0` (no other entry may have one) |
| `WGSUI_ADMIN_NETWORKS` | – | Networks (CIDR, comma-separated) from which administrators can use their role; replaces those of the settings page (see [Administration from some networks only](#administration-from-some-networks-only)) |
| `WGSUI_SECRET_KEY` / `_FILE` | generated | Base64 master key (≥ 32 bytes) for encryption at rest; a key file that group or others can read is warned about at start |
| `WGSUI_TLS_MODE` | `none` | `none`, `file`, `acme` |
| `WGSUI_TLS_CERT_FILE`, `WGSUI_TLS_KEY_FILE` | – | Certificate files for `file` mode |
| `WGSUI_ACME_DOMAINS`, `WGSUI_ACME_EMAIL` | – | Let's Encrypt (comma-separated domains) |
| `WGSUI_ACME_CACHE_DIR` | `<data dir>/acme` | Where the certificates of Let's Encrypt and their keys are kept |
| `WGSUI_HTTP_REDIRECT_LISTEN` | – | e.g. `:80` for HTTP→HTTPS redirects and ACME HTTP-01 |
| `WGSUI_DB_DRIVER` | `sqlite` | `sqlite`, `mysql`, `postgres` |
| `WGSUI_DB_DSN` / `_FILE` | – | DSN for MySQL/PostgreSQL. In a `postgres://` address, special characters of the password are written as `%` and their code, such as `%40` for `@`. Over a network, have the database's certificate checked: `sslmode=verify-full` (PostgreSQL) or `tls=true` (MySQL); `sslmode=require` accepts any server. MySQL and MariaDB sessions use a strict `sql_mode`: leave `sql_mode` out of the DSN, or include `STRICT_ALL_TABLES` or `STRICT_TRANS_TABLES`. Servers that share a database need host names that differ (what clients move is counted by them) and clocks that agree |
| `WGSUI_SESSION_IDLE_TIMEOUT` | `30m` | Idle session timeout. A page that updates itself, such as an open dashboard, does not count as use |
| `WGSUI_SESSION_ABSOLUTE_TIMEOUT` | `12h` | Maximum session lifetime |
| `WGSUI_WG_INTERFACE` | `wg0` | Interface name. After a change, the interface with the old name is removed at the next start. One that belongs to another WireGuard server is left alone. Another name does not let two installations share a host: each needs a network of its own |
| `WGSUI_WG_IMPLEMENTATION` | `wireguard` | `wireguard`, `amneziawg`, `mock` |
| `WGSUI_WG_MANAGE_INTERFACE` | `true` | Create and address the interface |
| `WGSUI_WG_STATS_INTERVAL` | `10s` | How often the statistics of the clients are read, 1 second or more |
| `WGSUI_WG_ENABLE_IP_FORWARDING` | `true` | Enable forwarding sysctls at start |
| `WGSUI_FIREWALL_BACKEND` | `auto` | Backend: `auto`, `nftables`, `iptables`, `none` (initial value; later on the **Settings** page) |
| `WGSUI_WAN_INTERFACE` | – | Restrict masquerading to this interface (initial value; later on the **Settings** page) |
| `WGSUI_LOCAL_LOGIN` | `true` | Allow username/password login |
| `WGSUI_AUDIT_FORWARD` | – | Copy every audit log entry to `stdout` or a syslog server, `tls://`, `tcp://` or `udp://host[:port]` (see [Audit log](#audit-log)) |
| `WGSUI_AUDIT_FORWARD_CA_FILE` | – | PEM CA bundle for a `tls://` server with a private certificate |
| `WGSUI_ALERTS_ALLOW_PRIVATE_WEBHOOKS` | `false` | Let [alerts](#alerts) go to webhooks in private networks and at addresses of this server |
| `WGSUI_METRICS_ENABLED` | `false` | Enable `/metrics` and `/api/v1/metrics` |
| `WGSUI_METRICS_TOKEN` / `_FILE` | – | Bearer token (≥ 16 characters), for example from `openssl rand -hex 24`. The server does not start with the sample of earlier versions |
| `WGSUI_METRICS_ALLOW_UNAUTHENTICATED` | `false` | Metrics without a token, for a network that nobody else reaches |
| `WGSUI_ADMIN_USERNAME` | `admin` | First administrator (first start only) |
| `WGSUI_ADMIN_PASSWORD` / `_FILE` | random | First administrator's password; not needed any more once there is an account: take the setting out together with the file (an empty file can stay) |
| `WGSUI_ENDPOINT` | – | Public `host[:port]` for client configs (first start) |
| `WGSUI_OAUTH_<ID>_CLIENT_ID` / `_CLIENT_SECRET` / `_CLIENT_SECRET_FILE` | – | SSO provider credentials |
| `WGSUI_SMTP_HOST` | – | SMTP server; enables email (see [Email](#email)) |
| `WGSUI_SMTP_PORT` | by security | 587 (`starttls`), 465 (`tls`), 25 (`none`) |
| `WGSUI_SMTP_SECURITY` | `starttls` | `starttls`, `tls`, or `none` (localhost only) |
| `WGSUI_SMTP_USERNAME`, `WGSUI_SMTP_PASSWORD` / `_FILE` | – | SMTP credentials. Set `WGSUI_SMTP_HOST` with them: otherwise they go to the server that an administrator enters |
| `WGSUI_SMTP_FROM`, `WGSUI_SMTP_FROM_NAME` | – | Sender address and name |
| `WGSUI_SMTP_CA_FILE` | – | PEM CA bundle for a server with a private certificate |
| `WGSUI_BACKUP_PASSPHRASE` / `_FILE`, `WGSUI_BACKUP_*` | – | Scheduled backups (see [Backup and restore](#backup-and-restore)) |
| `WGSUI_CLUSTER_MODE`, `WGSUI_CLUSTER_*` | `standalone` | Main server or worker (see [Distributed mode](#distributed-mode)) |

**Back up regularly** (see [Backup and restore](#backup-and-restore)).
Private keys, preshared keys and TOTP secrets are encrypted with the secret
key; without it they cannot be recovered. Passkeys are stored as public
keys only.

## Backup and restore

A backup is one encrypted file holding the whole database and the secret key,
so it restores on a new server, even one that uses another database (SQLite,
MySQL or PostgreSQL); text that the other database would refuse, such as a
NUL character SQLite kept in an old audit entry, is restored as valid
text. What was counted for the [limits of data](#limits-of-data-and-speed) is
in it, so that a restore does not start the counts anew; the history of
connections is not. A value too long for the other database, such as a single sign-on
address over 254 characters that SQLite kept before 0.7.9, makes the
restore fail and leaves that database as it was. Sessions, one-time links, invitation links and join
tokens are left out, and so are the settings outside the database (`.env`,
`/etc/wireguard-simpleui/env` or `config.yaml`): keep a copy of them, and take
over `WGSUI_CLUSTER_MODE=main` above all. Without it, a server restored from
one with [locations](#distributed-mode) sends its workers nothing, and serves
only the clients that may use the main server; the log and the dashboard say
so. The file is encrypted with AES-256-GCM under a key derived from a
passphrase with Argon2id. It holds every secret of the server (client keys,
password hashes, 2FA secrets, passkeys), so choose a long passphrase and keep it as
safe as the file, but not next to it: without the passphrase a backup cannot
be restored.

**Scheduled backups** are on once the service has a passphrase (12 to 1024
characters). It then writes a backup every day to `backups/` in the data
directory, named `wireguard-simpleui-backup-<time>-<random>.wgsbk` (names
without the random part, from earlier versions, still count), and keeps the
newest 7:

| Variable | Default | Description |
|---|---|---|
| `WGSUI_BACKUP_PASSPHRASE` / `_FILE` | – | Turns scheduled backups on. A file is read up to its first line break |
| `WGSUI_BACKUP_DIR` | `<data dir>/backups` | Where they are written. A new directory is created with mode 0700; an existing one keeps its permissions (a warning is logged once if others can read it) |
| `WGSUI_BACKUP_KEEP` | `7` | How many are kept; older ones are removed |
| `WGSUI_BACKUP_INTERVAL` | `24h` | Time between backups, at least `1h` |

These backups are on the same disk as the server, so copy them somewhere else
too (rsync, restic, object storage). Only files named like scheduled backups
that belong to the service's user, that nobody else may read or write and
that were last written after the time in their name (as the service writes them) are counted and
removed. They must also begin like a backup, and a file with several names
counts once, by its newest name, and is removed under all of them. Other files, and files dated in the future (after a clock error), are left alone and
named in a warning. The **Backup** page shows the latest one
and any error, which is also logged and written to the audit log. With the
systemd unit, a `WGSUI_BACKUP_DIR` outside `/var/lib/wireguard-simpleui`
needs `ReadWritePaths=` in a `systemctl edit` override.

**On demand**, administrators download a backup from the **Backup** page:
they choose a passphrase and confirm their password or authentication code.
Downloads are limited to 5 an hour and recorded in the audit log. From the
command line, while the service keeps running:

```bash
# Docker: the passphrase is asked (or taken from WGSUI_BACKUP_PASSPHRASE)
docker exec -it wireguard-simpleui wireguard-simpleui backup /data/wgsui.wgsbk
docker cp wireguard-simpleui:/data/wgsui.wgsbk .
```

```bash
# systemd: with the service's settings
sudo systemd-run --pty --wait --collect -p EnvironmentFile=/etc/wireguard-simpleui/env -E WGSUI_DATA_DIR=/var/lib/wireguard-simpleui \
  wireguard-simpleui backup /root/wgsui.wgsbk
```

systemd reads the file with the settings here, as it does for the service. A
shell would read some characters differently, such as a `$` in the passphrase.

`-passphrase-file FILE` reads the passphrase from a file instead (`-` for
standard input), and `-` as the output file writes to standard output. That
needs a pipe: `docker exec` without `-t`, or `systemd-run` with `--pipe` instead
of `--pty`, with the passphrase in the settings or a file.
A backup holds at most 256 MiB of uncompressed data and 2 million rows. The
audit log is usually the largest part: when the data is over these limits,
the oldest audit log entries are left out until it fits, and the command,
the audit log and the service's log say how many. Shorten the audit log
retention in **Settings** to keep them all.

**Restore** on the command line with the service stopped. It replaces all
data, so it asks you to type `restore` (or pass `-yes`):

```bash
docker compose stop wireguard-simpleui
sudo chown root:root wgsui.wgsbk   # the container may read only root's files
docker compose run --rm --no-deps -v "$PWD/wgsui.wgsbk:/restore.wgsbk:ro" wireguard-simpleui restore /restore.wgsbk
docker compose up -d --no-build
```

```bash
sudo systemctl stop wireguard-simpleui
sudo systemd-run --pty --wait --collect -p EnvironmentFile=/etc/wireguard-simpleui/env -E WGSUI_DATA_DIR=/var/lib/wireguard-simpleui \
  wireguard-simpleui restore /root/wgsui.wgsbk
sudo systemctl start wireguard-simpleui
```

The restore:

- refuses while the service runs: the service locks its data directory, and
  every server records in the database that it runs, before it reads
  anything else, and removes the record when it stops. A restore refuses
  while there is such a record, also one of a server on another host that
  shares a MySQL or PostgreSQL database, and checks again as it replaces the
  data. A server that starts during a restore waits for it to finish before
  it reads anything. Stop every server that uses the database first. The
  record of a process that was killed on this host, since the host started
  and in the same container, does not count. Of any other record, such as one
  from before the host crashed or from a container that is gone, the restore
  cannot tell: let the service run on this host for some minutes, which removes
  those under its host name that nobody renews, and stop it, or pass `-force`.
  The same goes when the data directory cannot be locked;
- saves the current data first as
  `wireguard-simpleui-before-restore-<time>.wgsbk` in the backup directory,
  encrypted with the configured backup passphrase, or else with the
  backup's, and keeps the current key as `secret.key.replaced-<time>`. If it
  cannot (for example because the current secret key does not decrypt the
  data, or the backup directory cannot be written), it refuses before asking;
  `-no-safety-copy` replaces the data without saving it;
- changes nothing before you confirm. The database of an earlier version is
  upgraded then, to save its data, and an error after that says so, because
  the earlier version can no longer use it. A database of a later version, or
  one that cannot be read, is refused;
- installs the backup's key as `secret.key` and replaces the data in one
  transaction, so a restore that fails changes nothing. When the connection
  to the database is lost at the very end, the restore says that it does not
  know, and keeps the key: run it again. If a restore is killed, start the
  service. Its message says whether the data was replaced already, and then
  to move the backup's key, `secret.key.restoring`, to `secret.key`, or that
  the restore has to be run again. No key is removed before the data that
  needs it is replaced, and when a power failure brings back the data of
  before, the service names the file that has its key;
- signs everyone out; one-time links, invitations and join tokens no longer
  work;
- brings back the accounts, passwords, second factors, client keys and access as
  they were when the backup was made. Whoever was disabled or deleted since,
  or lost a role, a group or a device, has it again, and the audit log is the old
  one too. Export the audit log before the restore, and disable, delete and
  change again what it says.

If the secret key comes from `WGSUI_SECRET_KEY(_FILE)` and differs from the
backup's, the restore never overwrites it: run it with `-key-out FILE`, then
point `WGSUI_SECRET_KEY_FILE` at that file before starting the service.
The file must not exist yet, unless it has that key already, from a restore
whose end is not known, and is removed again if the restore fails. If
the service then says that it cannot decrypt the server key, this is the key
to configure.
A backup restores on the same or a newer version, not on an older one. With
[distributed mode](#distributed-mode), the restore says how many workers had
joined when the backup was made, and `-rejoin-workers` makes every worker
join again with a new token.

## Distributed mode

A server on its own runs in **standalone** mode, the default. In
**distributed** mode, one **main** server manages WireGuard servers in other
locations, its **workers**. Users, groups, clients and settings stay on the
main server, and each worker receives only what it needs to serve its
location. Each location is an independent exit, with its own server key and
public endpoint: its clients reach the internet from there. Locations are not
connected to each other.

- **Clients** keep one key pair and the same tunnel address everywhere, and
  get one configuration (and QR code) per location they may use. The client
  page and one-time links offer each one, or all of them in a ZIP file. Each
  location uses its own preshared key, derived from the client's.
- **Assignment**: a location serves the groups ticked on its page, and
  "Clients without a group" is one of them. A new location serves nobody
  until it is assigned. On a client's page, *All locations* lets the client
  follow its group, including locations added later; otherwise it can use
  only the ticked ones, even when every one is ticked. A deletion never gives a client more locations: a
  location cannot be deleted while clients are narrowed to it alone, and
  deleting a group narrows its clients to the locations they had (it is
  refused while they had none). The page names the clients to change.
- **The main server is a location too**, so existing clients keep working
  when you switch to distributed mode. Turn it off on its location page to
  keep the main server for management only.
- **Workers connect out** to the main server, over HTTPS with mutual TLS 1.3
  on a port of its own (5001). Only WireGuard clients connect to a worker. A
  change on the main server reaches the workers within a second. Other hosts
  that reach the port get one request per connection, and when they open too
  many, the connection closed to make room is chosen at random, so it takes
  a very large flood to keep a worker out, even from the same address. Open
  the port only to your workers.
- **While the main server is down**, workers keep serving the last
  configuration they received, which they keep encrypted on disk. When they
  have not received their configuration for 24 hours, they disconnect their
  clients until the main server is back. The limit is set on the main
  server's location page (1 to 720 hours). Restarting the worker or setting
  its system clock back does not extend it, nor both together: until the
  host reboots, the worker counts the time on the host's boot clock, which
  also runs while the worker is stopped or killed and while the host is
  suspended. An answer of the main server counts from when the worker sent
  its request, so one delayed on the way does not count as newer, and one
  delayed across a suspend does not undo the time saved for it. Across a
  reboot it uses the time it saved, 30 seconds ahead, when it started and
  stopped and, once the main server has not answered for two minutes, every
  30 seconds, so an unclean reboot loses at most about 4 minutes; the time
  the host was suspended is saved, and the limit applied, within about a
  second of the resume, also when the previous save of the worker's state
  failed; a save that failed is made again at the latest when the worker
  stops. Clients whose access expires while the main server is down are
  disconnected on time by the same count, also when the system clock was
  set back or stopped meanwhile, or was behind the main server's clock
  before. Where the host's boot clock cannot be read, the
  worker says so in a warning at start, and every start counts as one after
  a reboot. A worker that stops disconnects its
  clients and leaves its interface and firewall rules in place; it serves
  them again when it starts. A worker that has not received its
  configuration yet serves no clients, and removes any that an earlier
  server left on its interface, also while it keeps trying to join, and so
  does a worker that joins with a new token, before each attempt. A worker
  that is killed keeps serving them
  until it starts again, so keep it restarted automatically (the systemd
  unit and the compose files do). A last contact dated in the
  future, after a clock error or on a host that starts with its clock behind,
  counts as none: the worker serves no clients until the main server answers.
  A worker never takes a configuration it cannot apply: it keeps the last
  good one. With a saved configuration it cannot apply (from an earlier
  version with laxer checks), it disconnects its clients at once and reports
  itself unhealthy until the main server sends one it can apply.
- The dashboard, the client list and the metrics add up traffic across
  locations. The **Locations** page shows whether each worker is online and
  up to date, and its version. When a worker cannot apply its configuration,
  the location's page shows its error.
- **Back to one server**: on the main server's location page, turn it on and
  tick every group, delete the other locations, and take
  `WGSUI_CLUSTER_MODE` out. What clients may use does not depend on the mode:
  a server that runs without `WGSUI_CLUSTER_MODE=main` on the data of a main
  server does not serve those that may use only other locations, and sends its
  workers nothing.
- Only administrators manage locations, and creating, changing or deleting
  one needs a recent sign-in. A location is saved together with its groups,
  or not at all.

**1. Make the server the main server.** Set `WGSUI_CLUSTER_MODE=main` and
let the workers reach TCP port 5001: uncomment that port in
`docker-compose.yml`, or open it in the host firewall for a systemd install.
Workers connect to the WireGuard endpoint's host on that port; set
`WGSUI_CLUSTER_ADDRESS` if they reach the main server at another address. The
**Locations** page appears in the menu.

**2. Add a location** under **Locations → New location**: its name, the
worker's public host name or IP address (optionally with a port), and the
groups it serves. Network fields left empty use the main server's settings
(DNS, allowed IPs, MTU); the listen port, NAT and client isolation start as
the main server's.

**3. Create a join token** on the location's page. It needs a recent
sign-in, is shown once, works once and expires after 24 hours: treat it like
a password. Join attempts with a token not used yet are limited per token,
not per address, so others sharing the worker's address cannot keep it from
joining.

**4. Start the worker** on the other server with the token. With Docker, copy
[`docker-compose.worker.yml`](docker-compose.worker.yml) there with a `.env`
that sets `WGSUI_IMAGE` and `COMPOSE_FILE=docker-compose.worker.yml`, which
the other `docker compose` commands then use too, and save the token in `secrets/join_token`:

```bash
mkdir -p secrets
sudo install -m 0600 /dev/stdin secrets/join_token   # paste the token, press Enter, then Ctrl-D
docker compose up -d
```

The file must belong to root, whom the container runs as: it has no right to
read other users' files.

With systemd, install the binary as in [Installing without
Docker](#installing-without-docker), save the token in
`/etc/wireguard-simpleui/join_token` (mode `0600`), and put this in
`/etc/wireguard-simpleui/env`:

```bash
WGSUI_CLUSTER_MODE=worker
WGSUI_CLUSTER_JOIN_TOKEN_FILE=/etc/wireguard-simpleui/join_token
```

The worker joins, and the location shows it as online within seconds. From
then on it is known by its own key, and the token is spent: its file can be
deleted. A worker that did not join yet does not start without it. In Docker,
the file must exist, but may be empty, as long as `docker-compose.worker.yml`
names it. Keep
the location's listen port at 51820, the container side of the port mapping;
if `WGSUI_WG_PORT` publishes another port, add it to the location's endpoint.

| Variable | Default | Description |
|---|---|---|
| `WGSUI_CLUSTER_MODE` | `standalone` | `standalone`, `main` or `worker` |
| `WGSUI_CLUSTER_LISTEN` | `:5001` | Main server: where it accepts workers |
| `WGSUI_CLUSTER_ADDRESS` | endpoint host, listen port | Main server: the `host:port` workers connect to, carried in join tokens |
| `WGSUI_CLUSTER_JOIN_TOKEN` / `_FILE` | – | Worker: the join token |
| `WGSUI_CLUSTER_MAIN` | – | Worker: connect to this `host:port` instead of the token's address |

A worker has no database, web UI, backups or email. It answers health checks
on `127.0.0.1` at the port of `WGSUI_LISTEN`, which the image's health check
uses. To replace a worker, create a new join token for its location and start
the new worker with it: once it joins, the old one is refused. A worker that
rejoins with a new token keeps its WireGuard key, so client configurations
stay valid, but serves no clients until it has received the configuration of
its new token; a worker on a new server, or one whose `worker.state` was lost
or moved away, has a new key, and its clients need the location's
configuration again. A worker serves one location: a join with a
key that another location uses is refused. Deleting a location refuses its
worker, which then disconnects all its clients and keeps them disconnected,
also after a restart. A worker that is stopped at the time has no clients
connected and learns of it when it starts: it asks the main server for its
configuration at once, and serves its last one only until the answer, or
while the main server cannot be reached. A worker that cannot read or save its state when it
starts (for example because its secret key changed) disconnects its clients
and stops with an error, as on any error that stops it; its firewall rules
stay in place. A restored backup keeps the
main server's identity, so the workers that had joined when it was made stay
joined; see [Backup and restore](#backup-and-restore). Run the same version on
the main server and its workers, and upgrade them together.

## Single sign-on

Providers are defined in the YAML file; the redirect URI is
`<base_url>/auth/<id>/callback`. Examples for Google, GitHub, Authelia and
Authentik are in [config.example.yaml](config.example.yaml).

Providers can't be added or changed in the web UI, on purpose: a provider
decides who may sign in and with which role, so an administrator session taken
over by an attacker must not be able to add one. Changing them needs access to
the server, and a restart. **Settings → Single sign-on** shows the configured
providers read-only, with their redirect URIs and who they let in; client
secrets are never shown.

### Single sign-on with Docker

Create `config.yaml` next to `docker-compose.yml`. Only the `auth` section is
needed; everything else can stay in `.env`.

```yaml
auth:
  local_login: true   # keep password sign-in as a way back in
  providers:
    - id: corp
      type: oidc
      display_name: Company SSO
      issuer_url: https://sso.example.com/application/o/vpn/
      client_id: wireguard-simpleui
      client_secret_file: /run/secrets/wgsui_oidc_secret
      allowed_domains: ["example.com"]
      auto_create: true
      default_role: user
```

Store the client secret in a file, then enable the commented lines in
`docker-compose.yml` (the `config.yaml` volume, `secrets: [wgsui_oidc_secret]`
on the service and the `wgsui_oidc_secret` entry under `secrets:`), and add to
`.env`:

```bash
WGSUI_CONFIG=/etc/wireguard-simpleui/config.yaml
```

```bash
mkdir -p secrets
sudo install -m 0600 /dev/stdin secrets/oidc_client_secret   # paste the client secret, press Enter, then Ctrl-D
docker compose up -d --no-build
```

Register `<WGSUI_BASE_URL>/auth/corp/callback` as the redirect URI with the
provider (`WGSUI_BASE_URL` is required for SSO). After changing `config.yaml`,
restart with `docker compose restart`. If the file is invalid the service
doesn't start, and `docker compose logs` says why.

- **Allowlist**: an external user may sign in only if their *verified* email is
  in `allowed_emails`, their domain is in `allowed_domains`, they are in one of
  `allowed_orgs` (GitHub), or a role/group mapping matches their groups claim.
  With Google (`type: google`, or `type: oidc` with Google's issuer),
  `allowed_domains` also requires the account to belong to that Google
  Workspace domain (the `hd` claim): a personal Google account that uses an
  address at the domain isn't enough. List such accounts in `allowed_emails`.
  The provider must send a single plain address (no display name, quotes or
  second `@`). Addresses are compared exactly after lower-casing; one with a
  character that lower-cases to an ASCII letter (such as `İ`), or a domain
  not written in its normal form, is refused. `allowed_emails` and
  `allowed_domains` entries are normalized the same way (`@Example.COM`
  becomes `example.com`), and an entry that does not compare safely stops
  the server at start. An internationalized domain matches in either
  spelling (`bücher.example` or `xn--bcher-kva.example`).
- **Provisioning**: with `auto_create`, allowed users are created with
  `default_role` (keep it low, e.g. `user`). An existing local account with the
  same email is linked automatically, but only if an administrator confirmed
  that address (*Email address confirmed* on the user's page) and the account
  has no identity from the same provider yet. Addresses users enter
  themselves are never used for linking. To move an account to a new identity
  at the provider, remove the old one with *Unlink SSO* on the user's page
  first; that also signs the account out of its sessions, except the
  administrator's own when they unlink their own account. Email addresses
  are unique, in either spelling of an internationalized domain. Linking checks the account again as it links: a
  sign-in during which an administrator disabled the account or withdrew its
  confirmed address is refused, and nothing is linked to an account that is
  being deleted. A disabled account is refused before anything about it
  changes, and the account is read again before the session starts.
- **Claim mapping**: `role_mappings` maps group-claim values to roles (the
  highest match wins, `default_role` without a match); `group_mappings` maps
  them to application groups, by their names. A group that does not exist is
  created, [restricted](#access-by-group) and without resources: its clients
  reach nothing until an administrator allows it. Change the mapping too when
  you rename a group.
  `sync_on_login` re-applies the mappings on every sign-in through the
  provider, not on one with a password or passkey of the account here. Without
  `role_mappings` it leaves the role as it is, and without `group_mappings`
  the groups. When the provider does not tell the groups (its userinfo
  endpoint does not answer, or there are too many for the token, for example),
  a sign-in that would change a role or take away groups because of it is
  refused, and the log says why. Only the last administrator gets in, with the
  role and groups as they were, if the allowlist has their address, domain or
  organization: nobody does whom only a mapping allows. The sync writes
  only the role and groups: a new role only while the account still has the
  role the sign-in read and is enabled, groups only while it is enabled.
  Otherwise the sign-in is refused, so it does not undo an administrator's
  role change or disable made meanwhile. A role that changes signs the
  account out of its other sessions and locks its devices that need a
  [regular sign-in](#regular-sign-in). A new role that would leave no
  active administrator is not applied: the account keeps its role, and the
  server logs a warning.
- Uses Authorization Code with PKCE, `state` and `nonce`; ID tokens are
  verified against the provider's keys.

## Email

wireguard-simpleUI can send email over SMTP for:

- **User invitations**: when creating a user, tick *Send an invitation link*.
  The user chooses their own password through a single-use link (valid for
  72 hours by default); the administrator never sets or sees it. Administrators
  can also send a new invitation or reset link from the user's page.
- **Password reset**: *Forgot password?* on the sign-in page emails a
  single-use link that is valid for 30 minutes, at most one every 5 minutes
  per account, also when requests arrive at the same moment. Invitation and
  reset links stop working as soon as the account gets a new password or
  email address in any other way, for example when an administrator resets
  the password, and when the account is disabled or enabled again. No link
  works while the account is disabled, and a link requested while the
  address changes does not work for the old address.
- **Client links**: *Email link to client* on a client's page sends a one-time
  download link to the client's email address. The configuration and its
  private key are never attached to the email. Users with the *user* role can
  send links only to their own confirmed address. At most 50 link emails per
  user and 500 in total are sent per day; those of an import count for the
  total only.
- **Security notices**: password changed or reset, 2FA enabled, disabled or
  reset, a passkey added or removed, email address changed (sent to the
  previous address), and account lockouts. An account gets at most 30 an
  hour, and 10 a day while its address is not confirmed; these name neither
  the display name nor the new address. Lockouts count apart.
- **Expiry warnings**: the owner of a client is warned a configurable number
  of days before it expires.
- **Unused clients**: its owner is warned before a client is
  [disabled because nobody uses it](#unused-clients).
- **[Limits of data](#limits-of-data-and-speed)**: its owner is told when most
  or all of the data of a client, or of all their clients, is used up.

Emails about a client go to its owner's address. The client's own address is
used when it has no owner, or one whose account is disabled, and for an owner
without an address only if they are an administrator, or an operator of the
client's group. So give accounts with the role user or viewer an address.
When such an account is deleted, its clients lose the addresses it gave them.
To an account's address that nobody confirmed, at most 10 a day go out,
and they call the client by its VPN address instead of its name. A warning
before a client expires or is disabled that could not be sent, because of that
limit or too many emails at once, is tried again every hour.

An email that the mail server does not take is tried three more times, within
about six minutes. Emails wait in memory: when the service is stopped, those
that wait are tried once more, for up to 8 seconds, and each that could not be
sent is an error in the log (`email not sent: the service stops`), to be sent
again from the page of the client or account.

Configure the server on **Settings → Email**, or in the YAML file or
environment. Values set in the file or environment take precedence and are
shown locked in the UI:

```yaml
smtp:
  host: smtp.example.com
  port: 587
  security: starttls      # starttls (default) | tls | none (localhost only)
  username: vpn@example.com
  password_file: /run/secrets/wgsui_smtp_password
  from: vpn@example.com
  from_name: VPN
```

`WGSUI_BASE_URL` must be set for any email that contains a link: links are
always built from it, never from the request's `Host` header. Use the *Send
test email* button to check the settings; it sends to your own address.

## Firewall

wireguard-simpleUI manages only its own rules, so existing firewall setups
stay intact:

- **nftables**: an `inet wgsimpleui` table, replaced atomically on every change,
  and `inet wgsimpleui_limits` with the
  [speeds](#limits-of-data-and-speed), if any are set.
- **iptables**: chains whose names start with `WGSUI-` (IPv4 and IPv6),
  loaded with `iptables-restore --noflush`, plus jump rules. Those in the
  `mangle` table restrict clients; a packet passes them before the `filter`
  table, so whatever Docker or others accept there cannot bypass them. Those
  in the `filter` and `nat` tables let clients through and hide their
  addresses. Each table is replaced atomically, the restrictions first. The
  speeds are in the chain `WGSUILIMIT` of the `mangle` table.
- **Many clients**: a packet is compared with a few dozen rules to find its
  client, also with thousands of them, and clients with the same allowed
  destinations share one list. What they send to other networks by UDP never
  gets the port that WireGuard listens on. From higher ports than that, which
  most devices use, it gets only higher ports: with 51820 there is room for
  about 14,000 connections at a time to one address and port outside. That can
  matter with well over a thousand busy devices that all use one DNS resolver
  outside. Use a resolver on this server then, or a listen port below 1024 or
  above 64511, which leaves room for over 60,000.
- **auto**: nftables if `nft` works, else iptables, else none. When neither
  answers later, the one that is in use stays.
- **Fail closed**: rules are applied before WireGuard peers. If they cannot be
  applied, clients whose rules are not already active are disconnected, and
  the error is shown on the dashboard. After a change that failed halfway
  (with iptables, one address family may have taken it), only the rules that
  the old and the new configuration share count as active until a change
  succeeds. Clients that may no longer connect, or
  whose addresses change, are disconnected before the rules change, also when
  the WireGuard configuration cannot be applied (for example because its
  listen port is in use), on the main server and on workers. A backend switch
  removes the old rules only after the new ones are in place. A firewall
  command that hangs is ended after 30 seconds and counts as failed; loading
  the rules of many clients may take longer, up to two minutes.
  Per-client filtering and client isolation need a backend: with `none`, the
  affected clients are not connected.
- **Switching the backend**: when the rules of the other backend cannot be
  looked for or removed in time, the first change after 5 minutes tries it
  again. They are no danger, but can keep clients from what they may reach;
  the commands below remove them by hand. When you switch to iptables on a
  host that cannot load its rules for IPv6, those of nftables stay, as they
  still restrict IPv6.
- **Hosts without IPv6** (iptables): when the rules for IPv6 cannot be applied
  and the VPN has no IPv6 network of its own, only the clients whose routed
  IPv6 networks need rules are not connected, and the dashboard shows the
  error.
- **Overlapping networks**: an address belongs to the client with the smallest
  network that has it, as in WireGuard itself. When a network routed to a
  client has the addresses of other clients, it is cut around them, so
  `wg show` lists its parts, and the client is disconnected for a moment when
  one of the others comes or goes. The server's networks cannot be changed to
  ones that overlap a routed network.
- **The interface too**: when something else on the host removes the VPN
  interface, such as `wg-quick down`, or changes its clients, such as
  `wg set wg0 peer … remove`, that is put right within about 10 seconds.
  Addresses and routes of the interface that something else removes come back
  only when the service is restarted.
- **Put back when removed**: when something else on the host removes the
  rules or replaces them by others, such as a firewall that is loaded again
  (`nft flush ruleset`, `iptables -F`, `iptables-restore`), they are applied
  again within about 10 seconds, also while the
  database does not answer. Until then clients can reach what the rest of the
  host's firewall allows. If the rules cannot be applied, the clients they
  restrict are disconnected until they can.
- Rules stay in place when the service stops, so filtering is still enforced
  while it restarts (the interface also stays up). To remove everything:
  `ip link del wg0`, then `nft delete table inet wgsimpleui` and
  `nft delete table inet wgsimpleui_limits`, or with iptables:

  ```bash
  for t in iptables ip6tables; do sudo $t-save | grep -v WGSUI | sudo $t-restore; done
  ```

Per-client filtering: enable *Restrict this client* and list allowed
destinations, one per line: `CIDR [tcp|udp|icmp] [port|from-to]`.

```text
10.0.0.0/8
192.168.1.10 tcp 443
192.168.1.0/24 udp 1000-2000
fd00::/8 icmp
```

To give many clients the same access, use
[resources and groups](#access-by-group) instead. Everything else from that client is dropped, including traffic to the VPN
server itself (web UI, SSH and other services on the host). DNS to a server
tunnel address that the client uses as its resolver is not dropped; other
services on the server need a rule (for example `10.8.0.1 tcp 443`). What
these rules allow must still be allowed by the host's own firewall, such as
its `INPUT` chain. With iptables that is only so for the server itself:
packets from clients to other hosts are let through before the rules of the
host's `FORWARD` chain (such as `ufw route deny`), so restrict them here. A client
that is not restricted stays so when its address is inside a network routed to
one that is. Rules are
validated and rendered from typed values, so user input never reaches the
shell or rule files verbatim. An IPv4 network written in its IPv4-mapped IPv6
form (`::ffff:10.0.0.0/104`) counts as that IPv4 network (`10.0.0.0/8`), here
and in a client's addresses and routed networks; one shorter than `/96` is
refused.

**Notes**
- nftables evaluates every table's base chains: a `drop` verdict in another
  table (for example Docker's or firewalld's forward chain) still drops traffic
  that wireguard-simpleUI accepts. On Docker hosts, either use the iptables
  backend or allow `wg0` traffic in those tables (e.g. Docker's
  `DOCKER-USER` chain).
- Alpine-based images use the nf_tables variant of `iptables`. If the host
  still uses legacy iptables, prefer the `nftables` backend.
- Client isolation blocks client-to-client traffic unless a client's own
  rules, or the resources of its restricted group, include the other
  client's address.
- Rules are checked for every packet a restricted client sends on a
  connection it opened, so taking access away, or turning isolation on, also
  cuts connections that are already open. Answers to connections opened
  towards a client pass. A TCP server that goes on sending cannot bring a cut
  connection back. With UDP and other protocols without connections that
  cannot be told apart: when a server sends something on its own after a
  pause (30 seconds to 2 minutes, for UDP), that counts as a connection it
  opened, and the client can answer it.
- A new connection to a restricted client is accepted only on the interface by
  which this host reaches its sender, so that nobody beside the server, and no other
  client whose routed networks include it, can pretend to be a host that the
  client may not reach. This is what the setting
  `net.ipv4.conf.all.rp_filter=1` does for all traffic, here for IPv6 too.
  When a network reaches this host by one interface and is reached by another
  one (asymmetric routing), open connections from the client, or add a route
  to that network by the interface it comes from. Marks that choose another
  routing table are taken into account when they are set in the `PREROUTING`
  chain of the `mangle` table, so mark the connections of a second internet
  connection there; a rule for the interface (`ip rule iif`) is not enough, and
  one for the address (`ip rule from`) not for ports that are forwarded to a
  restricted client with nftables. With iptables, don't end the rules that mark
  new connections with `ACCEPT`: what is accepted there is not checked. With
  iptables, forwarded ports (DNAT) are not covered either. Hosts behind the same
  interface cannot be told apart. The check needs the
  kernel modules `nft_fib_inet`, or `ipt_rpfilter` and `ip6t_rpfilter`: in a container, load them on the
  host. Without them the server logs a warning and applies all other rules; set
  `rp_filter` to 1 then.
- What comes from outside the VPN with an address of a client is dropped when
  that client, or any with client isolation, is restricted: nobody gets around
  the rules by sending beside the tunnel. On a host that also bridges virtual
  machines, with `net.bridge.bridge-nf-call-iptables=1` (Docker sets it) and
  without NAT for the VPN, that includes packets that only pass a bridge, for
  example behind a virtual router: set it to 0 there, or use NAT.
- Don't put the VPN interface into a VRF: the rules would not find its packets.
- An SCTP association can be opened only by a restricted client, not towards
  it.
- An ICMP error, such as *port unreachable*, passes whatever the rules are
  when it is about a connection of the client that sends it.
- A port that Docker publishes is translated before the rules are checked, so
  a client needs a rule for the container's address and port. That includes
  DNS, when the resolver on the VPN server is a container (Pi-hole, AdGuard
  Home) with port 53 published.
- Rules hold for the address and port a packet goes to. Extra connections
  that a protocol opens, such as those of FTP, need a rule of their own.

## Metrics

Enable with `WGSUI_METRICS_ENABLED=true` and a token; scrape with
`Authorization: Bearer <token>`.

```yaml
scrape_configs:
  - job_name: wireguard-simpleui
    scheme: https
    authorization:
      credentials_file: /etc/prometheus/wgsui_token
    static_configs:
      - targets: ["vpn.example.com"]
```

This is the `https://` address of the UI, such as that of your reverse proxy.
Without TLS, scrape only over the same host or a private network: the token is
sent with every request.

| Metric | Labels | Description |
|---|---|---|
| `wgsui_client_receive_bytes_total` | interface, client_id, client_name | Bytes received from the client |
| `wgsui_client_transmit_bytes_total` | interface, client_id, client_name | Bytes sent to the client |
| `wgsui_client_latest_handshake_seconds` | interface, client_id, client_name | Unix time of the last handshake |
| `wgsui_client_connected` | interface, client_id, client_name | 1 if a handshake happened in the last 3 minutes |
| `wgsui_client_enabled` | interface, client_id, client_name | 1 if enabled |
| `wgsui_client_expires_at_seconds` | interface, client_id, client_name | Expiry (0 = never) |
| `wgsui_clients` | interface, state | Clients by state |
| `wgsui_scrape_success` | – | 1 if collection succeeded |

`GET /api/v1/metrics` returns the same data as JSON, and the public address
from which each client is connected. `GET /healthz` is an
unauthenticated health check (it reports only `ok`/`unhealthy`).

## TLS

- **Reverse proxy (default)**: terminate TLS in Caddy, nginx or Traefik and
  set `WGSUI_BASE_URL=https://…` and `WGSUI_TRUSTED_PROXIES` to the proxy's
  own address (for a proxy on the Docker host, the gateway of the compose
  network, as a `/32`). Anyone in a trusted range can set their client address
  freely, so don't trust whole networks. A proxy reached at a link-local
  address is given with its interface, such as `fe80::1%eth0`: the same
  address on another interface is another host, so a link-local range is
  never trusted. A warning at start names an entry whose interface the host
  does not have by that name. Example Caddyfile:
  ```caddy
  vpn.example.com {
      reverse_proxy 127.0.0.1:5000
  }
  ```
- **Certificate files**: `WGSUI_TLS_MODE=file` with `WGSUI_TLS_CERT_FILE` and `WGSUI_TLS_KEY_FILE`.
  When they are renewed, new connections use the new certificate without a
  restart. Until both files are there and belong together, the last one stays
  in use, and the log says why. The service must be able to read the new files
  too, as its own user. In Docker, mount the directory they are in, or all of
  `/etc/letsencrypt` for the links that certbot makes in `live`: a file that is
  mounted by itself stays the old one when another takes its place.
- **Let's Encrypt**: `WGSUI_TLS_MODE=acme`, `WGSUI_ACME_DOMAINS=vpn.example.com`,
  `WGSUI_LISTEN=:443` and `WGSUI_HTTP_REDIRECT_LISTEN=:80`.

Whichever you use, set `WGSUI_BASE_URL` to the `https://` address users open
the UI with: passkeys, secure cookies and links depend on it.

Without HTTPS the UI works only at `http://localhost` and `http://127.0.0.1`,
for example through an SSH tunnel. At any other `http://` address, also one
inside the VPN, the server refuses to sign anyone in, as browsers do not tell
it there which page a form was sent from.

The built-in TLS server requires TLS 1.2+ and prefers the hybrid post-quantum
X25519MLKEM768 key exchange.

## Security

See [SECURITY.md](SECURITY.md) for the security model, hardening checklist and
how to report vulnerabilities.

## Releases

Releases are listed on the [releases page](https://github.com/pcmerc/wireguard-simpleUI/releases)
and in the [changelog](CHANGELOG.md).

Releases are made from the changelog. To release, merge a pull request that
adds a `## [X.Y.Z] - YYYY-MM-DD` section to `CHANGELOG.md`. Once CI passes on
`main`, the *Release and publish images* workflow:

1. tags the tested commit `vX.Y.Z`;
2. creates the GitHub release from that changelog section;
3. publishes the `X.Y.Z`, `X.Y` and `latest` images (and their `-amneziawg`
   variants); running it again for an older release leaves `latest`, and `X.Y`
   if there is a newer patch, where they are;
4. attaches the standalone Linux binaries, `SHA256SUMS` and their signed
   build provenance to the release.

A version that is already tagged, or older than the latest release, is
skipped. Images are only published from commits that passed CI on `main`:
pushing a tag by hand publishes nothing.

## License

Copyright (C) 2026 pcmerc

wireguard-simpleUI is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by the
Free Software Foundation, either version 3 of the License, or (at your
option) any later version (SPDX: `GPL-3.0-or-later`).

This program is distributed in the hope that it will be useful, but
WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
or FITNESS FOR A PARTICULAR PURPOSE. See the
[GNU General Public License](LICENSE) for more details.

The license text is in `LICENSE` in each release archive. From 0.7.13 on,
the container images include it at
`/usr/share/licenses/wireguard-simpleui/LICENSE`, and their
`org.opencontainers.image.licenses` label reads `GPL-3.0-or-later`.

Releases up to and including 0.7.12 were published under the MIT License,
and copies of those releases keep it. Bundled third-party assets keep their
own licenses, listed in `web/static/vendor/`.

# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.14.9] - 2026-12-26

### Security
- What clients send to other networks by UDP no longer leaves from the port that WireGuard listens on, so it cannot get in the way of another client's connection. Where the server runs on the host itself, not in a container with a network of its own, a device that could not connect because of this before the upgrade can again once it was off for two minutes, or after a restart of the host.

### Fixed
- *Back* in Chrome shows what is stored now, also when the browser kept the page in memory. 0.14.8 did so only when it loaded the page again.
- The list of clients: a click on a column or a page while filters are still being applied is no longer lost when several requests are waiting, and *Back* no longer leaves a text in the search field that the list is not filtered by. A list that was open during an upgrade keeps working.
- The email settings and the profile keep what was entered when something in it is wrong. The email settings used to go back to what was stored, so saving them again could say "saved" without the new server. A new password has to be entered again, and the page says so.
- *Send test email* asks to save first when something was changed: it uses the settings that are saved.
- An empty *Audit retention* or *Default client limit* is refused. It used to be saved as 365 days and as 0 clients. A data or speed limit that is refused is shown as it was entered, no longer as "none".
- *Show configuration* for several locations: the page names the location, and always shows the one that was asked for last.
- A passkey form that is used after its session ended leads to the sign-in page.
- A client's page says so when only the last days of the month are still kept, like *Activity → Data used*.
- *Generate random values* for AmneziaWG keeps what was entered in the other settings.

### Changed
- README and the PostgreSQL compose file: which characters a database password can have.
- A request that the browser gave up, for example because another letter was typed in a search, no longer leaves an error in the log.

## [0.14.8] - 2026-12-26

### Changed
- What is sent after the session ended is answered with a message on the sign-in page: it was not saved. Signing in leads back to the page.
- What is sent from a page after somebody else signed in with the same browser is refused.
- Lists, the configuration of a client and the dashboard say so when the server does not answer, instead of showing the old content as if it were current.
- Buttons that ask before they do something are only there once they can ask: not while the page still loads, and not with JavaScript turned off. A note says so.
- Keyboard and screen reader: the field, button or link that is selected has a clear outline, also with high contrast; it stays selected when the dashboard refreshes, and when a list is sorted or turned to another page; *Escape* closes the menu on a phone, whose links are skipped while it is closed; error messages and the order of a list are announced. Grey, green and red texts have more contrast.

### Fixed
- A form that is opened again with the browser's *Back* shows what is stored now. It used to show what had been in it before, and saving it could undo what was changed since.
- *Enter* in a field of the settings saves them. With AmneziaWG it used to make new random values, and in the email settings it sent a test email, both without what had been typed. *Enter* on a ticked client in the list no longer enables the ticked clients.
- A double click sends a form once: it used to make two clients, or to use up a one-time link without showing its configuration.
- When an account has to set a new password or a second factor while its dashboard or list is open, the page for it opens, instead of appearing inside the list.
- The list of clients keeps its order when it is filtered. A click on a column or a page while the filter still works is no longer lost, and does not undo the filter, also with a slow connection.
- Errors that concern a part of the client form that is folded in unfold it.
- The menu button, which does something only in narrow windows, is no longer shown in wide ones.
- *Activity → Data used* says so when only the last days of a month are still kept. It used to show what they moved as if it were the whole month.
- An error about a PostgreSQL address in the form `key=value` that cannot be read no longer repeats a part of it, which could be of the password.
- Long names no longer make pages wider than a phone's screen, or cover other names.
- Many sign-ins at the same time take about 300 MiB of memory at most. It used to be about 700 MiB, which could be too much for a small host.
- Emails that wait when the service is stopped are sent before it ends, for up to 8 seconds, and each that could not be sent is named in the log. They used to be lost without a word.
- Deleting very many old entries of the audit log no longer holds up everything else with SQLite.
- **Data limits and history**: when a client gets the key that another one had, and uses it at a location for the first time while the main server is stopped, that counts for it also when the clock of the worker is a few seconds behind.

## [0.14.7] - 2026-12-26

### Changed
- All texts of the user interface in the nine other languages were compared with the English ones, and about 200 were corrected. In French and Italian, one word stood for both the sign-in of an owner and the connection or access of a client; in Russian, one for both a disabled client and one that is only disconnected; the hours until the next sign-in had no unit in Japanese.
- The hints next to email addresses say that links and messages go there, too, and not only that they serve for the avatar. *Speed limits not applied* replaces *No speed limits* at a location where they could not be set. The email about a changed address says which of the two gets no more messages. The hint for deleting a group says that owners still see their clients.

### Fixed
- Something that somebody deletes in the moment in which it is used is reported as not found, instead of as an internal error: a location, the group of a client whose configuration is opened, and the own account. A configuration for all locations leaves out one that is deleted meanwhile.
- On a phone, the page of a client is no longer wider than the screen in Russian.
- **Audit log**: an entry about a changed group, resource or location, and about groups from single sign-on, no longer names something as added and removed that somebody deleted in that moment.
- **Data limits and history**: when a client gets the key that another one had at a location without contact, and the main server is started again before the location is back, everything that the key had moved no longer counts for the new client and its owner.
- A new client with the key that a disabled client had before counts for itself from the first moment, instead of after up to a minute.
- When several servers share a database, and a worker goes back to one that it had left, what a client moved that was made again with its key less than a minute before no longer counts twice; within about 10 seconds, it still can.

## [0.14.6] - 2026-12-26

### Changed
- After a new password, the session in which it was set has a new cookie: a copy of the one before is worthless, like the other sessions. An import or a bulk action that runs in another tab stops.
- The restore says that accounts, passwords, second factors, client keys and access are again as in the backup, and the README what to do then.

### Fixed
- **When someone leaves**: a client that was saved or imported for an account in the moment in which that account was deleted could stay enabled. That is refused now, and such clients are disabled when the service starts.
- **Import of users**: when the database fails in the middle, the page shows which accounts were made, their clients work at once and the import is in the audit log.
- **Import of users**: the accounts that are made after somebody deleted one of their groups are not in it, and the page and the audit log say so. The same holds for a new account and for single sign-on.
- A user who saves the profile page no longer puts back a display name that an administrator changed since the page was opened. A change of the email address since then no longer makes the page ask for the password.
- **Audit log**: when two administrators change the groups of an account in the same way, only the entry of the first one names them.
- Saving a location that somebody deletes in that moment says that it does not exist, instead of an internal error.
- **Restore**: the copy of the current data is made again after the confirmation, so that what a server of another host changed while the question waited is in it. When the database was empty before and has data then, the restore stops.
- When the database fails in the middle of an import or a bulk action, the page and the audit log no longer say that the administrator was signed out.
- **Email settings**: when the SMTP server is changed, the password has to be entered again. The saved one is no longer sent to the new server. A server that is set in the environment or the configuration file still gets the saved one unless a password is set there too.
- An audit log retention of more than 100 years counts as 100 years. With some centuries, every entry was deleted.
- The server cannot be given an address that a client has: that client could not reach anything any more.
- The log says when old entries, such as those of the audit log, cannot be deleted.
- A server that has data but no secret key says that the key is missing, and no longer makes a new one, which cannot be the right one, before it stops. So does a worker that joined.
- **Workers**: a worker whose secret key, or its file (`WGSUI_SECRET_KEY_FILE`), is missing or damaged disconnects its clients before it stops, as with a state that it cannot read.
- **Data limits**: a server that starts with its clock far behind, such as a board without a clock of its own, no longer loses how much data was used. Nothing is counted until the clock is set, or for an hour.
- An unexpected error inside the server while a client is saved no longer holds up all later changes to clients until a restart.
- What clients moved no longer counts twice when the connection to a MySQL or PostgreSQL database breaks while the database is still saving it.
- **Alerts**: when several main servers share a database, a worker that reports to one of them is no longer reported as lost by the others, and the alert about settings that it could not apply ends when it reports to another one.
- A server that waits for the database to delete what is old still disables clients that expire. They were disconnected, but stayed enabled and were missing in the audit log. A client that expired, or was not used, is disabled together with writing its audit entry, so that a stop at that moment cannot leave the entry out.
- **Clients**: an expiry date before 1970, such as a year typed as 27, which is the year 0027 to a browser, is refused. The client was saved without an expiry date: look for clients without one that should have one.
- **Audit log** and **Activity**: with SQLite, the search finds names with capital letters such as Ö, É or Д.
- **Distributed mode**: a main server whose clock was wrong when it first started in this mode, such as a board without a clock of its own, can have workers once the clock is right. They refused its certificate. The README, under *Upgrading to 0.14.6*, says how to repair a server that has such a certificate already.
- Without sign-in by password (`WGSUI_LOCAL_LOGIN=false`), an account whose password has to be changed can be used after single sign-on.
- A cache in front of the server gets no cookies with the style sheets and scripts, and keeps none of another version.
- The email about a change of an account by an administrator no longer names the address that the administrator works from.
- **Service log**: email addresses are shortened wherever they come from. Some were in it in full: when a mail server refused an alert, when single sign-on refused somebody, and when somebody asked to reset a password with an address that no account has.
- Nobody is told by email that the access of a client ends soon when it is cut off already, as the account of its owner is disabled.
- **Backups**: the command `backup -` refuses to write to a terminal, as with `docker exec -it … backup - > file`. The terminal changed the bytes, so that the file cannot be restored as it is, and the command said that it worked. **If you make backups this way, make a new one** without `-t`. The README, under *Upgrading to 0.14.6*, says how to repair an old one.
- The README and the compose file say to make `.env` readable by its owner only, also when the image is built from source.
- The messages about a database of a newer version and about a damaged state of a worker say what helps.
- The commands `backup` and `restore` name an empty `WGSUI_SECRET_KEY_FILE` as the reason, not the key in the data directory.
- The file with the first administrator's password (`WGSUI_ADMIN_PASSWORD_FILE`) can be deleted once there is an account, together with its setting.
- **Audit log forwarding**: when the service stops and the log server does not close the connection in time, the service log says how many of the last entries it may not have.
- While the database fails, no page says any more that the group, the owner or a location of a client does not exist, or that the address of the main server is not set. The audit log no longer says that a request to reset a password was for an account that does not exist.

## [0.14.5] - 2026-12-25

### Changed
- **Distributed mode**: which clients may use the main server no longer depends on `WGSUI_CLUSTER_MODE`. A server that runs without `main` on the data of a main server serves only the clients that may use it, and the log, the dashboard and the pages of the other clients say so. The README describes how to go [back to one server](https://github.com/pcmerc/wireguard-simpleUI#distributed-mode).
- **Certificate files**: with `WGSUI_TLS_MODE=file`, a renewed certificate is used without a restart.
- A worker that joined starts without the file of its spent join token.

### Fixed
- The form of a location is refused when somebody else changed the location since it was opened, instead of undoing that change.
- While the database fails, a correct code or passkey is no longer refused as wrong, an address no longer counts as in use, and an email that was not sent is no longer blamed on the email settings: the page says that something went wrong.
- Settings that are saved but cannot be applied: the page says first that they are saved.
- Unlocking an account says when it failed, and a new password that an administrator sets always unlocks the account.
- Messages that a page puts together, such as the names of clients that a change is about, are in the language of the page. The audit log is in English whatever language the administrator uses.
- A scheduled backup that is being written when the service stops ends early, leaves no unfinished file and does not count as failed.
- **Unused clients**: without `WGSUI_CLUSTER_MODE=main`, a day no longer counts for clients that may use the location of a worker.
- **Import of users**: the page says that the clients it creates have no group, whatever groups the users are in.
- Without sign-in by password (`WGSUI_LOCAL_LOGIN=false`), nobody is invited to set a password any more.
- Emails to and from an address with an international domain, such as `bücher.example`, are sent with its ASCII spelling, which every mail server knows.
- Turning two-factor authentication off when it is off already does nothing, instead of recording it again.
- **Preshared keys**: removing the preshared key of a client removes it from the running interface too. With wireguard-tools 1.0.20210914, as in Ubuntu, the server went on to ask for it, and the client could not connect with its new configuration.
- An MTU set back to automatic is used at once, not only when the interface is made again.
- **Restricted clients**: the check that a new connection arrives on the interface by which the host reaches the sender also holds for what arrives through the tunnel from the routed networks of another client.
- **AmneziaWG** (experimental): turning the obfuscation off takes effect at once, and H1 to H4 that are not set are written as 1 to 4, the values of WireGuard, as AmneziaWG refuses a configuration in which they are all 0.
- **Scheduled backups**: a backup directory that does not answer, such as a network share whose server is gone, no longer stops the other regular work: disabling expired and unused clients, emails about them, deleting old entries and synchronising again after a failure. After an hour it counts as a failed backup.
- **Single sign-on**: a new account is created together with its groups. When the database failed in between, it stayed without them, unless they are applied at each sign-in.
- **Several clients at once**: when a client that was selected cannot be read, the page says that the action failed, instead of leaving that client out and saying that it is done.
- A password that is set with a link is in the audit log also when the account cannot be read right after it.
- With MySQL and PostgreSQL, a client is not disabled when it is given more time in the moment in which it expires.
- The email that data is used up is sent later when the database fails in the moment in which it is due.
- With MySQL and PostgreSQL, a server whose connection is lost while it waits to upgrade the database stops with an error, instead of upgrading while another one may.
- The log names settings that have no effect: misspelt environment variables that begin with `WGSUI_`, values that are out of range, and a second YAML document in the configuration file. The log level `warning` means `warn`.
- The README says that `WGSUI_WAN_INTERFACE` and `WGSUI_FIREWALL_BACKEND` count only at the first start.
- Dutch and Chinese translations of some terms.

## [0.14.4] - 2026-12-25

Security and reliability fixes; upgrading is recommended. The database does not change. Read the [upgrade notes](https://github.com/pcmerc/wireguard-simpleUI#upgrading) if you use single sign-on with groups, PostgreSQL 14 or older, a second Docker Compose file, or a network that reaches the server by two interfaces.

### Changed
- **Single sign-on**: a role is applied at each sign-in only when the provider has `role_mappings`, so the role that an administrator chose stays otherwise. A group that a mapping names and that does not exist is created restricted, without access, until an administrator allows it, and the audit log records when a sign-in changes someone's groups.
- **Groups**: giving a group another name needs a recent sign-in, because single sign-on finds groups by their names.
- **Restricted clients** take new connections only on the interface by which the host reaches the sender (nftables `fib`, iptables `rpfilter`), and nothing from outside the VPN with an address of the VPN. When the kernel cannot check the interface, the other rules are applied and the log says so.
- **Restore**: a server counts as stopped only when its process of the same start of the host and the same container is gone; the service removes older records of its host after some minutes. `-key-out` can be run again with the same file after a restore whose end is not known.
- **Names** of accounts, clients and groups are saved without format characters, which are invisible or change the direction of the text.
- Updated the PostgreSQL driver: PostgreSQL 14 and older are no longer supported, and `sslmode=verify-ca` without `sslrootcert` checks the name in the certificate too. The example configuration shows how to verify the certificate of the database.
- `docker-compose.yml` and `docker-compose.worker.yml` have a place for the socket of the userspace implementation, for hosts whose kernel has no WireGuard, and give the service 30 seconds to stop.
- With PostgreSQL, MySQL or a worker, the README names the Docker Compose files in `COMPOSE_FILE`, so that every command uses them. Set it before you upgrade.
- An unknown command, such as a mistyped `restore`, is refused instead of starting the server.

### Security
- **Limits of data**: what a key moved counts for the client that had it, also when the client is deleted and made again, keys are exchanged between clients, a report of a worker arrives late or twice, or its host is set back to a snapshot. Update the workers as well.
- **Single sign-on**: when the provider does not tell the groups of an account, for a moment or because there are too many, the sign-in is refused if its role or groups depend on them, instead of changing them.
- An answer of a single sign-on provider is read up to 4 MiB: one without an end used up the memory.
- **Firewall**: the backend in use stays when none can be found for a moment, instead of being taken for `none`. Clients that something else on the host removes from the interface or adds to it are put right within about 10 seconds, and the clients of an interface that was given another name are disconnected. An interface that something else sets down while the server starts comes up again without clients until its rules are applied.
- **Keys**: files with the server's private key that a killed process left are removed, and the commands that the server runs no longer get its settings in their environment.
- **Audit log**: entries about groups name the members who joined or left and the name that the group had, and entries about new accounts and clients say their groups, owner and settings, such as networks behind a client. Wrong confirmations before new recovery codes are recorded, and so are, within limits, confirmations that are refused because there were too many. Forwarded entries have invisible and control characters escaped.
- The page behind a one-time or invitation link no longer puts the link into the address of another page when the language is changed.
- The time that a sign-in with a password that is too long takes no longer depends on whether the account exists.

### Fixed
- **Backups and keys** are written whole or not at all, also when the disk is full or the process is killed. An interrupted restore never removes a key that the data in the database may still need, and the service names the file with the right key when a power failure brought back earlier data.
- A scheduled backup during which the service was killed, as when the memory is used up, counts as failed and is tried again after an hour, not at each start.
- **Upgrades** of a MySQL or PostgreSQL database are made by one server at a time, and a database of another program is refused.
- With `LOG_LEVEL` set in its environment, the service no longer hangs at the start on a host whose kernel has no WireGuard.
- A session no longer ends because the database cannot be read for a moment, and signing out then says that it failed.
- After the host's clock was ahead for a moment, codes of the authenticator app work again, and old entries are deleted only while the clock runs evenly.
- With a `?`, `#` or `%` in the name of the data directory, SQLite put the database outside of it. It is inside now, and the server says which file to move.
- **Expiry of clients**: a date after the next change to or from daylight saving time is no longer saved an hour later or earlier, each time the form was saved again. The import of clients reads such dates right too.
- The service warns at the start of roles for single sign-on that do not exist, and uses `user` for such a `default_role`, so someone who leaves the group of administrators loses that role.
- The Backup page shows intervals such as 90 minutes right.
- **Distributed mode**: the restore and the start of the service warn when the data has locations and `WGSUI_CLUSTER_MODE=main` is not set, since every client is then served by this server.
- The README says which settings are not in a backup, that renewed certificate files are used after a restart, and what the order of the host's own iptables rules means for clients.
- The form of a client no longer changes its group or owner to none when that one is no longer a choice.
- Addresses and forms with characters that PostgreSQL cannot store are answered with an error about the request.
- The README says what someone who was removed from the single sign-on provider can still do until their account is disabled here.
- **Health check**: it works with certificates from Let's Encrypt and when the server listens on one address only.
- A new account and its groups are saved together, also in an import: when several are created at the same moment on MySQL or MariaDB, none is left without its groups.
- **MariaDB** 11.6 and later: changes of an account that is in use no longer fail with "Record has changed since last read".
- The log names backups that are never removed because others can read them or they belong to another user, as on a share that gives every file the same permissions or owner.
- Lists of clients that are searched for a long text in another script than the Latin one have working links again, and so have the language links on pages that answer a form.
- Pages about groups and accounts, invitation links and the sign-in with a password, passkey, code or provider say that something failed when the database cannot be read, not that something does not exist or is wrong.
- The README says that the web UI needs HTTPS except on `localhost`, and how Docker Compose reads passwords in `.env`.
- The forwarding of the audit log no longer counts as failed when the log server closes a connection that worked.

## [0.14.3] - 2026-12-25

Security and reliability fixes; upgrading is recommended. The database does not change. **A second installation on the same host serves no clients any more**, whatever its interface is called: see the upgrade notes in the README.

### Changed
- **Second installation**: only one installation of wireguard-simpleUI serves clients on a host, unless each has a network of its own, because their firewall rules have the same names: the one that serves clients first. The other one says so on its dashboard and leaves the first one's interface alone. An installation without a configuration, or with something else in its way, does not keep others from serving.
- **Recent sign-in**: giving an account another role or a group, enabling it, adding members to a group and ending sessions ask administrators to confirm their identity, and signing out one's other sessions asks everyone. The audit log says less often that a confirmation was asked for.
- **Clients without an owner**: a client that was cut off because its owner's account is disabled is disabled when it is left without an owner.
- **2FA**: setting up the app starts with a button, no longer by opening a page.
- **Several servers with one database** apply each other's changes within about 10 seconds, all of them, not only those that cut off a client.
- **Restore**: a backup with damaged or missing tables, or without the server's key, is refused before the restore asks or changes anything. A service that starts after an interrupted restore says whether the data was replaced and how to go on, and a restore that loses the connection at the end no longer says that nothing was changed.
- An installation or an upgrade that was interrupted with MySQL or MariaDB goes on at the next start, wherever it stopped. An interrupted installation needs a database of its own for that.
- `docker-compose.yml` no longer replaces the base URL and the trusted proxies of a `config.yaml` with nothing when they are not set in `.env`.
- Updated Alpine to 3.25.1, and two Go modules.

### Security
- **Clients of others**: the form of a client shows the owner that the client has also to operators who may not choose that owner, and saving it no longer takes the client from its owner. A form whose choices cannot be read is not shown.
- **Sign-in**: when very many sign-ins arrive at once, those from different networks take turns, accounts that are signed in go first, and the rest is told to try again. Sign-ins from one IPv6 network are limited together.
- **Lost interface**: a VPN interface that something else on the host set down has no clients until its firewall rules are in force again. The server tries to repair one that was set down, removed or replaced until that is done, also while the database cannot be reached.
- **Limits of data**: what a client moved last before it was switched off, given to somebody else or removed by a worker counts once, also when the database or the worker could not be reached at that moment. It counts for the owner whose device moved it, and for the client alone when that cannot be told, as after hours without contact in which the client got another owner. A clock that is wrong for a few minutes no longer resets the counts.
- **Email**: messages to the addresses that clients of disabled accounts have are limited to ten a day for each account and address, and to 30 for one address. The one that data is used up is sent later when too many emails are waiting, instead of never, if the service is not restarted meanwhile.
- **Server key**: servers that start for the first time at the same moment, with the same database and secret key, use the same keys and in distributed mode the same certificate. A stored public key that does not belong to the private one is corrected.

## [0.14.2] - 2026-12-24

Changes of what groups can reach ask you to confirm your identity. The database does not change.

### Security
- **Access by group**: creating or deleting a group or a resource, and changing what a group's clients can reach or how often they need to sign in, needs a recent sign-in, as the settings do. The same goes for the clients without a group. Names, members and the limits of data and speed can be changed without it.

## [0.14.1] - 2026-12-24

Security and reliability fixes; upgrading is recommended. The database gains a column, created automatically at start; a backup made by 0.14.1 can be restored only by 0.14.1 or later. When several servers share a database, stop all of them before starting the first on the new version.

### Changed
- **Backups** contain what was counted for the limits of data, so a restore no longer starts the counts from zero.
- **Taking over a server**: a preview can be confirmed once. Peers whose address or network a client already has are listed, but no longer stop the others. When the file is uploaded again, no peer is ticked. No routes are made for the networks behind the peers when the file has `Table = off` or another table.
- **Administration from some networks** can no longer be set through a reverse proxy that does not send the client's address, and addresses with a port are read. The log has a warning when the networks are set in the configuration and the proxy does not send it.
- **Second installation**: when two installations on one host use the same interface name, the second one leaves the interface alone and says so on its dashboard.
- **Email**: a client whose owner has the role user or viewer and no email address gets no warnings at its own address any more. Give these accounts an address. When such an account is deleted, its clients lose the addresses it gave them.
- When a user's data is used up, the audit log, the user's page and their profile name the clients that moved the most.
- An upgrade that was interrupted with MySQL or MariaDB goes on at the next start, and a server that upgrades the database logs which others use it.
- The service logs a warning when the file for the backup passphrase is empty.
- Documentation: how to go back to an earlier version, `systemd-run` for backups and restores without Docker, and Prometheus over HTTPS.

### Security
- **Email**: emails about clients go to the address of a client only when its owner may send emails to any address, and those to an address that nobody confirmed are limited and do not contain the client's name.
- **Limits of data**: what a client moved just before its keys, address or location changed, or before it was deleted, is counted. Very large counts reported by a worker no longer stop the limits from being applied, or the counting.
- **Limits of data**: with two servers on one database, no minute is counted twice, and who is given a client is not told by email what it moved before.
- **Lost interface**: an interface that something else on the host replaced or removed is made again also while the database cannot be reached, with the clients that may connect.
- **Networks behind clients**: a network that contains the administrator's address is refused also behind a reverse proxy on the same host, and very large networks are refused for the VPN.
- **Accounts**: whoever has one session of an account can no longer use up the attempts that the owner needs to change the password.
- **Clock**: sessions, one-time links and locks dated in the future, made while the clock was wrong, do not count. Servers that share a database need clocks that agree within five minutes.
- Requests without a session use less memory, and the limit on changes to one's own account also holds for starting to set up 2FA.
- With SQLite, deleted data leaves the write-ahead log within about an hour.
- When the attempts to confirm a change with the password are used up, every page says so, not that the password is wrong.
- Warnings before a client expires or is disabled are sent later when too many emails are waiting, instead of never.

## [0.14.0] - 2026-12-24

Takes over an existing WireGuard server with its clients. The database schema stays as it is, and backups can be exchanged with 0.13.0.

### Added
- **Take over a WireGuard server**: upload its configuration (`wg0.conf`) and this server gets its key, port and networks, and its peers become clients with their addresses, keys and names. The devices go on without a change. A preview shows what will happen, and everything is stored in one step or not at all.
- **Networks behind clients**: administrators can list the networks behind clients in the settings, and the server makes the routes to them, so that the host and other clients reach them. Until now, the host needed routes of its own. A client's page names the networks that have none. A network that would cut the server off from the administrator or its database is refused. Taking over a server adds the networks of its peers.

### Changed
- **Interfaces of other servers**: when the VPN interface's name is already taken by another WireGuard server on the host, that interface is left alone and the dashboard says so. Before, it was used, and its peers were removed.
- **Lost interface**: when something else on the host removes, replaces or sets down the VPN interface, it is made again within about 10 seconds, instead of only after a restart.
- **Leftover interfaces**: when an earlier or second installation of wireguard-simpleUI left another interface with clients on the host, the dashboard says so, and nothing is changed until it is removed. One host can run one installation, unless each has a network of its own.
- **VPN network**: a new network for the VPN that contains the administrator's own address or that of the database is refused.
- **Changed implementation**: after a change between WireGuard and AmneziaWG, the interface of the other one is replaced at the next start.
- **systemd unit**: the service starts after `wg-quick@wg0`, if there is one.

## [0.13.0] - 2026-12-24

Limits how much and how fast clients and users can send and receive, and tells administrators about new versions if they want. Both are off until you turn them on. The database gains five columns and a table, created automatically at start; a backup made by 0.13.0 can be restored only by 0.13.0 or later. When several servers share a database, stop all of them before starting the first on the new version.

### Added
- **Limits of data** per day, week or month, for each client of a group, each user with all their clients together, or a single user or client. When the data is used up, the clients are cut off until the period ends, slowed down to a speed you set, or the user is only told. Users see what is used and get an email before (at 80 % by default) and when all of it is; administrators can let the count begin anew.
- **Limits of speed** for upload and download in the same places, with nftables and iptables, on the main server and on workers.
- The client list can be filtered by those whose data is used up.
- **New versions**: the server can look once a day whether there is a newer release (Settings; off by default), show it to administrators and send an alert. The request to GitHub says nothing about the server, and nothing is installed.

### Changed
- The history of connections cannot be turned off while there is a limit of data, because it counts the data.

## [0.12.0] - 2026-12-24

Ties VPN clients to their owner's account, disables clients that nobody uses, and limits where the server can be administered from. The database gains four columns and a table, created automatically at start. **Clients of accounts that are already disabled stop working with the upgrade**: see the upgrade notes in the README.

### Added
- **Unused clients** can be disabled automatically after 7 to 365 days without a connection (Settings; off by default), with an email to their owners before. Days on which the server or a worker was not watching do not count. The client's page and the Activity page show the days left, and administrators can exempt a client.
- **Administration only from some networks**, such as the VPN (Settings, or `WGSUI_ADMIN_NETWORKS`; off by default). From elsewhere, administrators, and operators if you choose so, only see and unlock their own clients. The settings page refuses networks that would shut you out, and `WGSUI_ADMIN_NETWORKS` is the way back in.
- A client can work **without its owner**, for servers and shared devices: also while the owner's account is disabled, and after it was deleted.
- The user page lists the clients an account owns, and the client list can be filtered by those whose owner is disabled.

### Changed
- **Disabling an account cuts off its VPN clients**, at every location, until the account is enabled again or the client has another owner. Before, only the user was signed out.
- **Deleting an account disables its clients.** They are kept without an owner, as before.
- One-time links to a client end when its owner's account is disabled, and none can be made while it is.
- The audit log names the clients that were cut off, work again or were disabled with an account, and marks sign-ins from outside the networks for administration.

## [0.11.2] - 2026-12-24

Security and reliability fixes; upgrading is recommended. The database schema stays as it is, and backups can be exchanged with 0.11.1. **A server whose metrics token is the sample of `.env.example` no longer starts**, and with SQLite the first start rewrites the database file once, for which it needs free space of about twice its size (see the upgrade notes in the README).

### Changed
- Creating, changing and deleting a **location** needs a recent sign-in, and the audit log names what a change did to it.
- An **operator** who owns a client in a group that is not one of theirs, or in none, can do with it what a user can, and no longer enable it, move it or change its networks and rules.
- Users, viewers and operators can make up to 300 changes and see client configurations up to 300 times an hour, everyone can change their own email address up to five times a day, and a client can have up to 20 one-time links that work. What secures an account has limits of its own.
- The server's networks cannot be changed to ones that overlap a network routed to a client.
- **Restore**: the database of an earlier version is upgraded only after you confirmed, and after it was checked that its data can be saved; one of a later version is refused. A database that cannot be read is no longer taken for one that is not there.
- The sample values for the metrics token and the administrator's password in earlier versions of the documentation are refused as such, and the documented commands for secrets make files that only root can read and the container can use.
- The images of a release are published again without moving `latest`, `X.Y` or `main` when there is a newer one.

### Security
- **Firewall**: when only the rules for IPv6 cannot be applied, those for IPv4 count as the current ones: they are looked for and put back like others when something else on the host removes them.
- **Firewall**: a network that is routed to a client and has the addresses of other clients is cut around them, for WireGuard and for the rules. The client with the network could use the rules of one of those while it was not connected and the rules could not be changed. It is disconnected for a moment when one of those clients comes or goes.
- **Workers**: a report of a worker takes no more memory than its size.
- **Accounts**: passwords for one name are checked one after the other, so the lockout holds for sign-ins at the same moment, and second-factor attempts at sign-in no longer count for the sessions that are signed in.
- **Email**: notices about an account are limited, and those to an address nobody confirmed have neither the display name nor the new address.
- Errors about networks that overlap name only those of clients you can see, and asking whether an email address is in use is limited and recorded.
- **History**: who is given a client also does not see what a second server, or one that restarted, still had of the owner before.
- With SQLite, data that versions before 0.11.1 left in the database file after it was deleted is removed at the first start.
- **Audit log**: names of alert channels and passkeys that look like other details are quoted.
- **Webhooks**: an address of the server itself counts as a private one also in its NAT64 form.

### Fixed
- The rules of about a thousand clients with many networks and rules each can be loaded with iptables: the time limit grows with their number, up to two minutes.
- **Firewall**: while another program holds the lock of iptables, a change waits for it once and not for each chain, and the rules of another backend are not tried to be removed with every change. Those that could not be looked for at the moment of a change of the backend are no longer taken for removed.
- **Workers**: an error message of a worker is shown also when it is long or has several lines.
- A client that is saved while the server's networks change is checked with the new ones.
- The service no longer ends when neither its settings nor the database can be read at start.
- A one-time link is not used up when the configuration is too large for a QR code; the page says so, and so does the client's page.
- **Alerts**: with several servers, one whose problem is over no longer ends the alert of another, and a key that was seen before a restart does not count as new.
- Settings that two servers save at the same time no longer undo each other, and a location is saved together with its groups or not at all.
- **Audit log forwarding**: entries that were left out are counted correctly when the message about them is lost too.
- Totals of traffic cannot overflow.

## [0.11.1] - 2026-12-24

Security and reliability fixes; upgrading is recommended, above all for servers that use the iptables backend. The database schema gains the columns `clients.handed_at`, `alerts.server` and `alerts.host` and an index, added automatically at start; a backup made by 0.11.1 can be restored only by 0.11.1 or later. When several servers share a database, stop all of them before starting the first on the new version. **On a host whose own iptables rules block connections from VPN clients to the server, restricted clients now need a rule there for what they use on it, such as DNS** (see the upgrade notes in the README).

### Changed
- **Unlock** on a user's page needs a recent sign-in.
- A page that updates itself no longer keeps its session active, so an open dashboard is signed out after the idle timeout too.
- An administrator's or operator's exemption of a client from the regular sign-in ends when someone who may not exempt clients gives it another group or owner.
- A settings form that is not up to date is no longer saved: the page shows the current settings, to change again. Each of the page's two forms counts for itself. The time the history is kept can no longer be left empty.
- The **Resources** page says when clients without a group need no sign-in although those of some groups do.
- When several servers share a database, each alert names the server that has the problem.

### Security
- **Firewall**: with iptables, what a restricted client sends to the server itself is now left to the host's own rules after its own ones, as with nftables. It used to be accepted before them.
- **Firewall**: rules that something else on the host replaced, for example with ones it had saved before, are noticed and applied again like missing ones. They used to count as in place while the chains were there.
- **Firewall**: a command that hangs is ended after 30 seconds and counts as failed. On a host without IPv6, a client whose IPv6 networks need rules no longer keeps the others from being connected, and rules for IPv6 that could not be replaced are reported.
- **History**: who is given a client sees neither its last address and handshake nor its traffic from before, and its history begins when its device sends something as theirs. That includes a client that a restored backup gives back to its earlier owner.
- **Accounts**: wrong passwords on the page for changing it count towards the same limit as other confirmations (a new password that is refused does not), and a role that single sign-on changes ends the account's sessions, as a change by an administrator does.
- **Webhooks**: an address of the server itself counts as a private one, also when it is public.
- **Email, webhooks**: what a mail server sends is bounded, and so are the errors that are kept of it.
- **Audit log**: entries of changes name the client's or account's fields with their old and new values, bulk changes name all clients, and values that look like other fields, or are not shown as they are written, are quoted. The other settings are no longer left out when a long list changed.
- With SQLite, data that is deleted, such as keys and the history, is overwritten in the database file.

### Fixed
- Alerts stay open when a server restarts. Servers that share a database each raise and end their own, also while their clocks differ.
- The dashboard no longer waits for a firewall command that takes long.
- **History**: handshakes of a worker whose clock is wrong are shown at the right time.
- **Audit log forwarding**: after a restart, a log server that does not take entries is no longer reported as working again, and entries that had to be left out are reported at once instead of with the next one.
- **History**: saving it no longer takes longer the more connections there are of a client.

## [0.11.0] - 2026-12-24

Keys made on the device, alerts, and a history of connections. The database schema gains the tables `client_connections`, `client_usage`, `client_activity`, `alert_channels`, `alerts` and `alert_messages` and the columns `clients.key_pending` and `one_time_links.kind`, added automatically at start; a backup made by 0.11.0 can be restored only by 0.11.0 or later. **The history is on after the upgrade and kept for 90 days. It holds the addresses clients connect from: tell your users, or change or turn it off on the Settings page.**

### Added
- **Keys made on the device**: a one-time link lets the browser on the device make the key pair, sends only the public half to the server and shows the configuration as a file and QR code. It works for new clients (**Set up on the device**) and existing ones, whose stored private key is then deleted. A client whose device has not made its key yet is marked **Key pending**.
- **Settings**: *Private keys are only made and kept on the devices* stops the server from making keys, also for imported clients.
- **Activity**: when, from which address and at which location each client connected, first connections from a new network, data moved per day and month, and enabled clients that nobody uses. Users see their own clients, operators those of their groups.
- **Alerts**: a message by email, Slack, Microsoft Teams or signed webhook when a location has no contact, settings cannot be applied, a scheduled backup fails, the audit log is not forwarded or accounts are locked, and another one when it is over. Webhooks go only to public addresses unless `WGSUI_ALERTS_ALLOW_PRIVATE_WEBHOOKS` is set.

### Changed
- The buttons for one-time links on a client's page are one form, with a choice to let the device make its own key.
- A one-time link ends when its client gets another owner or group or the account that made it is deleted, and does not work while that account is disabled or may not make links for that client.
- The audit log names every setting that a save changed, with its old and new value; of the mail server's credentials only that they changed. A change that was saved but could not be applied is recorded too.
- Settings that are saved on two pages at the same time no longer undo each other, and the **Email** form is saved as a whole or not at all.
- The service's log no longer contains the tokens of one-time, invitation and reset links.

## [0.10.0] - 2026-12-24

VPN access that needs a regular sign-in. The database schema gains the table `client_unlocks` and the columns `group_policies.sign_in_hours` and `clients.sign_in_exempt`, added automatically at start; a backup made by 0.10.0 can be restored only by 0.10.0 or later. Nothing changes until an administrator turns it on for a group.

### Added
- **Regular sign-in**: on a group's page, choose for how many hours its clients work after their owner signed in; the same can be set for clients without a group. The owner unlocks each device in use on the new **Unlock devices** page, and one that nobody unlocks stays blocked. When the time is up the client is disconnected until its owner unlocks it again, on workers too. The page must be reachable without the VPN.
- Administrators can exempt single clients, such as servers and site-to-site clients. The group's page names the clients without an owner, which nobody could unlock.
- Clients that wait for a sign-in are marked **Locked** in the lists and can be filtered; the dashboard shows your own. The page of a one-time link says where to unlock the device.

### Changed
- Whatever ends a user's other sessions, such as a new password or an administrator's **Sign out everywhere**, also locks their devices.
- A group whose clients need a sign-in is not deleted while they would need none without it, or less often.
- **Expiry**: a client that expires is disconnected within about 10 seconds instead of 30, also while the database does not answer, and on a worker within about a second. A database that stops answering no longer holds up other changes for minutes.

## [0.9.0] - 2026-12-23

Access by group, active sessions, and audit log export and forwarding. The database schema gains the tables `resources`, `group_resources` and `group_policies`, created automatically at start; a backup made by 0.9.0 can be restored only by 0.9.0 or later. Nothing is restricted until an administrator restricts a group.

### Added
- **Access by group**: name servers and networks behind the VPN on the new **Resources** page, and tick on a group's page which of them its clients can reach. The same can be set for clients without a group, which include those that users create themselves. A change applies to all their clients at once, on workers too. A client's own rules narrow what its group allows and never widen it. Each client's page shows what it can reach and why, and the lists mark restricted groups and clients.
- **Active sessions**: **Profile** lists where you are signed in and ends one session or all others; administrators do the same for any account on its user page.
- **Audit log**: filter by topic and date, and export what the filter shows as CSV or JSON. An export needs a recent sign-in and is recorded.
- **Audit log forwarding**: `WGSUI_AUDIT_FORWARD` copies the entries as they are written to a syslog server (`tls://`, `tcp://` or `udp://`) or to `stdout`. The `backup` and `restore` commands forward what they record too.

### Changed
- **Firewall**: rules are checked for every packet a client sends on a connection it opened, instead of only when the connection is opened. Taking access away from a client, or turning client isolation on, now also cuts connections that are already open. Extra connections that a connection tracking helper expects, such as those of FTP, need a rule of their own.
- **Firewall**: with iptables, the rules that restrict clients are in the `mangle` table, before the rules that Docker and others put in the `filter` table. The names of the chains still start with `WGSUI-`.
- **Firewall**: a packet is compared with a few dozen rules to find its client, however many clients there are, and clients with the same allowed destinations share one list, so large setups need far fewer rules.
- **Firewall**: when something else on the host removes the rules, for example a firewall that is loaded again, they are applied again within about 10 seconds instead of 5 minutes, on workers too. If they cannot be applied, the clients they restrict are disconnected until they can.
- **Firewall**: rules of a firewall backend that is no longer used are removed also after a restart or a switch that failed halfway.
- **Firewall**: ICMP errors from a client pass only when they are about one of its own connections, and SCTP associations can no longer be opened towards a restricted client.
- When applying a change fails on the main server, it is tried again after 30 seconds instead of 5 minutes, as on workers.
- The audit log records changes of a group's members, access and resources with what was added and removed.
- A group that restricts its clients is not deleted while they would reach more without it; the page names them.

### Fixed
- After a change of `WGSUI_WG_INTERFACE`, the interface with the old name is removed at the next start, together with its clients. It used to stay up, without the rules that restrict them.
- A client that is not restricted no longer gets the rules of another one because its address is inside a network routed to that client.

## [0.8.1] - 2026-12-22

Security and reliability fixes for passkeys, single sign-on and distributed mode; upgrading is recommended. The `passkeys` table gains a column, added automatically at start; a backup made by 0.8.1 can be restored only by 0.8.1 or later. When several servers share a database, stop all of them before starting the first on the new version (see the upgrade notes in the README).

### Changed
- **Passkeys and host names**: each passkey records the host name it was made for. One made for another name than `WGSUI_BASE_URL` now has is marked on the 2FA page and no longer meets the 2FA rules; its owner signs in with their authenticator app or a recovery code, never with the password alone. Passkeys added under 0.8.0 are taken to be for the host name at the first start of 0.8.1.
- **Require a passkey**: for users who must use their passkey, an authenticator app code no longer confirms a sensitive change either; a password or passkey does. An administrator can require passkeys for administrators only once they have one themselves.
- The user page says that passkeys stay after a password reset or **Unlink SSO**, and that **Reset 2FA** removes them.

### Security
- **Passkeys**: only ES256, EdDSA and RS256 keys of the usual sizes are accepted, when a passkey is added and before each use, and attestation statements are dropped unread. Passwordless sign-ins that were started count apart from the enrolments, second steps and confirmations of signed-in users. A disabled account's passkey gets the same answer as an unknown one.
- **Account changes**: a user's own change of their email address, password, 2FA, passkeys or recovery codes is saved only while the session that asked for it exists, and removing a second factor only while the account has the role whose rules were checked.
- **Single sign-on**: each sign-in started is answered once, and answers are limited per address.
- **Sign-in page**: a link to it can show only the application's own messages.
- **Distributed mode**: while the main server cannot be reached, a worker's clients also expire by the main server's clock at the last contact, so a worker whose own clock was behind does not keep a client connected after its access has expired.

### Fixed
- A bulk action on clients is recorded in the audit log with the clients it changed, not with all that were selected, also when it was stopped or failed. Deleting, enabling or disabling a client is recorded when it was done, also when the interface could not be updated right away, and a delete that failed shows an error.
- An IPv4 network in `WGSUI_TRUSTED_PROXIES` written as IPv6 (`::ffff:10.0.0.0/104`) is the IPv4 network it names, instead of matching nothing, and one shorter than `/96` is refused at start.
- Passkey names in Chinese, Japanese and other scripts are no longer cut short.

## [0.8.0] - 2026-12-22

Passkeys. The database schema gains a `passkeys` table, created automatically at start; a backup made by 0.8.0 can be restored only by 0.8.0 or later.

### Added
- **Passkeys** (WebAuthn): users add passkeys on **Profile → Two-factor authentication**, from a phone or computer unlocked with a fingerprint, face or PIN, a password manager, or a security key. *Sign in with a passkey* signs in without a username or password; a passkey also works as the second step after a password or a single sign-on, and to confirm your identity before a sensitive change. User verification is always required, so a passkey proves both factors. Each user can name, rename and remove up to 20 passkeys.
- **Require a passkey** per role on **Settings → Security**. Users in those roles must add a passkey before doing anything else, and once they have one an authenticator app code no longer signs them in; recovery codes still do.
- Security notices by email when a passkey is added or removed, and audit entries for passkeys added, renamed, removed and refused.

### Changed
- Either a passkey or an authenticator app meets the *Require two-factor authentication* rule. The first one set up shows the recovery codes; the authenticator app can be turned off while a passkey remains, and a user cannot remove the last factor a rule requires.
- An administrator's **Reset 2FA** also removes the user's passkeys, and backups include them.
- Passkeys need `WGSUI_BASE_URL` to be an `https://` address with a host name (or `http://localhost` for testing); without one they are off. A passkey works only on the host name it was added on.

## [0.7.16] - 2026-12-21

### Changed
- **Sessions**: making new 2FA recovery codes, and an administrator's **Unlink SSO**, end the account's other sessions, as the other 2FA changes do, and keep the one used on one's own account.
- **Imports and bulk actions**: a users or clients import, or a bulk action on clients, stops when its sender is signed out or disabled, or their role or groups change, while it runs. What it did until then is kept and recorded in the audit log, and the sender is sent to the sign-in page.

### Security
- **Client quota**: a self-service user's quota is counted in the same transaction that creates the client, so creations sent at the same moment can no longer exceed it.
- **Sign-in**: a sign-in through SSO gets a session only while its identity is still linked to the account, so one that runs while an administrator unlinks it starts none. A sign-out, or a sign-in over an existing session, that cannot end that session now answers with an error instead of seeming to succeed while the session still works, and a failed **Unlink SSO** is reported.
- **Networks**: an IPv4 network written in its IPv4-mapped IPv6 form (`::ffff:10.0.0.0/104`) is stored as the IPv4 network it is (`10.0.0.0/8`), in addresses, routed networks and firewall filters, and one shorter than `/96` is refused, instead of being stored as a network the client configuration cannot use.
- **Distributed mode**: while the main server cannot be reached, a worker counts its clients' expiry also by the time since its last contact on its own clocks, as it counts the offline limit, so a system clock set back or stopped does not keep a client connected after its access has expired. A refusal by the main server, or the time a host was suspended, that the worker could not save is saved when it stops, once the state can be written again.

### Fixed
- The warning about a key file set with `secret_key_file` that group or others can read is logged at start.
- The main server's per-address limits for workers count an IPv4-mapped IPv6 address as the IPv4 address it is, and new tests check how connections are grouped by address and which one makes room for a new connection.

## [0.7.15] - 2026-12-21

Security and reliability fixes for sessions, requests and distributed mode. No configuration or database schema changes. Enabling or turning off 2FA now signs the account out of its other sessions (see the upgrade notes in the README).

### Changed
- **Sessions**: enabling or turning off 2FA ends the account's other sessions, as a password change does, and keeps the one used.

### Security
- **Sessions**: an administrator who resets their own password or 2FA ends their other sessions, and a half-authenticated sign-in started with the old password no longer completes. Sessions now end in the same transaction as the password, 2FA, role or disable change that ends them, and a sign-in that read the account just before 2FA was enabled no longer gets a session without the second factor.
- **Requests**: a change is checked against the sender's session and account once its whole body has arrived, so a request held back while its sender was disabled, demoted or signed out is no longer carried out.
- **Workers**: a resume from suspend noticed while a failed save of the worker state was still to be made is saved with the time suspended, so an unclean reboot right after it still counts the suspend.

### Fixed
- The connection limit tests count every report of the worker that fails, whatever ended it and whenever, against the connections accepted during the longest successful report, so a limiter that closes the worker's connections late or delays accepting them fails them. A report that times out no longer makes them fail with a data race under the race detector, and a new test checks that a full limit never makes accepting a connection wait.

## [0.7.14] - 2026-12-21

Security and reliability fixes for accounts, sign-in and distributed mode. No configuration or database schema changes. Disabling or enabling an account now also revokes its pending invitation and password links (see the upgrade notes in the README).

### Changed
- **User and group forms**: a save refused because someone else changed one of the same fields names those fields, and the form then shows them as they are now and keeps the administrator's other changes, so saving it again writes those. Before, the form had to be reloaded and every change made again.
- **Disabling or enabling an account** revokes its pending invitation and password links, and a link no longer sets the password of a disabled account. After enabling an account, send it a new link.

### Security
- **Password links**: a link is created only for an enabled account that still has the address it is mailed to and a password state that fits the link, in the same locked transaction as address, password and disable changes, so a link requested while the address changes can no longer reach the old address. The self-service reset cooldown is checked in that transaction too, so requests made at the same moment send one email.
- **Sign-in**: a session is created only if the account is still enabled and its password is still the one that was checked, and the second sign-in step only replaces a half-authenticated session that still exists, so a sign-in running while an administrator resets the password, resets 2FA or disables the account gets no session.
- **2FA recovery codes**: new codes are written only while 2FA is on with the secret that was checked, so an administrator's 2FA reset made at the same time is kept.
- **User and group forms**: group and member IDs that a form sends but could not have shown are ignored, so a save no longer holds the database lock for long whatever the form sends.
- **Workers**: an answer from the main server held up across a suspend of the worker's host, and delivered after the worker saved the time suspended, no longer undoes that save.

### Fixed
- The connection limit tests judge each of the worker's reports on its own, by the connections the server accepted until it closed the report's connection, so a limiter that keeps a worker out almost entirely fails them.

## [0.7.13] - 2026-12-21

A license change. No changes to the program, its configuration or the database schema.

### Changed
- **License**: wireguard-simpleUI is now licensed under the GNU General Public License v3.0 or later (`GPL-3.0-or-later`) instead of the MIT License. Releases up to and including 0.7.12 were published under the MIT License, and copies of those releases keep it. The container images now include the license text, in `/usr/share/licenses/wireguard-simpleui/LICENSE`, and name the license in the `org.opencontainers.image.licenses` label.

## [0.7.12] - 2026-12-20

Security and reliability fixes for accounts, groups and distributed mode. No configuration or database schema changes. User and group forms opened before the upgrade must be reloaded (see the upgrade notes in the README).

### Changed
- **User and group forms**: a save writes only the fields the administrator changed, and joins or leaves only the groups or members they checked or unchecked. A change someone else made since the form was opened (another administrator, the account's own user, a sign-in) is kept, and a save is refused only when someone else changed one of the same fields to another value. Before, the user form was refused after any change to the account, and the group form wrote back every membership as it showed them.
- **Workers**: a worker whose saved configuration cannot be applied, such as one saved by an earlier version with laxer checks, disconnects its clients at once, and again at every forced pass, until the main server sends one it can apply. Before, it did so only once past the offline limit.

### Security
- **Last administrator**: the check that keeps an enabled administrator runs in the same locked transaction as every demotion, disable and deletion, also for a sign-in's role sync, so two administrators changing each other at the same moment can no longer leave none.
- **Password links**: setting a password through a link marks the link used and writes the password in one transaction, and only while the link is still valid. Every new password, also one set by an administrator or changed by the user, and every new address revokes the account's pending links in the same transaction, so a link in use can no longer set its password over an administrator's reset.
- **2FA enrolment**: confirming an enrolment enables 2FA only with the secret it started with, together with its recovery codes, so an administrator's 2FA reset made at the same time is not undone. Opening the enrolment page again no longer restarts an enrolment completed in another tab.
- **Workers**: the time a host was suspended is saved, and the offline limit applied, within about a second of the resume instead of at the next 30-second check, so an unclean reboot right after a resume no longer loses it.

## [0.7.11] - 2026-12-20

Security and reliability fixes for accounts, single sign-on and distributed mode. No database schema changes. A single sign-on allowlist entry that does not compare safely now stops the server at start, and user forms opened before the upgrade must be reloaded (see the upgrade notes in the README).

### Changed
- **User form**: saving another user's account goes through only if the account, its groups included, is still as the form showed it. Otherwise the form says so and must be reloaded. A form opened before the upgrade is refused the same way.
- **Single sign-on allowlists**: `allowed_emails` and `allowed_domains` entries are normalized like the addresses they are compared with. An entry that lower-casing would turn into another address or domain is refused at start.

### Security
- **Account changes**: a user's own changes write only what they change. Saving the profile, changing the password or setting it through a link no longer writes back the rest of the account as it was when the request started, so an administrator's change made meanwhile (disabling the account, a new role, a password reset, the address or its confirmation) is kept. A password change goes through only from the password that was checked, and an address change only from the address the user saw.
- **Single sign-on**: linking an identity to an account by its email address, and the role and group sync of a sign-in, check the account again when they write. A sign-in during which an administrator disabled the account, changed its role or withdrew its address is refused and changes nothing, and the account is read again before the session starts. An identity is no longer linked to an account that is being deleted. An email address from the provider must be a single plain address.
- **Email addresses**: the two spellings of an internationalized domain (`bücher.example` and `xn--bcher-kva.example`) are one mailbox. An address is unique across both, account lookups and the single sign-on allowlist match either, and an address is kept as stored when a form gives it in the other spelling.
- **Workers**: a worker whose stored configuration cannot be applied removes clients put on its interface after it was cut, also while it tries to join with a new token, not only the first time. The time without contact is also saved once it passes 3.5 minutes, while a slow answer is still on its way, so the time a host was suspended is saved right away; an unclean reboot loses at most about 4 minutes of an offline period.

### Fixed
- A sign-in refused because its email address does not compare safely is logged with the address as the provider sent it.

## [0.7.10] - 2026-12-19

Security and reliability fixes for email addresses, single sign-on, mandatory 2FA, settings, MySQL and distributed mode. No database schema changes. MySQL and MariaDB connections must now use a strict SQL mode, and some addresses, sign-ins and settings that were accepted before are refused (see the upgrade notes in the README).

### Changed
- **Strict MySQL and MariaDB connections**: each connection adds `STRICT_ALL_TABLES` to the server's SQL mode, so a value too long for its column is refused instead of cut. A DSN that sets `sql_mode` itself must include `STRICT_ALL_TABLES` or `STRICT_TRANS_TABLES`; otherwise the server does not start and says why.
- **One identity per provider and account**: a single sign-on identity is no longer linked by its email address to an account that already has an identity from the same provider. To move an account to a new identity, an administrator unlinks the old one first. Existing links are kept.
- **Settings lists**: the server addresses, DNS servers and allowed IPs, also those of a location, hold at most 64 entries each, and all settings together at most 32 KiB. Existing settings keep working; a longer list is refused when the settings are saved.

### Security
- **Email addresses**: addresses are lower-cased and their domain is checked as an internationalized domain name, then compared exactly, in forms, imports and single sign-on. An address with a character that lower-cases to an ASCII letter, a domain that is not in its normal form, invalid UTF-8 or a control character is refused, so the single sign-on allowlist and account links always see the address that was checked. Checks whether an address is a user's own, for confirmation, notifications and one-time link emails, compare it exactly instead of ignoring case.
- **One account per email address**: two accounts can no longer get the same address, also when they are created or changed at the same time or by single sign-on. Accounts that already share one keep it.
- **Single sign-on**: a subject with surrounding white space or control characters is refused. A disabled account is refused before it is linked or changed. A display name from the provider is cut to fit and cleaned of control characters, so the account is still created. Two first sign-ins of the same person at once create one account.
- **Mandatory 2FA fails closed**: when the settings cannot be read, every role must use 2FA, and 2FA cannot be turned off.
- **Workers**: a worker moved to another location with a new token removes the clients put on its interface before each attempt to join, not only before the first. An answer to a request that reads the same as a refusal on the worker's clock no longer undoes the refusal. While the main server answers slowly, the offline time is no longer saved at every poll; it is saved once the main server has not answered for 2 minutes.
- The SMTP username is limited to 256 bytes.

### Fixed
- On MySQL, MariaDB and PostgreSQL, saving and deleting clients and users, changing group and location assignments, joins and restores are tried again when the database aborts them as a deadlock or a serialization failure, up to 6 times with a growing, randomized wait, instead of failing. Some of these were tried 3 times before, others not at all.

## [0.7.9] - 2026-12-19

Security and reliability fixes for distributed mode, single sign-on and trusted proxies. No configuration or database changes.

### Security
- **Workers**: an answer of the main server counts as contact from when the worker sent its request, not from when the answer arrived, so an answer delayed on the way, also while the host was suspended, no longer extends the offline limit. An answer to a request sent before the main server refused the worker no longer undoes the refusal. A new configuration is saved together with its contact, so a restart right after it does not count the time before it. A worker that cannot join removes the clients put on its interface while it keeps trying, not only those there at its first attempt. A worker that could not read the host's boot ID tries again later instead of doing without it until it restarts.
- **Single sign-on**: a sign-in whose provider returns a subject longer than 255 bytes or an email address longer than 254 bytes is refused, so every account fits PostgreSQL and MySQL and a backup made on SQLite restores onto them.

### Fixed
- A warning at start names each trusted proxy whose interface this host does not have by that name, such as one with a stray character or an interface number: such an entry trusts nobody.

## [0.7.8] - 2026-12-19

Security and reliability fixes for distributed mode, trusted proxies, restores and the audit log. No database changes. A trusted proxy given with an interface must now be an IPv6 link-local address.

### Changed
- **Trusted proxies with an interface**: only a single IPv6 link-local address may be given with an interface, such as `fe80::1%eth0`. Any other address or range with one is now refused at start, instead of being trusted on every interface or never matching.

### Security
- **Workers**: a worker whose saved last contact with the main server cannot be dated, because its clock is behind it, serves no clients until the main server answers, whatever its clock says. Time the host spends suspended while a worker runs now counts toward the offline limit, also after a restart. A worker that has not joined or has not received its configuration yet removes any clients an earlier server left on its interface, and a stopping worker removes all of them. A warning at start says when the host's boot clock cannot be read.
- **Client addresses**: an address forwarded with an interface is never taken for a trusted proxy, also when it is an IPv4-mapped address.

### Fixed
- Stopping the server gives the summary of sign-ins left out of the audit log at least a second after it waited for an earlier summary, also when that wait used up its time.
- A backup holding text that PostgreSQL or MySQL refuse, such as audit entries recorded on SQLite up to 0.7.6, is restored with that text made valid instead of failing.
- Sign-in and password reset names are trimmed again after they are cut to length, so on MySQL and MariaDB such a name counts toward the rate limit of the account it names.

## [0.7.7] - 2026-12-19

Security and reliability fixes for distributed mode, one-time links, trusted proxies and the audit log. No database changes. Workers now disconnect their clients when they stop, and a link-local trusted proxy must be given with its interface.

### Changed
- **Workers disconnect their clients when they stop** and serve them again when they start. Their interface and firewall rules stay in place. A stopped worker cannot enforce the offline limit, or a removal made on the main server meanwhile, so it no longer leaves its clients connected. A worker that is killed keeps serving them until it starts again; the systemd unit and the compose files restart it.
- **Link-local trusted proxies** are given with their interface, such as `fe80::1%eth0`, and trusted only on that interface. A link-local range, or a link-local address without an interface, no longer trusts any sender, and a warning at start says so.

### Security
- **Workers**: the time spent without the main server is counted on the host's boot clock, which also runs while the worker is stopped or killed, so no restart within the same boot shortens the offline limit, however short the runs. Across a reboot, the time saved still counts. A starting worker asks for its configuration at once instead of waiting for a change, and serves no clients when it cannot save its state. A worker reads each answer of the main server before it updates its state, and at most 4 KiB of an error answer, so a slow answer no longer holds up saving the offline time.
- **One-time links**: new keys and a new preshared key revoke the client's one-time links in the same transaction. A revocation that fails is shown as an error instead of being reported and recorded as done, and one that collides with a concurrent change is tried again. When the email with a link cannot be queued, only that link is revoked.
- **Audit log text**: names, addresses and other text in audit entries and sessions are stored as valid UTF-8 without NUL characters and cut to their column's length, so such entries are also recorded on PostgreSQL and MySQL. Long sign-in names are cut without splitting a character.

### Fixed
- An audit entry again gets up to 30 seconds of its own after a request that ran up to its deadline. Only the shutdown's deadline ends it sooner.
- Stopping the server no longer waits past its deadline for the summary of sign-ins left out of the audit log while the database does not answer.
- On MySQL and MariaDB, the hourly purge of used and expired one-time links no longer locks every link, and creating, using and revoking links, changing a client's keys and deleting a client are tried again after a deadlock instead of failing.

## [0.7.6] - 2026-12-19

Security and reliability fixes for one-time links, the audit log and distributed mode. No configuration or database changes.

### Security
- **One-time links are always recorded**: creating, emailing and using a one-time link is recorded in the audit log in the same step as the link change, and refused when it cannot be recorded. A link whose use is refused keeps working.
- **Client addresses**: IPv6 zones are dropped from client addresses, also from those a trusted proxy forwards, so an address always fits the audit log.
- **Workers**: the time spent without the main server is saved 30 seconds ahead, and a worker that is stopped waits up to 5 seconds for it to be saved, so short restarts, also after a crash or kill, do not extend the offline limit. Each restart without contact can bring the limit forward by up to 30 seconds.
- **Joining**: join attempts with a join token not used yet are limited per token instead of per address, so others at a new worker's address cannot keep it from joining.

### Fixed
- Audit log entries are written within the caller's deadline, so stopping the server is not held up by a database that does not answer. The summary of sign-ins left out of the log still gets a second of its own when that deadline has passed.
- While the database fails, the worker API keeps the worker keys it read last and tries to read them again every five seconds.

## [0.7.5] - 2026-12-19

Security and reliability fixes for distributed mode, secret downloads, client changes, sign-in records and backups. No configuration or database changes.

### Security
- **Worker API connections**: a burst of connections to the worker API could stop the main server in distributed mode. When the connections without a known worker key are at their limit, the one closed to make room is now chosen at random among all of them, more likely from an address that holds more, so a flood of connections, from many addresses or from a worker's own, makes it much harder to keep a worker out. These connections are no longer answered general `OPTIONS` requests.
- **Secret downloads are always recorded**: viewing or downloading a client's configuration or QR code, and downloading a backup, is recorded in the audit log even when the browser closes the connection early, and is refused when it cannot be recorded.
- **Client changes**: deleting a client and creating a one-time link for it check in the same step that the client is still in the group and with the owner it was read with. When a client was moved meanwhile, enabling, disabling and deleting it check the user's access to it again and go ahead if they still have it.
- **Sign-in records**: sign-ins refused by the rate limit are counted in the entry that says how many sign-ins were left out of the audit log, per account, instead of being written one by one, so they take the same work whether the account exists or not. That entry is no longer lost when the server stops while a request is still open, or while the entry of the last minute is being written.
- **Workers**: the time spent without the main server is also saved when the worker starts and stops, and every 30 seconds, so short restarts do not extend the offline limit either.
- **Backup directories**: a scheduled backup with several names counts by its newest name, and is pruned under all its names, also those that do not count as backups.

### Fixed
- While the database fails, the worker API reads the known worker keys again at most every five seconds instead of at every request.
- At shutdown, the record of the running server is removed and the last audit entries are written even when stopping the web server took its whole time.

## [0.7.4] - 2026-12-19

Security and reliability fixes for client changes, sign-in records, backups, distributed mode and firewall changes. No configuration or database changes.

### Security
- **Client forms opened before a change**: the client edit form now carries a version of the client as it was shown, including its locations. Saving it is refused with a message when the client was changed in any way since, also by a change made in the same moment, so an older form can never undo a newer restriction. Enabling, disabling and changing keys check in the same step that the client is still in the group and with the owner it was read with.
- **Sign-ins are recorded whatever the browser does**: a sign-in, a single sign-on and any other change is carried out to the end even when the browser closes its side of the connection early, so a failed sign-in always counts towards the lockout and reaches the audit log.
- **Sign-in records for existing accounts**: sign-ins refused by the rate limit and single sign-ons refused for an existing account now use that account's own allowance. The entry that says how many failed sign-ins were left out of the audit log names every account, over several entries if needed, and is also written when the server stops.
- **Worker API connections**: a connection without a known worker key serves one request and is then closed, and is closed after ten seconds if no known key arrived. A new connection over the limit of its address replaces one of that address's, and over the total limit one of the address with the most, chosen at random and among those that sent nothing yet first. A host that shares a worker's address can no longer keep it out. Requests with a known worker key have their own limit, and refusals for too many requests close the connection.
- **Firewall changes that fail halfway**: when applying the firewall fails, only the rules the old and the new configuration have in common count as in force until it succeeds, so a filtered client is never connected without its rules, also when one address family took the change and the other did not.
- **Workers**: a new configuration is saved again until it is written, and the time spent without the main server is saved too, so neither a restart nor a clock set back before it brings back removed clients or extends the offline limit.
- **Backup directories**: a scheduled backup with another hard link counts again, so it is pruned as usual and not written again at every check; a file counts only if it was last written after the time in its name, and one with another link must also begin like a backup. Files left out are named in a warning.

### Fixed
- Reading the WireGuard peers fails instead of leaving out peers after a very long line.
- A worker's status report no longer holds up the statistics of other locations while the database is slow.
- A worker logs that its health endpoint listens only once it does.
- A first record that keeps failing at start (a read-only database, for example) is logged as an error after two minutes.

## [0.7.3] - 2026-12-19

Security and reliability fixes for WireGuard configuration changes, distributed mode, client changes, sign-in records and backups. No configuration or database changes.

### Security
- **WireGuard changes fail closed**: when the WireGuard configuration cannot be applied (for example, its listen port is in use), the clients that had to go, or whose addresses changed, are now removed anyway, so no client stays connected without its firewall rules. They are removed before the rules change, on the main server and on workers.
- **Client changes are no longer undone by requests that started before them**: changing a client's keys or preshared key writes only the keys, and saving a client's form is refused with a message when the client changed after the form's data was read. Registering the server's own public key as a client key is refused.
- **Client locations**: the client form has an explicit *All locations* option. Ticking every location now narrows the client to them, so saving a form unchanged never opens a client to locations added later. A worker's configuration is read from one consistent snapshot of clients, groups and narrowing.
- **Worker API**: when the connections of unknown workers are at their limit, the oldest connection of the address with the most is closed, so a flood from some addresses no longer keeps others out. Known workers are no longer held up by their address's request limit. The API speaks HTTP/1.1 only. A status report that arrives while its worker is being replaced is refused.
- **Workers**: the offline limit is no longer reset by a restart, and a refusal by the main server is saved again later if saving it failed.
- **Sign-in and password reset records**: password reset requests are now recorded within the same limits as failed sign-ins. Failed sign-ins against an existing account have their own allowance (10 a minute per account, 60 in all), so others cannot crowd them out, and the entry that says how many were left out is written when the minute ends and names the accounts.
- **Restores**: a server that starts during a long restore now waits for it, also past the database's lock wait timeout, before it reads the database.
- **Backup directories**: scheduled backup names have a random part, so nobody can take them ahead, and files with another hard link no longer count as backups.

### Fixed
- Backups read only the newest audit log entries that fit the backup limits, instead of all of them.
- A worker whose health endpoint cannot listen keeps running without it.
- Changing a client's keys or preshared key while the client is deleted shows "not found" instead of an error.

## [0.7.2] - 2026-12-18

Security and reliability fixes for distributed mode, locations, sign-in records and backup and restore. No configuration or database changes.

### Security
- **Location and group changes on MySQL and PostgreSQL** now run one at a time. Changes made at the same moment (two location deletions, a group deletion while a client is saved in that group, narrowing a client while its location is deleted) could leave a client with more locations than either change allowed. A client is now saved together with its locations, and a group or location deleted meanwhile is refused with a message. Two workers can no longer join with the same key at the same moment.
- **Worker API connections**: connections whose worker is not known yet are limited to 1024 in all and 32 per address, and the oldest is closed to make room, so new connections are never held up; each location's worker has 8 connections of its own. Requests are limited to 1200 a minute per address before the worker is looked up, a refused worker's connection is closed, and a status report from a worker that was replaced is refused.
- **Workers fail closed** in more cases: when the WireGuard interface cannot be brought up, the clients that must go are still removed; a worker that cannot read or save its state at start, or joins with a new token, serves no clients until it has its configuration; the offline limit is counted on a clock that does not jump with the system time, and a last contact recorded in the future counts as none; a worker removes its clients also from an interface it does not manage. A configuration that keeps failing is retried on a timer instead of in a tight loop.
- **Sign-in failure records**: failed and refused sign-ins that need no account are written to the audit log at most 3 times a minute per address and action, and 30 times a minute in all. The rest are logged, and one audit entry says how many were left out.
- **Backups never fail because of the audit log**: when the data is over the backup limits, the oldest audit log entries are left out until it fits. The Backup page's audit entry, the `backup` command, the restore safety copy and scheduled backups (with a warning) say how many.
- **Restore and running services**: a service now records that it runs before it reads the database, and the record stays until it stops. A restore refuses on any such record, however old, unless `-force` is given; a record of a process of the same host that no longer runs does not count. The restore checks again as it replaces the data, so a service that starts meanwhile stops it. The check also runs when the data directory lock was taken.
- **Backup directories**: only regular files of the service's user that nobody else may read or write count as backups, so files others put in a shared directory neither delay scheduled backups nor make old ones be removed.
- **Reading backup files**: array elements now count against the row limit before decoding.

### Fixed
- `restore -key-out` removes the file it wrote also when the restore stops before installing the key.
- The client form no longer offers every location as ticked when the client's locations cannot be read; it leaves them out, so saving keeps them.
- A client's locations are no longer saved in a second step after the client.

## [0.7.1] - 2026-12-18

Fixes for distributed mode and for backup and restore. No configuration or database changes. `restore` has three new flags.

### Security
- **Deleting a location or a group** could give clients more locations than they had. A client narrowed to one location got all of its group's locations once that location was deleted, and the clients of a deleted group got the locations of clients without a group. A location is now refused deletion while clients are narrowed to it alone. Deleting a group narrows its clients to the locations they already had, and is refused while they had none. The page names the clients to change first.
- **Join tokens and restores**: backups no longer hold unused join tokens, and a restore voids any it finds, so a token created before a backup no longer works after the restore.
- **Restore and running services**: each server now records in the database, every minute, that it runs (its host name and process ID; never in backups) and removes the record when it stops. A restore refuses while a server recorded that in the last 3 minutes, also on another host, which covers MySQL and PostgreSQL shared by several servers. `-force` restores anyway when a running server cannot be ruled out.
- **Workers fail closed**: a worker checks a configuration before taking it, and keeps the last good one when it cannot apply the new one. When it must stop serving and its configuration cannot be applied, it still disconnects its clients. A worker that joins again serves no clients until it has the configuration of its new token. The offline limit now counts from the last configuration received, not from any answer of the main server.
- **Worker keys**: a worker key can serve only one location; a join with a key that another location uses is refused.
- **Worker API limits**: configuration and status requests are limited to 60 a minute per worker, and the cluster port accepts at most 1024 connections, 64 per address. Joins are limited per IPv6 /64, as the web UI's limits are.
- **Status reports** are checked further: endpoints with a zone or port 0 are dropped, handshake times in the future are capped, traffic totals cannot overflow, and invisible formatting characters are removed from a worker's error message.
- **Reading backup files** is bounded more tightly: files up to 320 MiB, contents up to 256 MiB once decompressed, 2 million rows and 16 million values, with the nesting checked before decoding, and Argon2id parameters up to 8 passes, 512 MiB and 16 lanes. The version recorded in a backup is checked before it is shown.

### Fixed
- **Database errors on the main server** no longer make its workers disconnect their clients; the worker retries instead.
- **Scheduled backups** no longer stop when a backup in the directory is dated in the future (a wrong clock). Such files are neither counted nor removed, and a warning names them.
- **Shared backup directories**: the service no longer removes group and other access from a backup directory it did not create. It logs a warning once instead; the backups themselves stay readable by their owner only.
- **`restore -key-out`** refuses an existing file before anything changes, and removes the file it wrote when the restore fails.

### Changed
- **Restore safety copy**: the copy of the current data is made before the confirmation, encrypted with the configured backup passphrase (else the backup's), and the restore refuses when it cannot be made, for example because the current secret key does not decrypt the data. `-no-safety-copy` replaces the data without it.
- **Restore and workers**: the restore says how many workers had joined when the backup was made. `-rejoin-workers` makes every worker join again with a new token.
- `backup`, the Backup page and scheduled backups refuse to write a backup that a restore would refuse as too large, and suggest a shorter audit log retention.

## [0.7.0] - 2026-12-18

Distributed mode. The database gains three tables (migration 4): every existing group, and the clients without a group, are assigned to the main server, so a standalone server works as before. Distributed mode stays off until `WGSUI_CLUSTER_MODE` is set.

### Added
- **Distributed mode**: a main server (`WGSUI_CLUSTER_MODE=main`) manages WireGuard servers in other locations, its workers (`WGSUI_CLUSTER_MODE=worker`). Users, groups, clients and settings stay on the main server; each worker receives only its location's settings and, for each client it serves, the public key, tunnel addresses, firewall filter, expiry and a preshared key derived for that location. Each location is an independent exit with its own server key and endpoint. See the README section "Distributed mode".
- **Locations page** for administrators: add, edit and delete locations, assign them to groups ("Clients without a group" included), and see whether each worker is online, up to date and which version it runs. A new location serves nobody until it is assigned. New permission `locations:manage`, held only by administrators.
- **The main server is a location**: existing clients keep working when distributed mode is turned on, and it can be turned off to keep the main server for management only. Its location page also sets how long workers keep serving without the main server (24 hours by default, 1 to 720).
- **Join tokens**: a worker joins its location with a one-time token from the location's page. It needs a recent sign-in, is shown once, expires after 24 hours and is never written to the audit log; the main server stores only a hash. A new token replaces a location's worker once it is used.
- **Worker protocol**: workers connect out to the main server over HTTPS with mutual TLS 1.3 on its own port (`WGSUI_CLUSTER_LISTEN`, default `:5001`), each side pinned to the other's key. Changes reach the workers within a second. A worker keeps the last configuration encrypted on disk, keeps serving it while the main server is down, and disconnects its clients after the offline limit or as soon as its location is deleted.
- **Per-location client configurations**: a client keeps one key pair and the same tunnel address everywhere, and gets one configuration and QR code per location it may use, on its page and through one-time links, or all of them in a ZIP file. A client can be narrowed to fewer locations than its group's.
- Traffic statistics, the dashboard and the metrics add up across locations; a worker's statistics count only for the clients its location serves.
- `docker-compose.worker.yml` runs a worker, with the join token as a Docker secret. A worker has no database or web UI, answers health checks on `127.0.0.1` at the port of `WGSUI_LISTEN`, and refuses the `backup` and `restore` commands.
- New settings `WGSUI_CLUSTER_MODE`, `WGSUI_CLUSTER_LISTEN`, `WGSUI_CLUSTER_ADDRESS`, `WGSUI_CLUSTER_MAIN` and `WGSUI_CLUSTER_JOIN_TOKEN(_FILE)`, and the `cluster:` block in the YAML file.

### Changed
- Backups include the locations, their assignments and the main server's cluster identity, so a restored main server keeps its workers. Backups made by 0.6.0 restore with every group assigned to the main server.
- `secrets/` is in `.gitignore`.

## [0.6.0] - 2026-12-18

Encrypted backup and restore. No database changes; the new backup settings are optional, and scheduled backups stay off until a passphrase is set.

### Added
- **Backup and restore**: a backup is one file holding the whole database and the secret key, so it restores on a new server, also one with another database (SQLite, MySQL or PostgreSQL). It is gzip-compressed JSON encrypted with AES-256-GCM under a key derived from a passphrase (12 to 1024 characters) with Argon2id; the header is authenticated and every size and parameter is bounded before a file is read. Sessions, one-time links and invitation or reset tokens are never included.
- **Scheduled backups**: with `WGSUI_BACKUP_PASSPHRASE(_FILE)` set, the service writes a backup every day to `backups/` in the data directory (mode 0700, files 0600) and keeps the newest 7. `WGSUI_BACKUP_DIR`, `WGSUI_BACKUP_KEEP` and `WGSUI_BACKUP_INTERVAL` change that. Failures are logged and audited, and retried hourly.
- **Backup page** for administrators: download a backup with a passphrase typed twice and their password or authentication code (a recent sign-in for SSO-only accounts), at most 5 an hour; and see the scheduled backups and their last error. New permission `backup:download`, held only by administrators.
- **`wireguard-simpleui backup FILE`** writes a backup while the service runs, without creating or upgrading the database, and refuses a key that does not decrypt the data.
- **`wireguard-simpleui restore FILE`** replaces all data in one transaction and installs the backup's key. It refuses while the service runs, asks for confirmation, saves the current data and key first, and never overwrites a key set with `WGSUI_SECRET_KEY(_FILE)` (`-key-out` writes the backup's key elsewhere instead). Everyone has to sign in again afterwards.

### Changed
- The service locks its data directory while it runs; a second instance on the same directory refuses to start.
- CI runs the core tests against MySQL and PostgreSQL too.

## [0.5.1] - 2026-12-15

A layout fix for the audit log. No configuration or database changes.

### Fixed
- **Audit log readability**: the Action and IP columns were squeezed to about one character wide, so actions and addresses wrapped letter by letter. Times, actions and addresses now stay on one line, and only the target and details wrap.

### Changed
- The audit log uses the full window width. On screens narrower than 1100px each entry is shown as a stacked block (action and time, then actor, target, details and IP) instead of hiding the details and IP columns.

## [0.5.0] - 2026-12-15

Bulk creation of clients. No configuration or database changes.

### Added
- **Client import**: administrators can create up to 500 clients at once on *Clients → Import clients*, by uploading or pasting a CSV file with the columns `name` (required), `owner`, `email`, `group`, `notes` and `expires`. A client needs no owner and no account: without one, administrators and the group's operators manage it. Keys are always generated on the server and network settings use the server defaults; key and address columns are refused. Every row is checked before anything is created (unknown owners or groups, names already in use or repeated, invalid email addresses, past or malformed dates), and the clients are applied to the interface once. Optionally, each client is emailed a one-time link to its configuration, within the daily limit for emailed links. Importing needs a recent sign-in, and every created client and emailed link is audited.
- New permission `clients:import`, held only by administrators.

### Changed
- The user and client imports share their CSV reading, header checks and group matching.

## [0.4.4] - 2026-12-12

A first-start fix for hosts with IPv6 turned off. No configuration or database changes.

### Fixed
- **First start without IPv6**: on a host with IPv6 turned off (`ipv6.disable=1` or `net.ipv6.conf.all.disable_ipv6=1`), the default IPv6 server address kept the WireGuard interface from coming up until the addresses were edited in Settings. The first start now leaves out the IPv6 server address and DNS server there, and logs a warning. Clients keep their `::/0` route, so their IPv6 traffic still goes into the tunnel instead of around it. Saved settings are never changed.

## [0.4.3] - 2026-12-12

Standalone Linux binaries for running without Docker. No configuration or database changes.

### Added
- **Standalone binaries**: each release now attaches `wireguard-simpleui_X.Y.Z_linux_amd64.tar.gz` and `..._linux_arm64.tar.gz`, built with the same pinned Go toolchain as the images, plus `SHA256SUMS`. The archives are reproducible and carry signed build provenance (`gh attestation verify <file> --repo pcmerc/wireguard-simpleUI`).
- **Hardened systemd unit** (`deploy/systemd/`, also in the archives): runs as root with only `CAP_NET_ADMIN`, `CAP_NET_RAW` and `CAP_NET_BIND_SERVICE`, a read-only filesystem except the data directory, private `/tmp` and `/run` (systemd's and D-Bus's control sockets are out of reach), protected kernel settings and modules, and a system call filter. `systemd-analyze security` rates it 2.1. A tmpfiles snippet creates the iptables lock that the service shares with the host. CI fails if the unit's exposure rises above 3.0.

### Changed
- README: *Installing without Docker* now covers downloading and verifying a release, installing the unit, enabling IP forwarding and configuring the service. It replaces the earlier minimal unit, which did not set the data directory.

## [0.4.2] - 2026-12-12

A layout fix for the sign-in pages. No configuration or database changes.

### Changed
- **Sign-in page**: the logo, the name and the "Sign in" heading are centered on the login page, and the logo and name on the error page shown to signed-out visitors (invalid links, pages not found).

## [0.4.1] - 2026-12-11

Fixes for the CSV user import from 0.4.0. No configuration or database changes.

### Security
- **Import group names**: a name in the `groups` column could match a different group whose name differs only in case (possible on SQLite and PostgreSQL), putting the user in a group the administrator didn't name. An exact name now wins; a name that differs in case must match exactly one group, and is otherwise refused.

### Fixed
- **Import results**: a row that failed because someone took its username or address during the import was shown as created, with a link to a user that doesn't exist.
- **Large imports with clients**: the clients are now applied to the interface and firewall once at the end of the import instead of after each client, so large imports finish well within the request timeout. One-time links are emailed after that.

## [0.4.0] - 2026-12-11

Adds a CSV import for users. No configuration or database changes.

### Added
- **Import users from CSV** (*Users → Import users*, administrators only): upload or paste up to 500 users with `username`, and optionally `email`, `display_name`, `role`, `groups` and `client` columns. Comma and semicolon separated files from spreadsheets are accepted.
  - Users either get an emailed invitation to choose their password, or sign in with single sign-on. The file never contains passwords.
  - Optionally creates one client per user, owned by that user, and emails each user a one-time link to its configuration.
  - Every row is checked before anything is created; if any row has a problem, the errors are listed by line and nothing is imported.
  - Administrators can't be imported. Importing needs a recent sign-in, and each created user, invitation, client and emailed link is recorded in the audit log. Emailed links count toward the existing daily limit for client links.

## [0.3.6] - 2026-12-11

A bug fix for the WireGuard settings. No configuration or database changes.

### Fixed
- **WireGuard settings lists**: saving *Server addresses*, *Allowed IPs* or *DNS servers* with a space after a comma (as the page shows them, e.g. `1.1.1.1, 2606:4700:4700::1111`) kept the space. DNS servers after the first were refused as invalid, and the form shown with the error gained another space after each comma on every save. Entries are now trimmed.

## [0.3.5] - 2026-12-11

Extends the Google domain check from 0.3.4. No configuration or database changes.

### Security
- **Google as a generic OIDC provider**: the `hd` (Google Workspace domain) check for `allowed_domains` now also applies to a provider of `type: oidc` whose `issuer_url` is `https://accounts.google.com`, not only to `type: google`. Before, such a setup let in a personal Google account that used an address at an allowed domain.

### Upgrade notes
- If you configured Google as `type: oidc`, people who sign in with a personal Google account through an allowed domain are now refused. Add their addresses to `allowed_emails`.

## [0.3.4] - 2026-12-11

Security hardening from a follow-up audit, and Go 1.27.5. No database changes. If you use Google sign-in with `allowed_domains`, read the upgrade note.

### Security
- **Google sign-in**: `allowed_domains` now also requires the account's Google Workspace domain (the `hd` claim) to be in the list. Before, a personal Google account that used an address at an allowed domain, verified by Google, was let in. When a single domain is allowed, the sign-in page also asks Google for accounts of that domain. Other OIDC providers are unchanged.
- **HTTP to HTTPS redirect**: with an `https://` `base_url`, the redirect from port 80 goes to the host in `base_url`, not to the host the request named.
- **Metrics**: `/metrics` refuses every request if the configured token is empty, instead of relying on the configuration check alone.
- **Go 1.27.5**: builds and images use Go 1.27.5, which fixes GO-2026-7038 in the standard library's `encoding/json`. The app's code doesn't reach the affected function, but the binary contained it.

### Upgrade notes
- People who sign in with a personal Google account (not Google Workspace) through an allowed domain are now refused. Add their addresses to `allowed_emails`.
- Building from source needs Go 1.27.5 or later.

## [0.3.3] - 2026-12-11

A security fix for an open redirect. No configuration or database changes; all users should upgrade.

### Security
- **Open redirect**: the `next` parameter, used after signing in, changing the language or confirming your identity, accepted a path with a backslash after the first character. `http.Redirect` could clean it into a path that starts with a backslash, which browsers follow to another site. A link on the server's own address, including the language switch that needs no sign-in, could therefore send people to an attacker's page. `next` now refuses backslashes and control characters anywhere in the value.

## [0.3.2] - 2026-12-11

A small security fix. No configuration or database changes.

### Security
- **One-time links in the UI** are no longer built from the request's `Host` header when `base_url` isn't set. The page shows the link's path, and the browser completes it with the address it is using. With `base_url` set, nothing changes.

## [0.3.1] - 2026-12-11

Security hardening from a follow-up audit. No configuration or database changes.

### Security
- **Recent sign-in needs real proof.** Sensitive actions now count only a password, an authenticator code, or an OIDC sign-in the provider was asked to repeat. A new session from an ordinary SSO sign-in no longer counts, since the provider may complete it silently. GitHub, which can't be made to re-authenticate, is offered on *Confirm it's you* only to accounts without a password or 2FA.
- **Enrolling 2FA** needs a recent sign-in, so a stolen session can't add its own authenticator and then pass identity confirmations with it.
- **Account changes**: creating any user, and changing or confirming another user's email address, now need a recent sign-in (previously only changes involving administrators did).
- **Release images** are published only from commits that passed CI on `main`. Pushing a `v*` tag by hand no longer publishes images, and a manual run of the release workflow builds `main` only.

### Upgrade notes
- After upgrading, users are asked to confirm their identity the first time they take a sensitive action in a session that started before the upgrade.

## [0.3.0] - 2026-12-11

Adds a read-only view of the single sign-on providers to the settings and a Docker example for setting up SSO. No configuration or database changes.

### Added
- **Settings → Single sign-on** shows the configured sign-in providers read-only: type, issuer, redirect URI, how new users are created and who is allowed in. Client secrets and individual allowlisted email addresses are never shown. Providers stay defined in the configuration file only, so an administrator session taken over by an attacker can't add a way to sign in.

### Documentation
- A complete example for setting up single sign-on with Docker: `docker-compose.yml` and `.env.example` include commented lines for mounting `config.yaml` and passing the client secret as a Docker secret.

## [0.2.3] - 2026-12-11

Documentation release. No code, configuration or database changes; the images are rebuilt from the same code as 0.2.2.

### Documentation
- README, `.env.example` and `docker-compose.yml` explain that a floating tag such as `latest` must be refreshed with `docker compose pull`, that `WGSUI_IMAGE` needs the full `ghcr.io/...` name, and how to check which image is running.

## [0.2.2] - 2026-12-11

Bug-fix release. No configuration or database changes.

### Fixed
- Docker: no more "could not enable IP forwarding … read-only file system" warnings at startup. Forwarding sysctls that are already enabled (as `docker-compose.yml` does with `sysctls`) are no longer rewritten; a warning now appears only when forwarding is actually off and can't be turned on.

## [0.2.1] - 2026-12-11

Maintenance release with updated base images and build tooling. No configuration or database changes.

### Changed
- The container runtime image is now based on Alpine 3.25 (was 3.22), which brings current packages and a longer security support window.
- The GitHub Actions used for CI and releases were updated to their current major versions, still pinned to commit SHAs.

## [0.2.0] - 2026-12-11

Security hardening from the audit, plus automated releases. Read the upgrade notes before upgrading.

### Security
- **Filtered clients and the server itself**: per-client filters now also apply to traffic addressed to the VPN server (the web UI, SSH and other host services), not only to forwarded traffic. DNS to a server tunnel address that the client uses as its resolver stays allowed.
- **Recent sign-in for sensitive actions** (step-up authentication). These actions now need a sign-in or identity confirmation within the last 10 minutes:
  - creating or changing administrator accounts;
  - resetting a user's password or 2FA, sending account links, unlinking SSO, and deleting users;
  - saving settings.

  Otherwise a *Confirm it's you* page asks for the password, an authenticator code, or a fresh SSO sign-in. OIDC providers are asked to authenticate the user again (`prompt=login`, `max_age=0`), and the token's `auth_time` is checked.
- **SSO-only accounts** can set a first local password, change their email address or save email settings only after a recent sign-in. A stolen session can no longer add a lasting password.
- **Rate limits**:
  - Second-factor and re-authentication attempts are limited to 10 per hour per account.
  - Per-address limits treat an IPv6 /64 as one client.
  - Rate limiters no longer forget a key before its limit has fully refilled.
  - A broad `trusted_proxies` range is warned about at startup, and `.env.example` no longer trusts all Docker networks.
- **Files at rest**: the service runs with umask `077`. At startup it removes group and other access from the data directory, the master key and the SQLite files (including `-wal`/`-shm`).
- **Container**: `docker-compose.yml` no longer grants `SYS_MODULE` or mounts `/lib/modules`; load the WireGuard module on the host if your kernel needs it.
- **Supply chain**:
  - GitHub Actions are pinned to commit SHAs, base images to digests, and govulncheck to a version.
  - AmneziaWG sources are checked against pinned commits.
  - Dependabot keeps all of these current.

### Changed
- Releases are automated: when CI passes on `main` and `CHANGELOG.md` names a version that has no tag yet, the release workflow tags the tested commit, creates the GitHub release from the changelog section and publishes the images.
- Gravatar is off by default for new installations (it sends hashes of email addresses to gravatar.com). Existing installations keep their setting.

### Upgrade notes
- Filtered clients that need a service on the VPN server (other than DNS on its tunnel address) need a rule for it, e.g. `10.8.0.1 tcp 443`.
- If you start from `docker-compose.yml` on a kernel without built-in WireGuard (before 5.6), run `modprobe wireguard` on the host, or the userspace implementation is used.
- If you relied on `WGSUI_TRUSTED_PROXIES=172.16.0.0/12` from `.env.example`, replace it with your proxy's address (see `.env.example`).

## [0.1.3] - 2026-12-11

This is a security release. All users of 0.1.0 to 0.1.2 should upgrade.

### Security
- **Client configurations**: the server endpoint and DNS settings are now validated strictly (hostname or IP address with an optional port; no IPv6 zones or control characters). The configuration renderer also refuses any value that could add lines to a client's `.conf` file. Before this, crafted settings could inject `wg-quick` directives into the configurations users download.
- **Single sign-on linking**: an SSO identity is linked to an existing local account only if an administrator confirmed that account's email address. Addresses users enter on their profile page are unconfirmed and never used for linking. Email addresses must now be unique across accounts. The account's address is notified when an SSO identity is linked.
- **Firewall fails closed**:
  - Firewall rules are applied before WireGuard peers. If the rules cannot be applied, clients whose rules are not already active are disconnected instead of being left unrestricted.
  - Switching firewall backends removes the previous backend's rules only after the new one was applied.
  - Per-client filtering and client isolation are refused with the `none` backend (or when `auto` finds no backend), instead of being silently ignored.
  - An `ip6tables` failure is no longer ignored when any client uses IPv6.
- **Client link emails**: users with the *user* role can email a one-time link only to their own confirmed address. One-time link emails are also capped at 50 per user and 500 in total per day.

### Changed
- The user form has an *Email address confirmed* checkbox, which administrators use to allow SSO linking by email.
- Rate limiters no longer forget a key before its limit has fully refilled.

### Upgrade notes
- A database migration adds an `email_verified` column. Addresses of accounts nobody has signed in to yet are marked confirmed; all others are not. Back up the data directory (or database) first.
- If users who already sign in locally should link SSO by email, an administrator must tick *Email address confirmed* on their user page.
- If you use firewall backend `none` together with client isolation or per-client filtering, choose `auto`, `nftables` or `iptables`: otherwise the affected clients are disconnected after the upgrade.
- If two accounts share an email address, give one of them a different address. Accounts are not changed automatically.
- Users with the *user* role who emailed links to other addresses can no longer do so. An operator or administrator can send these links, or the user can copy a one-time link.

## [0.1.2] - 2026-12-11

### Added
- **Email (SMTP) support**, configured on the Settings page or with `smtp:` / `WGSUI_SMTP_*`. Fields set in the config file or environment are locked in the UI.
  - **User invitations**: new users choose their own password through a single-use link; administrators can also resend an invitation or send a reset link.
  - **Self-service password reset** ("Forgot password?"), which can be turned off in Settings.
  - **Client one-time links by email**. The configuration itself is never emailed.
  - **Security notices** for password, 2FA and email address changes and for account lockouts.
  - **Expiry warnings** a configurable number of days before a client expires.
- Translations of the new texts in all 10 languages.

### Security
- SMTP requires STARTTLS or implicit TLS with certificate verification; plaintext is allowed only to localhost. The SMTP password is encrypted at rest.
- Invitation and reset tokens are single-use, stored hashed and expire. Links are built only from `base_url`.
- The reset form does not reveal whether an account exists (same response and timing), and it is rate-limited per IP and per identifier.
- Changing the email settings or your own email address requires re-authentication. The previous address is notified of an address change.

### Upgrade notes
- A database migration adds two tables (account tokens and sent notifications); it runs automatically on start. Back up the data directory (or database) first.
- Email stays off until an SMTP server is configured. Emails with links also need `WGSUI_BASE_URL`.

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

[Unreleased]: https://github.com/pcmerc/wireguard-simpleUI/compare/v0.1.2...HEAD
[0.1.2]: https://github.com/pcmerc/wireguard-simpleUI/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/pcmerc/wireguard-simpleUI/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/pcmerc/wireguard-simpleUI/releases/tag/v0.1.0

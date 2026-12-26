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
- Passwords are hashed with **Argon2id** (t=3, 64 MiB, p=2). At most four are
  hashed at the same time, and at most 32 sign-ins and 32 requests of accounts
  that are signed in wait for that, and the memory of each is freed before the
  next, so a flood of sign-ins cannot exhaust memory: it takes about 300 MiB.
  Those that are signed in go first, and sign-ins from different networks (an
  IPv4 /24, an IPv6 /48) take turns. When too many wait, the last one of the
  network that sent the most is refused with an error that says to try again
  (`503`); it is not counted as a wrong password. A flood from more than about
  30 networks at once still keeps many sign-ins from getting a turn: limit
  requests to `/login` at the reverse proxy if you expect one.
- Policy: at least 12 characters from three character classes, or a passphrase
  of 20+ characters; at least 6 different ones. Common passwords and passwords
  containing the username (of 3 characters or more) are rejected.
- Second-factor attempts at sign-in are limited per account (10 per hour), so
  guesses cannot be spread over addresses. Attempts of sessions that are signed
  in, to confirm an identity or change the password, count apart: 10 per hour
  for each session and 30 for all of an account. So neither someone who knows
  only the password nor someone who has one of the sessions can use up what
  the owner needs to change the password. These and all other numbers per hour
  or day refill steadily, so up to twice as many can fit into the first one,
  and they start again with the service.
  Per-address limits treat an IPv6 /64 as one client. Sign-ins from an IPv6
  /48 are limited together too, to ten times as many as from one address: where
  a provider gives its customers less than a /48 each, one of them can use up
  what others of the same /48 have.
- Failed logins are rate-limited per IP and per username, and accounts lock
  with exponential backoff (1 minute up to 1 hour). The passwords for one
  name are checked one after the other, so guesses sent at the same moment do
  not get past the lockout. Of several servers with one database each does
  this, and counts for its limits, on its own. Login errors are generic, and
  unknown usernames take as long as known ones, also with a password that is
  too long to be one (no user enumeration).
- A session ends when it runs out, is ended or its account is disabled, not
  because the database cannot be read for a moment: the page then says so, and
  shows and changes nothing.
- **TOTP 2FA** (RFC 6238) with replay protection: each time step is accepted
  at most once. Ten single-use recovery codes are stored as keyed HMACs.
  Administrators can make 2FA mandatory per role (admins by default). When
  the settings cannot be read, 2FA is mandatory for every role, and it
  cannot be turned off.
- Turning off the authenticator app, removing a passkey or regenerating
  recovery codes requires re-authentication, and adding a passkey or an
  authenticator app a recent one.
  New recovery codes are saved only while 2FA is on with the secret the
  request was checked against, so they never undo a disable, an
  administrator's 2FA reset or a new enrolment made meanwhile.
  An enrolment is enabled only with the secret it started with, together
  with its recovery codes: an administrator's 2FA reset, or another
  enrolment, made while the code was checked is not undone. Opening the
  enrolment page starts nothing; that takes its button.
- **Passkeys** (WebAuthn, through go-webauthn) are a second factor, and on
  their own a sign-in that proves both factors:
  - User verification is required at every registration and use, and an
    assertion without the UV flag is refused. Passkeys are discoverable
    (resident) credentials; no attestation is requested, and one sent
    anyway is dropped unread.
  - Keys are ES256, EdDSA or RS256 (RSA of 2048 to 4096 bits with the
    usual exponent). A key is checked when it is added and again before
    each use, so checking a signature always takes a small, bounded time.
  - The relying party ID is the host name of `WGSUI_BASE_URL`, and the only
    accepted origin is that URL's scheme, host and port. Passkeys are off
    unless it is an `https://` URL with a host name (or
    `http://localhost`); cross-origin (framed) ceremonies are refused.
    Each passkey is stored with the relying party ID it was made for. One
    made for another host name, which no browser offers here, does not
    count as a factor: it meets no rule, and the last factor that works
    here cannot be removed under a rule because of it.
  - Each challenge is 32 random bytes, kept in memory on the server only,
    bound to the session that asked for it (for a passwordless sign-in, to
    the CSRF cookie), used once and valid for 5 minutes. At most 10000 of
    signed-in users and 20000 of passwordless sign-ins are pending at a
    time, counted apart, so sign-ins that anyone can start never push out
    a user's enrolment, second step or confirmation.
  - A credential is stored with its public key and signature counter and
    belongs to one account; it is found by a hash of its ID. A passwordless
    sign-in must name the account the credential belongs to (user handle),
    and the account must be enabled; a disabled account's passkey gets the
    same answer as an unknown one. A counter that does not advance (other
    than an authenticator that always reports 0), or the library's clone
    warning, refuses the sign-in, so a copied key is not accepted. The
    counter is checked and stored in the same transaction that creates the
    session, so the same assertion cannot be used twice.
  - Passwordless sign-in is limited per address, like a password sign-in;
    the second step and confirmations are limited per session and per
    account, like the other second-factor attempts. A refused passkey is
    recorded in the audit log but does not count towards the account
    lockout, and the lockout does not block a passkey sign-in: it slows
    password guessing, which a passkey does not involve, and someone who
    only knows a credential ID cannot lock its account. A user has at most
    20 passkeys.
  - Administrators can require a passkey per role. Such users must add one
    before doing anything else, and once they have one an authenticator
    app code no longer signs them in or confirms their identity; recovery
    codes still sign them in. A user cannot remove the last factor a rule
    requires, counted in the same transaction as the removal, which is
    refused when the account's role changed or the session ended
    meanwhile. An administrator without a passkey cannot require one for
    administrators, which could shut them all out. When the settings cannot be read, a passkey
    is required of every role, as 2FA is.
- **SSO** uses the authorization code flow with PKCE (S256), `state` and
  `nonce`, verified ID tokens, and requires a verified email. Users must match
  an allowlist (emails, domains, GitHub organizations or mapped groups). A
  subject longer than 255 bytes or an email address longer than 254 bytes
  is refused, so every account fits each supported database, and so is a
  subject with surrounding white space or control characters, and an email
  address that is not a single plain address (such as `a@b@corp.example`).
  Allowlist entries are normalized like the addresses they are compared
  with, and an entry that does not compare safely stops the server at
  start. A disabled account is refused before it is linked or changed, also
  when an administrator disables it, changes its role or withdraws its
  address while the sign-in runs: the link by email address and the role
  and group sync check the account again when they write, and change
  nothing then. The account is read again before the session starts, and
  the session is created only if it is still enabled then, the check and
  the write in one step; an identity cannot be linked to an account that
  is being deleted. When the provider does not tell the groups of an account
  whose role or groups depend on them, or says that there are more than it
  tells, the sign-in is refused: nothing is given or taken away on a guess.
  Only the last administrator is let in then, unchanged. A group that a mapping names and that does
  not exist, such as one that was renamed, is created without access for its
  clients, and each change of an account's groups by a sign-in is in the
  audit log. Each sign-in started is answered once, whatever the
  browser does with its cookie, and answers are limited per address, as an
  answer makes the server ask the provider for tokens.
- An SSO identity is linked to an existing local account only if an
  administrator confirmed that account's email address; addresses users enter
  themselves never link. An account has at most one identity per provider:
  a new identity is never linked by email to an account that already has
  one from the same provider, so an address the provider gives to someone
  else later does not give them the account. The account is notified when
  an identity is linked.
- Email addresses are trimmed and lower-cased, and their domain is checked
  as an internationalized domain name that must already be in its normal
  form; then they are compared exactly. An address with a character that
  lower-cases to an ASCII letter, invalid UTF-8 or a control character is
  refused, in forms, imports and SSO alike, so the allowlist, account links
  and the checks whether an address is a user's own all see the same
  address. The two spellings of an internationalized domain (U-labels and
  A-labels, `bücher.example` and `xn--bcher-kva.example`) are one mailbox,
  for the allowlist and account lookups alike. Email addresses are unique
  across accounts, in either spelling: the check and the write run alone,
  also when accounts are created or changed at the same time or by SSO.
- A user's own changes write only what they change: a profile save, a
  password change and a password set through a link do not write back the
  rest of the account as it was when the request started, so an
  administrator's change made meanwhile (disabling, a new role, a password
  reset, the name, the address or its confirmation) is kept. A password
  change goes through only from the password it checked, and an address
  change only from the address the user saw. The profile, user and group
  forms send the fields as they showed them, and a save writes only what was
  changed there; groups and members join or leave one at a time. A change
  someone else made since the form was opened (another administrator, the
  account's own user, a sign-in's role or group sync) is kept, and nobody
  can hold off an administrator's change by changing another field. In the
  user and group forms, a field both changed, to different values, refuses
  the save: the page names those fields and shows their current values, with
  the administrator's other changes kept, to check and save again. In the
  profile, the name and the language that the user enters count, and an
  address that was changed meanwhile is refused. Groups and members that are not
  there, or not in the form, change nothing, and they are checked against
  one reading each, so a long list of them costs no more than the form.

### Sessions
- 256-bit random session tokens. Only their SHA-256 hash is stored, so a
  database leak does not leak sessions.
- Cookies are `HttpOnly`, `SameSite=Lax`, and `Secure` with the `__Host-`
  prefix when served over HTTPS.
- Idle (30 min) and absolute (12 h) timeouts. The requests of a page that
  updates itself are not use. The session ID is rotated at
  login, after 2FA and when the user sets a new password.
- Every new password (a change, an administrator's reset, also of their
  own account, or a link), every 2FA change (enabling, turning off, adding
  or removing a passkey, new recovery codes, an administrator's reset), a role change, also by single sign-on, a disable and
  unlinking the account's SSO identities end the account's sessions in the
  same transaction as the change. The session of the account's own user
  making the change stays; all others end. After a new password it has a new
  ID, so a copy of its cookie is worthless too; after the other changes, and
  when you end your other sessions, such a copy works until you sign out. A sign-out whose session cannot
  be ended answers with an error, and so does a sign-in over a session
  that cannot be ended: neither seems to succeed while the old session
  still works.
- A session is created only for an account that is enabled and, after a
  password, still has the password that was checked; the check and the
  write are one step, so a sign-in that runs while the account is disabled
  or its password reset starts no session. A session without the second
  step is created only while the account's 2FA is off, so a sign-in that
  read the account just before 2FA was enabled gets none. After 2FA the
  pending session is replaced in the same step, and only if it still
  exists, so one ended meanwhile (by a password reset, for example) does
  not become a full session. A session, a one-time link or a lock dated more
  than five minutes in the future, made while the clock was wrong, does not
  count and is removed, so servers that share a database need clocks that
  agree. A user's own change of their email address,
  password, second factors or recovery codes is saved only while the
  session that asked for it exists. A sign-in through SSO gets a session only
  while its identity is still linked to the account, checked in the same
  step. One that has not come back from the provider yet when an administrator
  unlinks it is a new one, which can link the account again.
- The body of a request that changes something is read in full before its
  session is checked (up to 1 MiB, and up to 64 KiB without a session, so that
  nobody can fill the memory from outside), so the change is made with the account and session
  as they are once it has arrived: a request held back while its sender
  was disabled, demoted or signed out is not carried out. A request that
  writes many times (a users or clients import, a bulk action on clients)
  checks its sender again before each write and stops when the session
  has ended or the account was disabled or changed role or groups; what it
  did until then is recorded. A bulk action is recorded with the clients it
  changed, not those that were selected.
- **Step-up authentication**: creating users, changes to administrator
  accounts, whatever gives another account more (a role, a group, enabling
  it), changing or confirming another user's email address, password
  and 2FA resets, unlocking an account, account links, SSO unlinking, user deletion, audit log
  exports, settings, changes of locations and changes of what groups can
  reach, what they are called (single sign-on finds them by their names) or
  who is in them (except taking someone out)
  need proof of identity within the last 10 minutes. So do enrolling a
  second factor, ending sessions (one's own others, or those of another
  account), and, for SSO-only accounts, setting a first password or changing
  their email address. Not among them are clients: an administrator's open
  session can create one that reaches everything and take its configuration
  along, so keep sessions short and sign out on shared devices. The audit log
  says once for each page and session that a confirmation was asked for, up to ten
  in 10 minutes, and likewise that one was refused because there had been too
  many. How many more there were follows later, at the latest when the server
  stops, and the service's log has each of them. Proof is a password, an authenticator code (not
  for a user who must use their passkey), a
  passkey (also a passwordless sign-in with one), or an OIDC
  sign-in that the provider was asked to repeat (`prompt=login`, `max_age=0`;
  `auth_time` is checked). An ordinary SSO sign-in doesn't count, because the
  provider may complete it silently. GitHub can't be made to re-authenticate,
  so it counts only for accounts that have neither a password nor 2FA.

### Authorization
- Every route checks a permission from a fixed role matrix, and every client
  object is checked against the subject's scope (groups and ownership). List
  queries are scoped in SQL.
- Objects outside the subject's scope return 404, not 403.
- Form fields the role may not change (state, group, owner, network,
  firewall rules) are ignored server-side, not just hidden in the UI.
- An operator who owns a client in a group that is not one of theirs, or in
  none, has the rights of a user for it, so owning it does not let them undo what others
  decided, such as its rules or that it is disabled. Errors about networks
  that overlap name only those of clients the sender may see.
- Users, viewers and operators can make up to 300 changes an hour and see
  client configurations 300 times an hour, and a client can have up to 20
  one-time links that work, so nobody can keep the server busy or fill the
  audit log. What secures an account, such as changing the password, removing
  a passkey or ending sessions, counts apart, up to 100 an hour for each
  session: whoever has a session of an account cannot use up what its owner
  needs.
- What a client can reach is decided on the server from its own group and
  rules. When both restrict it, it gets the intersection, so a role that may
  edit a client's rules cannot widen what an administrator set for the
  group. Resources and the access of groups can be changed only by
  administrators with a recent sign-in, and every change is recorded with the
  access before and after. A single client can still be moved to another
  group, which gives it no more than that group has, or be let work without a
  sign-in, without confirming an identity first. A restricted group is not
  deleted while its clients would reach more without it, and a page that
  cannot read a restriction shows the client as restricted.
- **Regular sign-in**: a client that needs one is a peer of the interface
  only while it is unlocked. Only its owner unlocks it, with proof of
  identity from the last 10 minutes and from a session that still exists;
  administrators cannot, and for everyone else the client does not exist
  (404). The unlock is written in the same locked step that checks the
  session, the account, the owner, the group and the key, so one sent while
  the sessions are ended, the account is disabled or the client changes
  hands unlocks nothing. Everything that ends a user's other sessions
  removes their unlocks in the same transaction. An unlock dated in the
  future, made while the clock was wrong, does not count and is removed.
  Backups contain no unlocks. Workers are sent the end of each unlock and
  enforce it without the main server; the main server does without the
  database, also while one that hangs holds up everything else. Neither
  does while the service is stopped: the interface then stays as it was. The
  main server needs the database once after a restart: until it can be
  reached, clients whose time ended meanwhile stay connected. Only
  administrators exempt a client or change the hours, and the audit log
  records both. An exemption ends when anyone else gives the client another
  group or owner.
- **Accounts and their clients**: a client is a peer of the interface only
  while its owner's account is enabled, on the main server and on workers.
  This is worked out from the account each time the peers are, so no state
  of the client has to be kept in step, and it is checked every 10 seconds
  for changes made by a command or another server. A client that is cut off
  cannot be handed out through a one-time link, and deleting an account
  disables its clients in the same transaction. So does taking a client that
  is cut off from its owner without giving it another one: whoever saves it
  has to enable it. The form shows the owner that a client has also to those who may not
  choose that owner, and a form whose choices cannot be read is not shown, as
  saving it would take away what is missing. Only administrators exempt a
  client; the exemption ends when anyone else gives it another group or
  owner, and the audit log records which clients were cut off.
- **Administration from some networks only**: an administrator (and, if set, an
  operator) whose request comes from elsewhere has the rights of a viewer
  without groups for that request: they see their own clients and unlock
  them, but cannot see a configuration, or create or change a client. So a stolen password and second factor do not lead into the VPN and
  from there to administration. The role is worked out from the address of
  each request, and again during imports and bulk actions. When the settings
  cannot be read, nobody has more than that. Networks set with
  `WGSUI_ADMIN_NETWORKS` cannot be changed in the UI. The limit is as good as
  the address: it relies on `WGSUI_TRUSTED_PROXIES`, and does not help against
  someone who already is in one of the networks. A request through a trusted
  proxy whose `X-Forwarded-For` names an address that cannot be read counts as
  one from elsewhere, and the limit cannot be set through a proxy that does not
  send the header.
- **Unused clients** can be disabled automatically. Only days count on which
  every location the client may use reported its connections, so a server or
  worker that was off makes no client look unused. The client is disabled in
  a step that checks that it was not used, enabled or given away meanwhile.
- **Limits of data and speed** are set by administrators only; a client's own
  limits stay when anyone else changes the client. A client whose data, or
  its owner's, is used up is left out of the interface like one whose owner is
  disabled, on workers too. What all clients of an owner moved is shown only
  to the owner and to administrators, and who gets a client is not shown what
  it moved before, in emails neither; the count itself goes on, so that giving a
  client away and back does not lift its limit, and neither do new keys,
  another address or a change of location: the last reading of a peer that is
  removed is counted, for its owner also when the client was deleted. What a key
  moved counts for the client that had it until the server or worker that
  serves it has the change, also when the client is deleted and made again
  with the same key at once. When a
  client changes hands, what it moved since the last count is its last owner's
  if it was connected before that, and counts for the client alone when that
  cannot be told: when it was not counted for longer than a minute, as while the
  server was off or a worker had no contact. Who gives
  a client to a user adds what it moves to that user's limit, so the audit log
  and the user's page name the clients that moved the most. The limits share out a connection; they
  are no protection against floods. The counts lag by about a minute and come
  from the workers in distributed mode, so a worker that lies can use up the
  data of the clients it serves, but not make a count too large for the
  database, which would keep the limits from being applied. A clock that jumps
  by more than 10 minutes is waited out for 5 before anything is counted, so
  that the counts survive a wrong date. A clock that is behind when the server
  starts, as on a board without a clock of its own, is given an hour to pass
  the time of what was saved last, and so is one that is right when the server
  was stopped while its clock was ahead; one that is ahead at the start is
  taken as right.
  While the server waits for the date, and up to a
  minute after, a limit that
  is used up may not hold, and what a client that is made meanwhile moved by
  then does not count. The counts are in
  backups. When speed limits cannot be applied, the
  clients stay connected without them and the server reports it, unlike the
  rules that restrict clients, which fail closed.
- A client whose group does not exist counts as one without a group.
- Users see and end only their own sessions; administrators see those of any
  account. Sessions are named by a public ID, never by their token.
- A self-service user's client quota is counted in the same transaction
  that creates the client, so creations sent at the same moment cannot
  exceed it or use up the address pool.
- A request never undoes a change made while it ran: key and preshared key
  changes write only the keys, and the client form carries a version of the
  client and its locations as shown, so saving it is refused when the client
  changed in any way since the form was opened. The check and the write are
  one step, also when changes come at the same moment. Enabling, disabling,
  deleting, key changes and one-time links check in the same step that the
  client is still in the group and with the owner it was read with; when it
  moved, enabling, disabling and deleting check the user's access to it
  again.
- The last active administrator cannot be removed, disabled or demoted,
  also not by two administrators demoting, disabling or deleting each other
  at the same moment, or by a sign-in's role sync: the count runs in the
  same locked transaction as the change.

### Request protection
- **CSRF**: double-submit token (`SameSite=Strict` cookie plus form field or
  header), verified in constant time, together with Go's `CrossOriginProtection`
  (Fetch Metadata / Origin checks). Login is also protected. The token of a
  page also names the account that the page was shown to: what is sent from it
  after somebody else signed in with the same browser is refused.
- **Content Security Policy** without `unsafe-inline` or `unsafe-eval`
  (`default-src 'none'`), plus `X-Frame-Options: DENY`,
  `frame-ancestors 'none'`, `nosniff`, `Referrer-Policy: no-referrer`, COOP/CORP,
  HSTS over HTTPS, and `Cache-Control: no-store` on dynamic pages.
- Output is escaped by Go's `html/template`. Redirect targets are restricted
  to local paths, with no backslashes or control characters anywhere (no open
  redirects). Messages named in a link are shown only when they are the
  application's own, so a link cannot put words on a page.
- `X-Forwarded-For` is honoured only from configured trusted proxies. IPv6
  zones are dropped from client addresses, direct or forwarded. A
  link-local address names a host only with its interface, so a link-local
  proxy is trusted only when given with one (`fe80::1%eth0`), and a
  link-local range, or a link-local address forwarded without an interface,
  trusts nobody. An entry of the header that is no address, with or without a
  port, ends the reading: what comes before it is what the client may have
  written. An IPv4 network written as IPv6 (`::ffff:10.0.0.0/104`) is
  the IPv4 network, and one shorter than `/96` is refused. No other entry may have an interface, and a forwarded
  address with one is never a trusted proxy. A warning at start names an
  entry whose interface the host does not have by that name, which trusts
  nobody.

### Secrets at rest
- WireGuard private keys, preshared keys and TOTP secrets are encrypted with
  **AES-256-GCM** using keys derived (HKDF) from a master key. Each ciphertext
  is bound to its record (associated data), so values cannot be swapped
  between rows.
- A connection to MySQL or PostgreSQL carries password hashes, names and
  addresses. Over a network, have it check the database's certificate:
  `sslmode=verify-full` or `tls=true`. With `sslmode=require`, whoever is in
  between can read and change everything.
- The master key comes from `WGSUI_SECRET_KEY(_FILE)` or a generated
  `secret.key` (mode 0600) in the data directory. Keep it out of database
  dumps and volume snapshots if you can (use the `_FILE` option with a Docker
  secret). The application's own backups do include it, encrypted (see
  Backups). Key files are written under another name first, so that one is
  there whole or not at all.
- One-time link tokens are 256-bit random values stored as SHA-256 hashes.
  They expire, and they are consumed atomically, only on an explicit download
  or QR request (link previews do not consume them). A link is created,
  emailed and consumed only together with its audit entry: while the entry
  cannot be written, no link is created or sent, and using one fails and
  leaves it working. A link whose email cannot be queued is deleted. New
  keys or a new preshared key revoke the client's links in the same
  transaction, and so does another owner or group, also when the old one is
  deleted. A revocation that fails is reported as an error, never as done.
  A link does not work while the account that made it is disabled or may not
  make links for that client, and works again once it may.
- A link through which a device registers its own key is used up by the first
  key. For 15 minutes that same key, and no other, gets the configuration
  again, in case the answer was lost, unless the client changed its keys or
  moved since or is disabled. Each time is audited.
- Devices can keep their own private key; the server then never sees it.
  Either its public key is registered by hand, or a setup link lets the
  browser on the device make the pair (X25519 from the Web Crypto API) and
  send only the public half. The page has no form field for the private key,
  stores it nowhere, and the server neither asks for nor accepts one. Using
  the link registers the key, deletes a private key stored before, locks a
  client that needs a sign-in and revokes the client's other links in one
  transaction with the audit entry; a link to a configuration cannot
  register a key, and a setup link hands out no stored key. A client that
  waits for its key has a random public key whose private half is discarded.
  The page and its script come from the server, so this protects the keys
  from whoever gets the database, a backup or an account later, not from a
  server that is compromised while a device is set up.
- The configuration of a server that is taken over holds its private key. It
  is read in memory, never written to disk or shown, and travels between the
  preview and the confirmation only encrypted, bound to the session that
  uploaded it, which needs a recent sign-in, valid for one hour and to be
  confirmed once. What is confirmed is what the preview showed: a peer or a
  network that could not be taken over then is not taken over later. Its
  commands (`PostUp` and the like)
  are never run, and messages about mistakes name the line, not its content.
- With *Private keys are only made and kept on the devices*, no path stores
  a new private key: the forms, imports and key rotation all leave the
  client waiting for its device, or refuse.
- Webhook addresses, which often contain a token, and the signing secrets of
  alert channels are encrypted like the keys and never shown again.
- MySQL and MariaDB connections use a strict SQL mode, so a value too long
  for its column is refused instead of cut; the server does not start with
  a DSN that turns strict mode off.

### Backups
- A backup holds the database and the master key, so whoever can decrypt it
  has every secret of the server. It is gzip-compressed JSON encrypted with
  **AES-256-GCM** under a key derived from the passphrase with **Argon2id**
  (3 passes, 64 MiB, 4 lanes, 16-byte random salt). The header (format,
  parameters, salt, nonce) is authenticated, so any change to the file is
  detected; a wrong passphrase and a damaged file are reported alike.
  Passphrases have 12 to 1024 characters.
- Reading a file is bounded before any work: at most 320 MiB, 256 MiB once
  decompressed, 2 million rows (array elements of any kind count) and 16
  million values, with the nesting checked before decoding, and Argon2id
  parameters up to 8 passes, 512 MiB and 16 lanes. A backup over these
  limits leaves out the oldest audit log entries until it fits, and says
  how many (only the newest entries that can fit are read from the
  database); one that does not fit without them is not written. Every table, column and value is checked against the schema, the
  recorded version is checked before it is shown, and the backup's key must
  decrypt its server key, before anything is written.
- Sessions, one-time links, invitation and reset tokens, join tokens and the
  records of running servers are never in a backup, and a restore removes or
  voids them: everyone signs in again, and a join token made before the
  backup does not work after the restore.
- Downloads need the `backup:download` permission (administrators only), the
  passphrase typed twice and the administrator's password or authentication
  code (a recent sign-in for SSO-only accounts). They are limited to 5 an
  hour per administrator, sent with `Cache-Control: no-store`, and audited;
  a download that cannot be audited is refused.
- Restores happen only on the command line, which needs access to the server
  and its data. A restore refuses while the service holds its data directory
  lock, and while the database holds the record of any server that runs,
  also on another host sharing a MySQL or PostgreSQL database, unless
  `-force` is given. A server writes its record before it reads anything
  else from the database and removes it when it stops; the record is not
  judged by its age, as the hosts' clocks may differ, and only the record of
  a process that no longer runs is ignored, if the record is from the same
  start of the same host and the same container (process id namespace): two
  hosts of the same name are not taken for one. The restore
  checks again in the transaction that replaces the data, and a server that
  starts meanwhile waits for it, also past the database's lock wait timeout
  (it reads nothing before its record is written), so the server either
  stops the restore or reads the restored data. A server that starts removes
  the records of processes that surely no longer run, and after some minutes
  those under its host name that nobody renewed. A restore saves the current data and key first, before asking, and refuses
  if it cannot (`-no-safety-copy` skips this). It replaces the database in
  one transaction and never overwrites a key set with
  `WGSUI_SECRET_KEY(_FILE)`; `-key-out` writes only a new file. A key that
  data may still need, also one that an interrupted restore left, is never
  removed before that data is replaced.
- Scheduled backups are written with mode 0600 in a directory the service
  creates with mode 0700; an existing directory keeps its permissions, and a
  warning is logged once if others can access it. Their names have a random
  part, so nobody can take them ahead. Only files named like scheduled
  backups, owned by the service's user, accessible to nobody else and last
  written after the time in their name count as backups. They must also begin
  like one, and a file with several
  names counts once, by its newest name, and is pruned under all of them.
  So files others put in a shared directory, or links
  they make to the service's files, neither delay backups nor make pruning
  remove real ones, and a link made elsewhere does not hide a backup; files
  dated in the future are ignored. A backup gets its name when it is
  complete, and what a killed process left of one is removed after an hour. They
  sit on the server's disk, so they protect against mistakes rather than the
  loss of the server: copy them elsewhere.

### Distributed mode
- The main server holds every secret; a worker gets only what it needs to
  serve its location: its settings and, for each client it serves, the
  client's ID, public key, tunnel addresses, firewall filter, speed limits, expiry and a
  preshared key derived for that location with HKDF-SHA256. With a limit of
  speed that a user's clients share, it also gets the user's ID, and so
  learns which of them belong together. Names, private
  keys and the client's own preshared key never leave the main server, and
  one location's preshared key reveals neither the client's nor another
  location's. A worker generates its own WireGuard key, which never leaves
  it. The statistics a worker reports count only for the clients its
  location serves, and for one that it served before in one more report (two,
  when it got the client again in between): that
  is the last reading of what it removed. It has to come within 15 minutes
  after the worker reports for the first time since the client is not served
  any more, and within 30 days in any case. For 15 minutes after a worker first
  reports to a main server that was restarted, that can be any
  client that may use the location.
  A worker reaches only one main server: with two behind one address, what
  its clients moved can count almost twice.
- No change gives a client more locations than it may use: a location
  cannot be deleted while clients are narrowed to it alone, and deleting a
  group narrows its clients to the locations they had. Changes that decide
  which locations a client may use (assignments, client groups and
  narrowing, deletions, joins) run one at a time, with a database lock on
  MySQL and PostgreSQL (SQLite writes one at a time anyway), and a client is
  saved together with its locations. A configuration reads clients, groups
  and narrowing in one consistent snapshot. A client follows its group's
  locations, including ones added later, only when *All locations* is
  chosen; ticking every location narrows it to those.
- Workers connect out to the main server, over HTTPS with **TLS 1.3 only**
  and client certificates on both sides. The main server has an Ed25519
  identity, stored encrypted with the master key and included in backups;
  the join token carries its self-signed certificate, which is the only one a
  worker trusts. Each worker has an Ed25519 key of its own, and the main
  server accepts a worker only by the SHA-256 pin of that key, recorded when
  it joined, and a pin can belong to one location only, also when two joins
  happen at once. A worker is refused
  (`401`) once its location is deleted or a new worker joins it, and then
  removes all its clients. Other errors of the main server (a database
  error, for example) never answer `401`, so they do not disconnect anyone.
- A join token holds 32 random bytes, of which the main server stores only a
  SHA-256 hash. It works once, expires after 24 hours, needs the
  `locations:manage` permission (administrators only) and a recent sign-in to
  create, is shown once and is never written to the audit log. Joins are
  limited to 10 a minute per address (an IPv6 /64 counts as one), and joins
  with a token not used yet to 10 a minute per token instead, so that
  others at a new worker's address cannot keep it from joining (a token is
  recognised within 30 seconds of its creation).
- The worker API reads at most 4 KiB for a join and 16 MiB for a status
  report, allows 4 concurrent requests and 60 configuration and 60 status
  requests a minute per worker, and 1200 requests a minute per address
  from anyone but a known worker, and it speaks HTTP/1.1 only. Connections
  whose worker is not known yet are limited to 1024; each serves one request
  at most (general `OPTIONS` requests are not answered) and is closed after
  ten seconds unless a known worker's key arrives. A new connection over the
  limit replaces one of them chosen at random: of two drawn at random, a
  connection of the address that holds more. So accepting never blocks, an
  address loses more connections the more it holds, and a flood, from many
  addresses or from a worker's own, only lowers the odds of each attempt of
  the worker, which keeps trying (a flood from its own address closes its
  connection at most twice as often as a random one). Once its key is known, each location's worker
  has 8 connections of its own, and requests with a known key have their
  own limit of 1200 a minute. A refused worker's connection is closed, and
  so is one refused for too many requests; status from a worker that was
  replaced is refused, and there are read, write and idle timeouts. Status reports are
  checked: endpoints must be plain addresses with a port, handshake times
  cannot lie in the future, traffic totals cannot overflow, nor can their sums, and control and
  formatting characters are removed from error messages, which are cut to 500
  characters. A report is read one
  client at a time, and those without a valid key, or beyond 65,536
  clients, are left out, so a report never takes much
  more memory than its own size.
- A worker checks every configuration it receives before taking it, as the
  main server checks its own: a configuration with invalid settings is
  refused and the last good one is kept, and invalid or expired clients are
  left out. A worker that joins again, or cannot read or save its state at
  start, serves no clients until the configuration of its new token
  arrives, and removes those put on its interface before each attempt to
  join. When the WireGuard interface cannot be brought up, the clients
  that must go are still removed, also from an interface the worker does not
  manage.
- A worker keeps the last configuration in `worker.state`, mode 0600,
  encrypted with its own master key, so it can keep serving while the main
  server is down. When it has not received its configuration for longer
  than the offline limit (24 hours by default, at most 30 days), it removes
  all its clients until it receives its configuration again, and removes
  again any that are put on its interface meanwhile. A stored configuration
  it cannot apply (one saved by an earlier version with laxer checks)
  serves no clients either, within the limit too, until one it can apply
  arrives. The limit is counted on a clock
  that does not jump with the system time, and a restart does not reset
  it: each save of the state records the host's boot ID and boot clock, so
  a start within the same boot counts all the time since, also while the
  worker was stopped or killed. While it runs, the time also counts on the
  boot clock, which runs on while the host is suspended. Clients expire by
  the same count: when the system clock is behind the time of the last
  contact plus the time without contact, the latter applies, so a system
  clock set back or stopped while the main server cannot be reached does
  not keep a client connected after its access has expired. The time of the
  last contact is kept by the main server's clock too, from the date of its
  answer less the time since the request, and the later of the two applies,
  so a worker's clock that was behind already at the last contact does not
  either, and no client goes early by it. An answer of the
  main server counts from when the worker sent its request, so one delayed
  on the way, also while the host is suspended, does not count as newer,
  and the answer to a request sent before a refusal does not undo it. Nor
  does such an answer clear the time without contact saved for a suspend:
  that is saved again with the answer's contact. A
  new configuration is saved together with its contact. A boot clock
  behind the last save counts as past the limit until the configuration
  arrives. For a start after a
  reboot, the time without contact is saved when the worker starts and
  stops (a stopping worker waits up to 5 seconds for that) and, once the
  main server has not answered for 2 minutes or the time without contact
  passes 3.5 minutes (answered requests stay below that, however slow),
  every 30 seconds, counting 30 seconds ahead. An unclean reboot thus
  loses at most about 4 minutes at the start of an offline period, as an
  answer held on the way cannot be told from a slow one until the request
  times out after 90 seconds. The time a host was suspended is saved, and
  the limit applied, within about a second of the resume, also while an
  earlier save of the state that failed is still to be made: the worker
  compares the boot clock with the monotonic clock every second, as its
  timers stand while the host sleeps. As the time is saved ahead, a
  clock set back before a restart does not extend the limit either,
  however short the runs (each reboot without contact can bring the limit
  forward by up to 30 seconds). A last contact recorded in the future
  counts as none, so the worker serves no clients until the main server
  answers, whatever its clock says. A starting worker asks for its configuration at once,
  without waiting for a change. A worker that has not joined or has not
  received its configuration yet serves no clients, and removes any that
  an earlier server left on its interface, also those added while it keeps
  trying to join. A worker that stops removes all
  its clients, keeping its interface and firewall rules, since no process is
  left to enforce the limit or a removal; a worker that is killed cannot,
  and its clients stay connected until it starts again. A new
  configuration, a refusal by the main server and the time a host was
  suspended are saved, and saved again later if that fails, at the latest
  when the worker stops; a worker that cannot save its state at start
  serves no clients. While it cannot save (its disk is full, for example), it
  goes on with the newest configuration and logs an error, but a restart
  without the main server would begin with the last one saved, in which a
  client that was disabled since may still be enabled: watch the disk.
  It applies firewall rules before peers and never
  removes them while the interface is up, as the main server does.
- The state of a worker belongs to one worker. A copy of its data directory
  that runs on another host reports as the same worker, and both serve its
  clients; the main server's log warns when it notices. A copy on the same
  host serves nobody while the first one runs. When the first one was killed
  and the copy has another name for its interface, clients that were
  disabled meanwhile can stay connected through the old interface for up to 5
  minutes. To replace a worker, let the new one join with a new token.
- A worker has no database, web UI, users, backups or email. Its health
  endpoint listens on the loopback interface only and says only `ok` or
  `unhealthy`.

### Email
- Emails about a client (it expires, is unused, or its data is used up) go to
  its owner, not to the address that the owner wrote down for the client, which
  can be anyone's. That address is used only for a client without an owner or
  whose owner's account is disabled, and for an owner without an address who may
  send emails to any address: administrators, and operators for the clients of
  their groups. To an address that nobody confirmed, or that belongs to a
  disabled account's client, the client is called by its VPN address, not by
  its name, which users choose. At most 10 a day go to an account's address that
  nobody confirmed, and to the address of a disabled account's clients. When an
  account with the role user or viewer is deleted, the addresses of its
  clients are removed, and so is the address of one that is taken from such
  an owner.
- SMTP uses STARTTLS by default and never falls back to plaintext; implicit
  TLS is also supported. Unencrypted delivery is allowed only to a server on
  localhost. Certificates are always verified (TLS 1.2+), and credentials are
  only sent over TLS or to localhost. The SMTP password is encrypted at rest
  when set in the UI and never shown again. An administrator who enters
  another server has to enter the password again. Whoever sets the server in
  the environment or the configuration file decides over the password too: that
  server gets the one saved in the UI unless one is set there as well. A
  password that is set there without a server goes to the one that an
  administrator enters.
- Changing the email settings requires re-authentication, because they decide
  where password reset links go. Changing your own email address also requires
  re-authentication, and the previous address is notified. It is possible five
  times a day, attempts with an address that another account has included,
  which are recorded: the answer tells that it is in use. Removing the address
  always works. An account is the subject of at most 30 notices an hour, and
  of 10 a day to an address nobody confirmed. An email to such an address has
  neither the display name nor the new address, which users choose: the server
  cannot be used to write to strangers. That an account was locked, which
  anyone can cause, does not count for these limits: it is told once per hour of
  the clock, and three times a day to an address nobody confirmed.
- Links in emails, and one-time links shown in the UI, are built only from the
  configured `base_url`, never from the request's `Host` header (no reset-link
  poisoning). Without `base_url`, the UI shows the link's path and the browser
  completes it with the address it is using. Such a link is a secret: changing
  the language on its page does not put it into the address of another page,
  and the service's log leaves it out. A reverse proxy in front may log it.
- Invitation and reset links carry 256-bit random tokens stored as SHA-256
  hashes. They are single-use, expire (invitations after 72 hours by default,
  resets after 30 minutes when the user asked for one, after 72 hours when an
  administrator sent it), and issuing a new link invalidates the user's
  older ones. A link is issued only for the account as it was chosen: still
  enabled, with the address it is sent to, and, for an invitation, without
  a password, for a reset, with one. The check, the limit on reset links
  and the write are one step, so a link is never sent to an address
  replaced, or for an account disabled, meanwhile. Viewing a link does not
  consume it; setting the password does, in the same transaction as the
  new password, and only while the link is still unused and unrevoked and
  the account is enabled. Every new password (an administrator's reset, a
  password change), every new address, and disabling or enabling the
  account revokes its pending links in the same transaction, so a link in
  use cannot set its password over a reset made at the same moment, and a
  link sent before an account was disabled does not work once it is
  enabled again. Setting a password through a link
  signs out all of the user's sessions, and 2FA is still required at the
  next sign-in.
- The *Forgot password?* form gives the same response, with the same timing,
  whether or not an account exists. It is rate-limited per IP and per
  identifier, sends at most one link per account every 5 minutes, and never
  sets a password on SSO-only accounts.
- Client configurations and private keys are never emailed, only one-time
  download links. Users with the *user* role can send them only to their own
  confirmed address, and link emails are capped per user and per day.
- Header values are validated against CR/LF injection.

### System interaction
- No shell is ever invoked. `ip`, `wg`, `nft` and `iptables-restore` are run
  with argument vectors; all values (interface names, keys, CIDRs, ports,
  protocols, IDs) are parsed into typed values and validated before rendering.
  They get none of the settings of this program in their environment, some of
  which are secrets.
- WireGuard configuration is written to a 0600 temporary file in a 0700
  directory and removed immediately after `wg syncconf`. One that is left
  because the process was killed at that moment is removed before the next.
- Firewall rules are applied atomically (with iptables, per table, the
  restrictions first) and stay in place while the service is stopped, so per-client filtering does not fail open during restarts.
- Firewall rules are applied before WireGuard peers, and a peer whose rules
  could not be applied is not connected. After a failed apply, only the
  rules the old and the new configuration have in common count as in force
  until one succeeds: with iptables, one address family may have taken the
  change and the other not. Peers that go, or whose addresses
  change, are removed before the rules change, and when the WireGuard
  configuration cannot be applied, those peers are removed anyway (every
  peer, if the interface cannot be read), so no peer stays connected without
  its rules. This holds on the main server and on workers. Switching backends keeps the old
  rules until the new ones are in place, and filtering or isolation without
  a firewall backend is refused rather than ignored.
- Filters, of a client and of its group, apply to traffic addressed to the
  server itself as well as to forwarded traffic, and to every packet the
  client sends on a connection it opened, so access that is taken away also
  ends on open connections. Packets towards a restricted client that belong
  to no known TCP connection are dropped, so a connection that was cut
  cannot come back as one opened by the other side; for the same reason SCTP
  associations cannot be opened towards one. A new connection towards one is
  accepted only on the interface by which the host reaches its sender, so
  neither a machine beside the server nor another client, whose routed
  networks include it, can forge the address of one that the client
  may not reach, to have the client's packets to it pass as answers. This
  needs a module of the kernel; without it the log has a warning, and
  `rp_filter` should be set. With iptables it does not cover ports that are
  forwarded (DNAT) to a restricted client. Whoever has the address that the
  client may not reach, or is behind the same interface as it, can still open
  connections to the client. What arrives outside the tunnel with an address of
  the VPN is dropped, so a client cannot send past its rules either. UDP does not tell the two apart:
  a server that sends something on its own after the connection was forgotten
  (30 seconds to 2 minutes without a packet) opens a new one, which the client
  can answer. Stop or restrict such a service itself when access to it is
  taken away for good.
- What clients send to other networks by UDP, when this program masquerades it
  (**Settings → Masquerade (NAT) client traffic**), never leaves from the port
  that WireGuard listens on, so it is not taken for the server's own, nor gets
  in the way of another client's connection. Rules by which the host itself
  masquerades what clients send do not see to that. It holds for the port as
  this host has it: a router or container host that leads a port to it, and does
  masquerading of its own, should use the same number.
- ICMP errors pass only when they are about a connection of the client that
  sends them, and only to the other side of it. This is a rule for restricted
  clients: when there are none, clients that are isolated from each other can
  still send this server an error about another client's connection to it, as
  anybody can on the internet. A client whose access was
  taken away can still send errors about a connection until that is forgotten.
- The rules that restrict clients only drop packets or leave them to the
  host's own rules: what a client sends to the server itself is never
  accepted ahead of those. With iptables they are in the `mangle` table, which comes
  before the `filter` table, so rules that others put on top there, such as
  Docker's, cannot let through what they drop.
- Something on the host with the right to do so can remove the rules or put
  others in their place, for example a firewall that is loaded again, or
  rules that were saved before. The service looks every 10 seconds
  whether those it applied last are there, for IPv4 and for IPv6, and applies
  them again. This notices
  accidents, not someone who changes single rules on purpose and has
  the rights to do more. If it cannot, it disconnects
  the clients that they restrict. Load other firewalls before this service,
  and do not flush the whole ruleset while it runs.
- When the interface gets another name in the configuration, the one with the
  old name, which has
  the same private key, is removed before the rules are replaced (its clients
  are disconnected when the interface is not managed here), so none stays
  connected without rules.
- An interface of the same name that belongs to another WireGuard server on
  the host (it has clients, another key, and not the alias that this server
  gives its own) is left alone: nothing is changed on it, and no rules are
  made for it. Rules from before, when the name was this server's, stay.
  Whose the interface is, is looked at every 10 seconds and before each
  change. Once another server had the name, it stays that server's while the
  interface is there, also without clients, and is left free for 5 minutes
  after that.
- Only one process of this program serves clients on a host (more
  exactly, in a network namespace), whatever its interface is called: the
  firewall rules of two have the same names, so those of one would replace
  the other's and leave its clients without theirs. The first one that is
  about to serve clients takes
  sockets with abstract names, which end with it; another one makes no
  interface and no rules, serves no clients and says so. It changes nothing on
  the interface of the first one, also when that has the same key: one of the
  two can be a copy, made from a backup, that does not know every client. It
  waits for 5 minutes after the first one is
  gone, which may only be restarting. Nobody restores the firewall rules in
  that time, so if the interface has this server's own key, it removes the
  clients that these restrict, and those that may
  no longer connect. A process of another user that takes the
  names, other than root, does not keep the server from working, and they are
  tried again later. While it has them, a second installation cannot be told
  from none: do not start one, such as an old copy, on a host where others can
  run programs. Versions before 0.14.3 do not know the socket of the host.
- An interface that something else on the host set down has no clients before
  it comes up again, since the rules may be gone as well. What the server
  finds lost or changed, also among its clients, it repairs every 10 seconds
  until that worked. When something gives a userspace interface another name,
  for which there are no rules, its clients are disconnected.
- An interface of another name that another installation of this program left on
  the host, with another key and clients, cannot be told from that of a second
  one that runs.
  The server changes nothing while it is there, so that the rules that
  restrict those clients stay, and the dashboard and the log name it. An
  administrator has to remove it.
- An interface with this server's key that it did not make itself, such as one
  that the service of a server that was taken over brought up again, is made
  this server's within about 10 seconds, and has only its clients then. The
  same holds while the database cannot be reached: the server then applies what
  it applied last, without the clients whose time ended meanwhile.
- The host has routes only to the networks behind clients that an
  administrator listed in the settings. Who may edit the networks of a client
  cannot draw traffic for others into the VPN with that right alone. A network
  that contains the administrator's own address, also behind a proxy on the same
  host, or the database's is refused, so that a route does not cut the server
  off. This also holds for the
  networks of the VPN itself.
- An address belongs to the client with the longest matching network, as in
  WireGuard itself: a client inside a network routed to another one has its
  own rules, not those of the other. The network of the other one is cut
  around the addresses of such clients, for WireGuard and for the rules, so
  that it cannot use them, or the rules for them, whatever becomes of those
  clients. A network that would take more than 1024 pieces is left out, and
  that is logged. The server's own networks cannot be changed to ones that
  overlap a network routed to a client.
- The lists of a client (its own and its group's) are checked one after the
  other, so their number of rules adds up and never multiplies. A worker of
  an earlier version gets them combined, and at most 1024 rules per client:
  the rest is left out, never widened, and logged.
- The service runs with umask 077 and removes group and other access from the
  data directory, master key and database files at startup. The container
  has only `NET_ADMIN` and `NET_RAW` and cannot load kernel modules.
- Values written into client configurations (endpoint, DNS, keys) are
  validated again when rendered, so no value can add lines or sections to a
  `wg-quick` file.

### Auditing
Every security-relevant action is written to the audit log with actor, IP,
target and a description (never secrets). Anyone can cause failed and
refused sign-ins and password reset requests, so they are written within
limits, and nobody can fill the database through the public pages: those
that name no existing account at most 3 times a minute per address and
action and 30 times a minute in all, and those against an existing account
at most 10 times a minute per account and 60 in all, so the others cannot
crowd them out; single sign-ons refused for an existing account count
against that account. Sign-ins refused by the rate limit are not written,
whether the account exists or not, but counted. The rest are logged, and
when the minute ends, or the server stops, an entry says how many were left
out, how many of them the rate limit refused, and names every account, over
several entries if needed. A sign-in is recorded and counted towards the
lockout even when the browser closes its side of the connection early.
Viewing or downloading a client configuration, QR code or backup, also
through a one-time link, is recorded however the request ends, and refused
when the record cannot be written. An entry gets up to 30 seconds of its
own, also when the request that writes it has gone or run up to its
deadline; only the shutdown's deadline ends it sooner, and the summary
written when the server stops gets at least a second even when that
deadline has passed, also after waiting for an earlier summary. Names, addresses and other text are stored as valid
UTF-8 without NUL characters and cut to the column's length, so a
malformed name is recorded rather than refused by the database.

Whoever controls the server can change its database, so entries can be
copied to a log server as they are written (`WGSUI_AUDIT_FORWARD`). Over
`tls://` the server's certificate is always verified, with TLS 1.2 or later;
`tcp://` and `udp://` are not encrypted, which is logged as a warning.
Forwarding is best effort: the database stays the record. Entries that had to
be left out are counted in an entry sent in their place, or in the service's
log when it stops, which also counts those that a log server may not have, as
it did not close the connection. The page shows the last error. Syslog has no
acknowledgements, so the entries of the last 15 seconds before the log
server closed a connection are sent again, with the same ID. The `backup`
and `restore` commands forward what they record as well: replacing the audit
log is itself reported. The target is part of the configuration, not of the
settings, so an administrator of the web UI cannot redirect it. Exports are
for administrators with a recent sign-in, are recorded before anything is
sent, and escape text that a spreadsheet would run as a formula, wherever
in a value a cell could begin. An export that cannot be finished is broken
off rather than ended as if it were complete.

### History of connections
- For each client the server records when and from which address it connected
  and how much it moved, for 90 days unless the settings say otherwise.
  Setting it to 0 deletes everything recorded. It does not record what
  clients connect to.
- The history follows the access to its client, checked on every request, and
  its owner sees nothing from before the client was theirs. The same goes for
  the address, handshake and traffic of the live statistics. Operators and
  viewers of its group see all of it, also what is from before it came into the
  group, and so does a new owner who is one of them. A new owner's
  history begins once the device sent something after they got it. Whoever
  still has the client's key, such as its last owner, can go on using it:
  only a new key pair ends that.
- Whoever has a client's key can change its address with every packet. New
  connections of a client at a location are kept apart up to 100 a day;
  beyond that they count as one without an address, so nobody can fill the
  database.
- When a client was last connected, and its last traffic counters, stay until
  the client is deleted or the history is turned off.
- Counters reported by a worker are bounded, and a worker can only report
  about its own location. The history is not in backups; the counts for the
  limits of data are.
- With SQLite, what is deleted is overwritten in the database file, and gone
  from its write-ahead log within about an hour. The file is
  rewritten once to remove what versions before 0.11.1 left in it. MySQL and
  PostgreSQL reuse the space over time, and copies of the file or the volume
  keep what was in it when they were made.

### Alerts and webhooks
- Only administrators manage channels, after a recent sign-in, and every
  change is audited: the address of an email channel, and of a webhook only
  the host, never its path or secret.
- Webhooks are requests from inside the server's network to an address that
  someone typed in. They go only to public addresses, checked when the
  connection is made, so a name that resolves elsewhere later does not help;
  loopback, link-local (cloud metadata, also the other addresses that clouds
  have for it), multicast and reserved addresses are refused always, private
  networks and the addresses of this server's interfaces (in a container, the
  container's), where a firewall may not see the connection, unless `alerts.allow_private_webhooks` is set in the
  configuration, not in the UI. They need HTTPS with a valid certificate,
  follow no redirects, use no proxy, and nothing of the answer but its
  status is shown; when there is none, only the kind of failure.
- Messages contain the kind of problem, the location or account names and
  the time, never error texts, addresses or keys. Names are escaped for
  Slack and sent as plain text to Teams, so they cannot mention anybody or
  hide where a link goes.
- Webhooks other than those of Slack and Teams are signed (Standard Webhooks, HMAC-SHA256) with a random
  256-bit secret per channel.

### Looking for new versions
- Off unless an administrator turns it on. Then the server sends one request
  a day to `https://api.github.com`, with nothing about itself in it; GitHub
  sees its address. Redirects to other hosts are not followed. Only the
  version number is taken from the answer, when it has the form of one, and
  the link that is shown is made from it by this program. Nothing is
  downloaded or installed.

### Logs
- The service's log names a request to a one-time, invitation or reset link
  without its token, since a link that failed may still work.
- In the service's log, email addresses are shortened to their first character
  and the domain, wherever they come from: from the answer of a mail server,
  from the provider of a single sign-on, or as the name of an account. The
  audit log has them in full, and so has the copy of it that
  `WGSUI_AUDIT_FORWARD` sends elsewhere, also to `stdout`.
- Names of accounts, clients, groups and the like cannot have control
  characters. Format characters, which are invisible or change the direction of
  the text, are taken out when a name is saved, except those that join or
  separate letters. A few others that languages and emoji use can still make a
  name look like another.
  Where text comes from elsewhere, forwarded audit log entries have all these
  characters escaped.

### Several servers with one database
- Each server applies the changes of the others within about 10 seconds: every
  change is announced in the database. If that fails, they are applied
  within 5 minutes, and those that cut off a client (its account, its data,
  its sign-in) still within 10 seconds.
- Give each server a host name of its own: which of them counted what a client
  moved is told by it. With the same name on two of them, data counts twice
  when one was down for a minute, and a data limit is used up too early.
- When a worker goes back to a server that it had left, what its clients moved
  in the last minute can count twice. For a client that was deleted and made
  again with its key in the last 10 seconds before that, it is what the key
  moved since the worker had left.
- Behind one name, send all requests of a browser to the same server: only the
  server that asked somebody to confirm who they are, or for a passkey, knows
  the answer. The page **Locations** shows the workers that report to the
  server that shows it as online, and the others as offline.
- A server that loses its power or network in the middle of a change can leave
  it open in the database. Until the database gives up on it, after about two
  hours with the usual settings, the others can wait for it, and a client that
  used up its data stays connected. End that sooner in `WGSUI_DB_DSN`: with
  `idle_in_transaction_session_timeout=60000` for PostgreSQL, or
  `idle_transaction_timeout=60` for MariaDB.
- Whoever can write to the database can make themselves an administrator:
  protect its password like an administrator's.

## Hardening checklist

- [ ] Put the UI behind HTTPS (reverse proxy or built-in ACME) and set `WGSUI_BASE_URL=https://…`.
- [ ] Limit requests to `/login` at the reverse proxy if the UI can be reached from the internet.
- [ ] Do not expose port 5000 publicly; bind it to localhost or a management network.
- [ ] Set `WGSUI_TRUSTED_PROXIES` to your proxy's address only (a link-local one with its interface, such as `fe80::1%eth0`).
- [ ] Keep 2FA mandatory for admins (and consider operators), and consider requiring passkeys for them.
- [ ] Use SSO allowlists and a low `default_role` for auto-provisioned users.
- [ ] With MySQL or PostgreSQL over a network, verify the database's certificate (`tls=true`, `sslmode=verify-full`).
- [ ] Store `WGSUI_SECRET_KEY` as a secret separate from the data volume, and back it up.
- [ ] Turn on scheduled backups with a long passphrase stored apart from them, and copy the backups off the server.
- [ ] Use a dedicated metrics token, and scrape over TLS or a private network.
- [ ] In distributed mode, open the cluster port (5001) only to your workers, run the same version everywhere, and delete a location whose worker is lost.
- [ ] If you enable email, use `starttls` or `tls`, a dedicated SMTP account, and keep security notifications on.
- [ ] Prefer device-held keys for high-value clients.
- [ ] Review the audit log regularly; adjust retention in Settings, and forward it to a log server (`WGSUI_AUDIT_FORWARD=tls://…`).
- [ ] Limit administration to networks you trust, such as the VPN, once `WGSUI_TRUSTED_PROXIES` is right.
- [ ] Disable accounts of people who leave; that cuts off their VPN clients too. Have unused clients disabled automatically.
- [ ] Restrict groups, and clients without a group, to the resources they need. At a cloud provider, keep clients away from its metadata service (`169.254.169.254`).
- [ ] Require a regular sign-in for the clients of people, and exempt only servers and site-to-site clients.
- [ ] Keep the image up to date, and consider letting the server look for new versions (`make vuln` runs `govulncheck`).
- [ ] Don't log full request paths at the reverse proxy, or redact `/l/…` and `/account/…`: they carry single-use tokens.

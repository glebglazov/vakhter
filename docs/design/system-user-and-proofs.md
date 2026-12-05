# Sketch: vakhter as a system user, with a socket and proofs (plan step 1)

Goal: a process that runs as you cannot write the policy, issue a token,
read the token store, or replace the binary of the tool gateway. Only a
proof from a person does these things, and only a change that adds rights
needs that proof. Decisions: ADRs 0021, 0025, 0030, 0031 and 0032.
Next, and not in this step: `vakhter elevate` (ADR 0027) and operation
rules (ADR 0033). The socket reserves their operations. Out of scope: the
remote tool gateway. Linux has its own part at the end of this sketch (ADR 0041).

Status: built on 2 Dec 2026, with the Touch ID prompt program (ADR 0040). The
notice channel (Web Push, ADR 0034) is built too, but nobody has tried it
on a real iPhone yet. Not yet installed on this Mac. O1–O4 were decided on
2 Dec 2026: O1 = a, O2 = b, O3 = a, O4 = b. The Secure Enclave spike is
done: the prompt program is Swift. The risk review of the same day
(N1–N6) changed this sketch: agent sessions with base grants need no proof
(ADR 0030), chezmoi stages the policy and only additions wait for a proof
(ADR 0031), and a passkey on the phone is the proof on every machine
(ADR 0032). The Touch ID prompt program (ADR 0028) is built, and asked at the same time as the passkey (ADR 0040). There is no agent
sandbox for now (N6 = b).

## Before step 1

- `vakhter serve` ran by hand as `glebglazov`, from the repository's own
  build (`~/private/Dev/personal/vakhter/vakhter`).
- The home was `~/Library/Application Support/vakhter/`. It held
  `policy.d/`, `tokens.json`, `gleb.token`, `ca.pem`, `ca-key.pem`,
  `ca-bundle.pem`, `old-ca/` and `audit.log`. You owned all of them.
- Secrets came from your own `op` session, so the gateway could read every
  vault that you can read, in both accounts.
- `sudo` asks for a password on this Mac, and `/etc/pam.d/sudo_local` does
  not turn on Touch ID for sudo.

## What runs where

| Part | User | Place |
|---|---|---|
| `vakhter serve` | `_vakhter`, a system user with no login and no shell | LaunchDaemon `/Library/LaunchDaemons/dev.glebglazov.vakhter.plist` |
| `vakhter cert renew` | root | LaunchDaemon `/Library/LaunchDaemons/dev.glebglazov.vakhter.cert.plist`, once a day at 04:17 |
| The binary that the daemon runs | owned by root, mode 0755 | `/usr/local/libexec/vakhter/vakhter` |
| Gateway state | `_vakhter`, mode 0700 | `/Library/Application Support/vakhter/state/` |
| Public files | `_vakhter`, mode 0755 and files 0644 | `/Library/Application Support/vakhter/public/` |
| Socket | directory owned by `_vakhter`, socket mode 0666 | `/Library/Application Support/vakhter/run/vakhter.sock` (not `/var/run`: macOS clears it at boot) |
| The CLI | you | `~/.local/bin/vakhter`, or any build |
| Your human token | you, mode 0600 | `~/Library/Application Support/vakhter/NAME.token` |
| The prompt program (ADR 0040) | owned by root, mode 0755, in a folder that only root writes | `/usr/local/libexec/vakhter/vakhter-prompt` |
| Its LaunchAgent | owned by root, mode 0644, loads in your session | `/Library/LaunchAgents/dev.glebglazov.vakhter.prompt.plist` |
| The pinned code hash | `_vakhter`, mode 0600 | `state/prompt-pin` |
| The Touch ID public key | `_vakhter`, mode 0600 | `state/touchid-key.json` |
| The Touch ID key handle | you, mode 0600; only the Secure Enclave can use the key | `~/Library/Application Support/vakhter/touchid-key.bin` |

The daemon must not run a binary that you can write. An agent could put
its own build at that path, and the next restart would give it the
gateway's memory. So `sudo vakhter setup` copies the binary to a path
that root owns. Each new build needs `sudo vakhter setup` again.

`state/` holds `policy.d/`, `staged/`, `tokens.json`, `ca-key.pem`,
`old-ca/`, `audit.log`, `proof-keys.json`, `push-vapid.pem`,
`push-subscriptions.json`, `owner` and the secret zeros.
`public/` holds `ca.pem` only. `vakhter run` reads it from there (flag
`--public`) and puts it in `NODE_EXTRA_CA_CERTS`; it makes `ca-bundle.pem`
for `SSL_CERT_FILE` in your own `~/Library/Application Support/vakhter`.

The daemon runs `vakhter serve --state DIR --public DIR --socket PATH`,
and the plist can add `--approve-name` and `--approve-addr`. The approval
page takes a proof only from the tailnet IP of an enrolled passkey. Each
passkey keeps the IP that its registration came from. While an enrollment
waits, the page takes a registration from any tailnet IP. The passkey
counts only after the person at the CLI confirms the IP. See
[ADR 0035](../adr/0035-the-phone-that-enrolls-a-passkey-is-the-only-address-that-may-approve.md).
A passkey from an older version has no IP. It cannot approve, and
`vakhter status` tells you to enroll it again.

The page reads its certificate from `state/approve.crt` and
`state/approve.key`. `vakhter cert renew` makes both with `tailscale cert`
and gives them to `_vakhter`. The page reads them again when they change.

The proxy stays on `127.0.0.1:7841`, so `vakhter run` and the tools do
not change.

## The socket

One operation for each connection, in JSON lines: one line in, and then
either one line out, or a challenge line, a wait, and the result on the
same connection. The
gateway reads the peer's uid and pid with `LOCAL_PEERCRED` and
`LOCAL_PEERPID` (`unix.GetsockoptXucred`). It answers only the owner's uid,
which `setup` writes into `state/`, and root. Any other uid gets a
refusal with no details. The audit log records the uid, the pid and the
operation of each request.

| Operation | Proof | Replaces |
|---|---|---|
| `status` | none | — |
| `token.list` | none | reading `tokens.json` |
| `token.revoke` | none: a revoke only takes rights away | writing `tokens.json` |
| `token.issue` for a human, or for a caller with a broad grant | yes | writing `tokens.json` |
| `token.issue` for an agent caller with base grants | none (ADR 0030); the token lasts the caller's `session_ttl` (8 h by default), and `vakhter run` asks for it itself (ADR 0038) | writing `tokens.json` |
| a call that uses a grant marked with `approvals` | a passkey on the phone, once for each token and grant for the time of the mark (ADR 0038) | — |
| `policy.stage` | none: a removal applies at once, an addition waits | writing `policy.d/` |
| `policy.approve` | yes: applies every waiting addition | — |
| `secrets.needs` | none: it lists references, which are pointers | — |
| `secrets.load` | yes: it takes the values of the secrets that the owner reads (ADR 0037) | — |
| `vault.handoff` | none, root only: it gives root the held values of the sources that the owner reads, so that a restart can keep them (ADR 0039) | — |
| `vault.receive` | none, root only: the new daemon takes a value only for a secret that its policy grants from the same source and reference, and that it does not hold (ADR 0039) | — |
| `ca.renew` | yes | writing `ca-key.pem` |
| `proof.enroll`, `proof.remove` | yes, or root when no key is enrolled | — |
| `touchid.enroll` | yes, and the proof is not Touch ID: the prompt program makes the key, and a fingerprint signs the enrollment (ADR 0040) | — |
| `prompt.attach` | none: it is the program's own connection, taken only for the pinned code, the installed path, files that root owns, and the owner's user (ADR 0040) | — |
| `audit.read` | none | reading `audit.log` |

An operation that needs a proof has two steps on the one connection:

1. **Prepare.** The CLI sends the operation. The gateway checks it and
   writes a challenge line: a random nonce (also the WebAuthn challenge),
   the text of the operation, the proofs that apply, and a link to the
   approval page. For `policy.approve` the text lists each grant that
   changes, each tool or host that is added or removed, and each change of
   the accepted proofs. The gateway keeps the prepared operation for 60
   seconds (5 minutes for the registration of `proof.enroll`).
2. **Commit.** The proof comes from another place: the phone posts the
   signed assertion to the approval page, or root runs
   `sudo -k vakhter prove NONCE` where the approved policy accepts
   `sudo_password`. The CLI only waits on its connection. The gateway
   uses the nonce one time only, does exactly the prepared operation, and
   writes the result on the same connection. A change of the files after
   the prepare step has no effect. If the client closes the connection or
   the time ends, nothing runs.

The proofs that apply are those of the approved policy, never those of a
staged one. The passkey is not offered when the approval page does not run.
With `--sudo`, the CLI runs `sudo -k vakhter prove NONCE` itself.

`proof.enroll` with a root peer and no enrolled key needs no proof. The
gateway then writes a second line that looks like a challenge but has no
nonce: its link is the enrolment page. The CLI prints the link and waits.

`source.set` and `prove` are for root only. The secret zero of
`source.set` goes over the socket, so it is not in a process list.

A secret that does not load does not stop the gateway. A call that needs it
gets 503 `secret not loaded`, `status` lists it, and `source.set` and every
policy change try it again. They never try a source with `read_by: owner`:
that source has no secret zero, and its secrets load only with
`secrets.load`, which `vakhter secrets load` sends after the owner has read
the values with their own session (ADR 0037). `secrets.needs` lists what the
gateway still lacks. A loaded value stays in memory only, so a restart takes
it away. `secrets.load` with `refresh` replaces every held value and makes the
gateway read its own sources again.

A restart that root does for an upgrade keeps these values (ADR 0039):
`sudo vakhter setup` and `sudo vakhter doctor --fix` send `vault.handoff`
before they restart the daemon and `vault.receive` after it answers. The
values pass only through the memory of that root process. A start with
owner secrets still not loaded sends one notice to the phones after 30
seconds, with a count and the command that loads them.

`policy.stage DIR` sends the files of `DIR` and needs no proof. By default
`DIR` is the policy folder that chezmoi writes,
`~/Library/Application Support/vakhter/policy.d/` today, and a
`run_onchange_` script of chezmoi runs it, so `chezmoi apply` never waits.
A policy that is not valid is refused at once. The gateway compares the
staged policy with the policy that runs. The changes that take rights away
apply at once: the gateway writes `Meet(running, staged)` to
`state/policy.d/` and reloads. So `state/policy.d/` always holds the policy
that runs, and a later stage cannot bring a removal back with no proof.
The additions wait in `state/staged/`. A later stage replaces the waiting
additions. When the policy that runs changes while an approve waits for
its proof, the approve fails, because its text no longer lists what it
would add. Each challenge text ends with the name and pid of the process
that asked. `policy.approve` shows every waiting addition in one challenge.
An addition is a new grant or caller, a new host for a tool with a secret,
a changed reference or header, a wider operation rule, or a change to the
accepted proofs (ADR 0031).

## Proofs

The policy names the proofs that the installation accepts. One file of
`policy.d/` has the key, and two files with it is an error:

```yaml
gateway:
  proofs: [passkey, sudo_password]   # default: [passkey]
```

`sudo_password` belongs only on a machine where no agent runs as your
user (ADR 0032). `touch_id` is a proof where the prompt program of ADR 0028
is installed and a key is enrolled (ADR 0040). The gateway asks it at the
same time as the passkey, and the first valid proof wins.

A change to `proofs` is a policy change. So the proofs that are accepted
before the change approve it.

### passkey

- The gateway serves an approval page on the tailnet, at its HTTPS
  `*.ts.net` name with a `tailscale cert`. A passkey needs a domain name and
  a secure context, not an IP address.
- `vakhter proof enroll --passkey` prints a link. The page registers a
  passkey on the phone, and the gateway keeps its public key in
  `state/proof-keys.json`.
- To prove, the CLI prints a link to the prepared operation, and the phone
  gets a notice (see Notices below). The page shows the gateway's own text
  of the operation. Face ID unlocks the passkey, and it signs the nonce.
  The gateway checks the `rpIdHash`, the `origin` and the nonce, and then
  commits.

#### Notices

A notice is a Web Push message that tells the phone that an operation
waits for a passkey. A tap on it opens the page of that operation
(ADR 0034). A notice proves nothing. The passkey is still the proof, and
the challenge still lives 60 seconds.

- **Phone setup.** On an iPhone (iOS 16.4 or later), add the approval page
  to the Home Screen. Open it from the Home Screen and tap "Turn on
  notices". iOS gives notices only to a Home Screen web app. The page then
  asks for the permission, subscribes to the gateway's push key, and posts
  the subscription to `POST /notices`. The page takes this POST only from
  the address of an enrolled passkey, the same gate as a proof. The page
  posts the subscription again at most once a day, so it stays on the
  gateway after a restart of the gateway's state.
- **Keys.** The gateway makes a VAPID key pair (P-256) one time and keeps
  the private key in `state/push-vapid.pem` (mode 0600). The subscriptions
  (endpoint, `p256dh` and `auth` of each phone) are in
  `state/push-subscriptions.json` (mode 0600). Several phones are allowed.
  The gateway forgets a subscription that its push service answers with
  404 or 410.
- **Send.** When a pending operation accepts a passkey, the gateway sends
  one push to each subscription, each in its own goroutine. A slow or
  failed push never delays or fails the operation. The gateway logs the
  failure with the status only, never the endpoint.
- **Message.** A JSON object with the nonce, a fixed title, and the first
  line of the gateway's text, cut to 160 bytes. It is encrypted for the
  phone (RFC 8291, `aes128gcm` of RFC 8188), so Apple's push service
  cannot read it. The request has `TTL: 60`, `Urgency: high` and a VAPID
  token (RFC 8292). The token's `aud` is the origin of the endpoint, and
  its `sub` is the origin of the approval page.
- **Page.** `/manifest.webmanifest` makes the page a Home Screen web app.
  `/sw.js` is at the root, so its scope holds `/op/*`. It shows the notice.
  On a tap, it moves an open window to `/op/NONCE` or opens a new one. The
  page's content security policy adds `worker-src 'self'` and
  `manifest-src 'self'`, and nothing else.
- **Status.** `vakhter status` prints `devices with notices: N`. It never
  prints an endpoint.
- **Limits.** A tap on a notice after the 60 seconds opens a page that says
  the operation is not found. The page has no button that turns notices
  off: turn them off in the iOS settings of the Home Screen app. The
  gateway needs a route to the push service, so the notice goes through the
  internet, through Apple.

### A lost phone

The phone holds the only key that can approve. If you lose the phone, no
passkey can prove, and so no passkey can enroll the new phone. The way back
is root.

1. Run `sudo vakhter proof reset`.
2. The CLI shows how many passkeys the gateway has. It asks
   "Remove all N passkeys? [y/N]". Type `y`.
3. The gateway removes every passkey. It writes one audit entry that has
   the count and the name of each passkey.
4. Run `sudo vakhter setup`. No passkey can approve now, so root enrolls the
   new phone. Setup prints a link and a QR code, and asks you to confirm the
   address of the new phone.
5. Run `vakhter proof list` to see the new passkey.

`proof reset` is an operation of the socket that only root can send. It
needs no passkey, because the lost phone cannot give one. The sudo password
is its proof. So the limit of `sudo_password` holds here too: on a machine
where an agent runs as your user, an agent can get the sudo password and
remove your passkeys. The audit entry shows when this happens. It does not
stop it.

`proof reset` removes the passkeys only. It does not touch tokens, the
policy or the secret zeros. When the phone is stolen and not only lost,
also run `vakhter token revoke --as NAME` for each human token.

### touch_id (built, ADR 0040)

This section is the first sketch. ADR 0040 has what was built: the key is made
by the prompt program, the gateway keeps its public key in
`state/touchid-key.json`, and `proof enroll --touch-id` makes a new one.

- `vakhter proof enroll` makes a P-256 key in the Secure Enclave. The
  private key never leaves the Secure Enclave. The CLI keeps only its
  encrypted handle in `proof-key`, and the handle works only on this Mac.
  The gateway keeps the public key in `state/proof-keys.json`.
- The key's access control asks for a fingerprint each time the key signs.
- To prove, the CLI signs SHA-256 of the nonce and the text of the
  operation. The Touch ID prompt shows the text of the operation, for
  example "vakhter: give caller coding the grant github/work".
- **Spike (done, 2 Dec 2026, macOS 27.2.1, Mac14,10):** the prompt
  program is Swift with CryptoKit. Results:
  - A Swift program with only an ad-hoc signature and the hardened runtime
    (`codesign -s - -o runtime`) makes a
    `SecureEnclave.P256.Signing.PrivateKey` with
    `[.privateKeyUsage, .biometryCurrentSet]`, and saves its
    `dataRepresentation` (569 bytes) to a file. No entitlement is needed.
  - Signing with that key shows the Touch ID prompt with the
    `localizedReason` of an `LAContext`. CryptoKit signs SHA-256 of the
    data. Go checks the DER signature with `ecdsa.VerifyASN1` over SHA-256
    of the same data and the key's `x963Representation`. A change of one
    word in the data makes the check fail.
  - cgo is out. The Security framework (`SecKeyCreateRandomKey` with
    `kSecAttrTokenIDSecureEnclave`) makes a key that is not permanent, but
    it cannot be saved: export is refused. A permanent key fails with
    -34018 (no keychain entitlement).
  - Go with no cgo reads the peer's audit token (`getsockopt` with
    `SOL_LOCAL`, `LOCAL_PEERTOKEN`), and gets the peer's cdhash and code
    flags with `csops_audittoken` (`CS_OPS_CDHASH`, `CS_OPS_STATUS`). The
    cdhash is the same as the one `codesign -dvvv` prints.
  - With the hardened runtime, `DYLD_INSERT_LIBRARIES` does not load into
    the program. Without it, the injected code runs.
- **Decided (O1 = a, `biometryCurrentSet`):** `biometryCurrentSet` or `userPresence`? With
  `biometryCurrentSet`, a new fingerprint makes the key invalid, and a
  password cannot take the place of a fingerprint. With `userPresence`, the
  macOS login password also works. That is useful when the lid is closed,
  but then the proof is only as strong as a password.

### sudo_password

- The CLI runs itself again as `sudo -k vakhter …`. `-k` makes sudo ask
  for the password and ignore a password given a few minutes before. The
  copy that runs as root sends the commit. The gateway accepts the commit
  as proven because the peer's uid is 0.
- The CLI shows the text of the operation in the terminal before sudo
  asks, because the sudo prompt shows only "Password:".
- Only where no agent runs as your user (ADR 0032). An agent that runs as
  you can put a fake `sudo` in your shell files and get the password.
- This proof is only as strong as sudoers. A `NOPASSWD` rule for your user
  makes it no proof at all. `vakhter status` warns when `sudo -n true`
  works.

### The limit of a local prompt

The CLI that shows the prompt runs as you, and so does an agent. An agent
can show a Touch ID prompt with the text "approve agent session" and send
the signature for a different challenge, for example a new broad grant. The
fingerprint proves that a person was present, not what the person read.
The sudo prompt has the same limit, and in addition an agent can read a
password that you type into its terminal.

- **Decided (O2 = b, the prompt program):** the options were:
  - a) Accept the limit until phone approval (ADR 0003). The phone shows
    the gateway's own text, so it does not have this limit.
  - b) A prompt program that root owns, started by a LaunchAgent in
    `/Library/LaunchAgents/`. The gateway sends it the text, and it shows
    the Touch ID prompt, and it holds the Secure Enclave key. The program
    runs as you, so the gateway checks its code, not its path: the binary
    is signed (ad-hoc is enough) with the hardened runtime, which refuses
    injected libraries and a debugger; `setup` records its cdhash; and the
    gateway checks the peer's code against that cdhash through the peer's
    audit token (`LOCAL_PEERTOKEN`). Then it does not matter who started
    the program. More code and more parts, but the text comes from the
    gateway.
  - The sudo proof keeps this limit with either option: over SSH there is
    no prompt program, and a root peer is all the gateway can check.
  - Recommendation: b. Without it, a proof only stops an agent that does
    not try.

## Secrets as a system user

`_vakhter` cannot use your `op` session or the 1Password app. So step 1
needs what ADR 0001 and ADR 0015 already decided: a service account for
each secret source, which reads only the Gateway vault of its account.

- Each secret of `tools.yaml` that is not in a Gateway vault moves to the
  Gateway vault of its account. Today, 6 of 11 secrets:
  - personal account: `atlassian/jira` (Private), `pagerduty/user`,
    `openai/work` and `harmony/you` (TDS);
  - work account: `atlassian/confluence` and `pagerduty/account` (Backend).
  
  github, newrelic, todoist and anthropic are already in the personal
  Gateway vault. No secret of the work account is in a Gateway vault yet.
- `sources:` in the policy gets a secret zero for each source.
- **Decided (O3 = a, a file):** where the secret zeros are kept. ADR 0020 says the login
  keychain, but a system user has no login keychain.
  - a) A file for each source in `state/secret-zeros/`, mode 0600, owned
    by `_vakhter`. You cannot read it, but root and a backup can. ADR 0020
    rejected a file for two reasons: each process of yours could read it,
    and a backup copies it. This fixes the first reason only.
  - b) The System keychain. Only root can read it, so `serve` starts as
    root, reads the secret zeros, and then becomes `_vakhter` with
    `setuid`. More code at start, and a process that runs as root for a
    short time. A full-disk backup can also copy the System keychain and
    its key (`/var/db/SystemKey`), so it does not fix the second reason
    either.
  - Recommendation: a, and change ADR 0020 for the Mac.
- **Decided (O4 = b, personal only first):** can the work 1Password account (`tripledotstudios.1password.eu`)
  have a service account for a Gateway vault? This needs an admin of that
  account (an owner, an administrator, or a group with the permission).
  Until then: a) step 1 waits; b) step 1 ships with the personal account
  only, and `atlassian/confluence` and `pagerduty/account` go back to
  `op://` in the env files; or c) copy them into the personal Gateway
  vault. Recommendation: b.

`setup` takes a secret zero from `sudo vakhter source set NAME`, which
reads it from stdin. `op read` is never run as `_vakhter`.

## The gateway CA

`ca.renew` is a socket operation with a proof. The gateway makes the new
CA, keeps its key in `state/`, and writes `public/ca.pem`. The new
certificate covers the hosts of the approved and the staged policy, so a
later approval of a new host needs no second renew. The CLI then
trusts the new CA in your login keychain, and removes the old one, as
ADR 0023 says. macOS asks for your password or Touch ID for that step, as
today.

## Setup and move

`sudo vakhter setup` does these steps. Each step looks first and does only
what is missing. It prints `✓` for a step that was already done and `+` for a
step that it did now, so a second run after a failure finishes the work.

1. Read the tailnet name, the tailnet IP and the HTTPS setting from
   `tailscale status --json`. Stop with a message when HTTPS certificates
   are off.
2. Make `_vakhter` with `dscl`, with a free uid below 500.
3. Copy the binary to `/usr/local/libexec/vakhter/vakhter`.
4. Make `state/` and `public/`, and write the owner's uid into `state/`.
5. On the first run: copy `policy.d/`, `ca.pem`, `ca-key.pem` and
   `old-ca/` from your home. The CA stays the same, so no new trust is
   needed. `tokens.json` is not copied: the old tokens stop, and setup
   issues a new one.
6. Write the two LaunchDaemon plists and load them with
   `launchctl bootstrap system`.
7. After the install, remove `ca-key.pem` and `old-ca/` from your home
   with `rm` as your user: any process of yours reads that folder, and the
   key signs certificates that your Mac trusts. As your user, a symlink
   there reaches only what you may delete. When `ca-key.pem` was there,
   say to run `vakhter ca renew`. `vakhter doctor` fails while a key is
   left there.
8. Get the certificate of the approval page with `tailscale cert`, unless
   the files hold a good one. Wait until the page answers on port 7843.
9. Enroll your phone when no passkey can approve. Setup prints the link and
   a QR code. Then it asks "The passkey came from IP. Is this your phone?"
   and keeps the passkey only after you answer `y`.
10. Issue your token. The policy must have one human caller, or you say
   which with `--as`. This needs a proof, so setup prints the challenge, the
   link and a QR code again. The token goes to
   `~/Library/Application Support/vakhter/NAME.token`, and setup prints
   how to load it in your shell.

Setup stops with a message when an old `vakhter serve` of yours holds the
proxy port.

After the move, `policy.d/` in your home is only the source for
`policy stage`. chezmoi manages it.

`sudo vakhter uninstall` stops the daemon and removes the user, the plist
and the binary. It keeps `state/` unless you add `--purge`.

## When vakhter does not work

`vakhter doctor` finds the cause. It runs the checks in the order of their
dependencies and prints one line for each check:

- `✓` the check passed.
- `✗` the check failed.
- `!` the check found a problem that does not stop vakhter, for example a
  phone that is offline.
- `–` the check did not run, because a check it depends on failed.

When a check fails, the checks that depend on it do not run. The first
failed check is the root cause. Checks that do not depend on it still run,
so one command shows every separate problem. The summary names the root
cause and gives one fix command for each failure. `doctor` exits with a
non-zero status when a check fails. A warning does not change the status.

The checks, in order:

1. The state, public and socket folders have the owner and the mode that
   setup gives them.
2. The daemon is loaded in launchd.
3. A process listens on `127.0.0.1:7841`.
4. The socket answers this user. If the port is in use and the socket is
   silent, an old `vakhter serve` of yours probably holds the port.
5. The daemon runs this program. The status operation gives the SHA-256 of
   the daemon's program file. `doctor` compares it with the SHA-256 of the
   CLI. The build number is not enough, because a dirty build has the
   number of the last clean build.
6. Each secret loaded. `doctor` groups the failures by source and prints
   `sudo vakhter source set SOURCE` for each source.
7. At least one passkey can approve (it has an address).
8. Tailscale is up, and the tailnet gives this Mac a name.
9. The approval page answers TLS on the tailnet address. Its certificate is
   for the tailnet name and has at least 14 days left.
10. Each approving passkey has an address that is a device of the tailnet.
    A device that is offline is a warning.
11. The user's login keychain trusts the gateway CA.
12. `VAKHTER_TOKEN` is set, the gateway knows the token, and the token has
    not expired.
13. The first `gh` and `npm` on `PATH` are links to `vakhter-wrap`. If not,
    run `chezmoi apply`.

`sudo` clears your environment and changes `PATH`. So under `sudo`, checks
12 and 13 print `!` and do not judge. Run `doctor` without `sudo` for them.
Check 11 runs as the user who ran `sudo`, because the trust is in that
user's keychain.

### What `doctor --fix` does

`sudo vakhter doctor --fix` fixes only faults that root alone can fix and
that need no proof:

- It repairs the owner and the mode of the folders.
- It loads or restarts a stopped daemon.
- It installs this program when the daemon runs another one. If the
  installed file is already this program, it restarts the daemon. Either
  way, the daemon's loaded owner secrets go across the restart (ADR 0039).
- It gets a new certificate for the approval page when the certificate is
  missing, wrong or has less than 14 days left.

After the fixes it runs the checks again, up to three times, because a fix
can show the next fault. It runs each fix once. It prints the result.

`doctor --fix` never enrolls a passkey, issues a token, approves a policy
change, sets a secret zero or changes a proof. Each of these needs a proof.
If `doctor` could do them, a process of yours could run `doctor` to get past
the proof (ADR 0036). For these faults, `doctor` only prints the command.
Without `sudo`, `doctor --fix` stops and says to use `sudo`.

## What changes in the code

- `cmd/vakhter`: `setup`, `cert renew`, `uninstall`, `proof enroll`, `proof remove`,
  `source set`, `policy stage` and `policy approve` are new. `token`, `ca renew` and
  `policy show` become socket clients. `serve` gets `--state`,
  `--public`, `--socket` and the `--approve-*` flags in place of `--home`,
  and the socket listener. `audit` and `prove` are new commands. The
  polling reloader is gone: the control server rebuilds the state when a
  stage, an approval, a `ca.renew` or a `source.set` changes it.
- `internal/control` (new): the socket server, the peer check, the
  prepare and commit steps, and the operations.
- `internal/proof` (new): the challenge, the check of a passkey
  assertion (WebAuthn: `rpIdHash`, `origin`, nonce, `crypto/ecdsa`), and
  the check of a root peer. The approval page and its HTTPS listener on the
  tailnet. The Secure
  Enclave code that runs as you stays apart from the gateway.
- `internal/policy`: the `gateway.proofs` key, and a diff of two policies
  that splits removals from additions, in words for the challenge text.
- `internal/callers`: no change. Only the gateway writes `tokens.json` now.
- `internal/secrets`: a service account token in place of your `op`
  session (`OP_SERVICE_ACCOUNT_TOKEN` for each `op read`, one source at a
  time).

## Tests

- The socket, in a temp folder: a request from a uid that is not the
  owner's is refused; each operation that needs a proof is refused with
  no proof, with a nonce used two times, with an old nonce, and with a
  signature of a different operation; a commit after the files change
  does the prepared policy.
- `policy.stage`: a removed grant applies at once with no proof; an added
  grant, host, reference or proof waits; a policy that is not valid is
  refused; a second stage replaces the waiting additions.
- `policy.approve`: the challenge text lists each waiting addition; a
  passkey assertion with a wrong `origin`, `rpIdHash` or nonce is refused.
- Proofs: a policy with `proofs: [touch_id]` refuses a root peer; a change
  to `proofs` needs the old proofs.
- `setup`: a second run does nothing; a run that stops after each step
  and runs again ends in the same state.
- The Secure Enclave and LaunchDaemon steps are checked by hand on this
  Mac, with a list in the PR.

## Decisions, in short

| ID | Question | Recommendation |
|---|---|---|
| O1 | Touch ID key: `biometryCurrentSet` or `userPresence`? | `biometryCurrentSet`. The sudo proof is already the fallback. |
| O2 | The prompt text comes from a program that runs as you. Accept that, or add a root-owned prompt program that the gateway checks by its cdhash? | The root-owned prompt program. |
| O3 | Secret zeros of a system user: a file owned by `_vakhter`, or the System keychain? | The file, and a change to ADR 0020. |
| O4 | Until the work account has a service account: wait, ship with personal only, or copy the work secrets? | Ship with personal only, and ask the work 1Password admin. |
| Spike | Secure Enclave from a Go CLI: a Swift helper or cgo? | Done: Swift with CryptoKit. cgo cannot save a key with no entitlement. |
| N1–N6 | Risk review, 2 Dec 2026 | Decided: N1–N5 = a (ADRs 0030–0033), N6 = b (no agent sandbox for now). |

## Linux

The same sketch holds on Linux with systemd (ADR 0041). What differs:

| Part | macOS | Linux |
|---|---|---|
| System user | `_vakhter`, made with `dscl` | `_vakhter`, made with `useradd --system` |
| Daemon | LaunchDaemon plist | `/etc/systemd/system/vakhter.service` |
| Daily renewal | second LaunchDaemon | `vakhter-cert.service` and `vakhter-cert.timer` |
| Folders | `/Library/Application Support/vakhter/{state,public,run}` | `/var/lib/vakhter/{state,public}`, and `/run/vakhter` made by the unit |
| Who called | `LOCAL_PEERCRED`, `LOCAL_PEERPID` | `SO_PEERCRED`, `/proc/<pid>/comm` |
| Trust in the gateway CA | login keychain | none: `vakhter run` sets `SSL_CERT_FILE` |
| Owner's policy and token folder | `~/Library/Application Support/vakhter` | `~/.config/vakhter` |
| Touch ID | the prompt program | none; Safari on the Mac is a passkey device |

A policy that lists `touch_id` in the gateway proofs is refused at stage on
Linux. Ahead of the first start the owner builds the program from the clone
and runs `sudo ./vakhter setup`. A reboot loses the owner secrets, and the
owner loads them again with `vakhter secrets load`.

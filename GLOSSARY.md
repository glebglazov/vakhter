# vakhter

vakhter is a tool gateway. It keeps the tokens of tool APIs in memory, and it
does API calls for callers that do not hold those tokens: you in your shell,
and your agents.

## Language

### The gateway

**Tool gateway**:
The server that keeps tool tokens in memory and adds them to the API calls of callers. vakhter is one tool gateway.
_Avoid_: key proxy, secrets proxy, broker

**Tool**:
One API that the tool gateway serves, for example GitHub. A tool has its hosts, its secret and its token place, or an adapter in place of the place. An AWS tool and an SSH tool are the exceptions.
_Avoid_: vendor, service, integration

**Token place**:
Where the caller puts its gateway token and where the tool gateway puts the secret: a header (`header: NAME`) or a query parameter (`token: {query: NAME}`). A tool has one token place or an adapter.
_Avoid_: auth header (for a query parameter), credential slot

**Adapter**:
A Starlark script in an `adapters/` folder of the policy folder, which a tool names with `adapter:` in place of a token place. It finds the gateway token in a request (`find_token`), sets the secret in the outgoing request (`apply`), and may define an exchange. It runs in a sandbox, its top level holds only definitions and literals, and the approval of a policy shows its text. A value that it writes into a header or a query is scrubbed from answers unless it marks the value `public=True`. The tool gateway ships no adapter; `examples/adapters/` holds files to copy.
_Avoid_: plugin, hook, middleware

**Exchange**:
The call that the tool gateway makes with a secret, to a token URL at a host of the tool, to get a short token that it puts in the token place in place of the secret. A tool describes it in an `exchange:` block (OAuth `refresh_token` or `client_credentials`), or an adapter defines `exchange(secret)`. The tool gateway keeps the short token until 5 minutes before it ends.
_Avoid_: token refresh (for the whole call), login

**Connect address**:
The `connect:` of an http tool, `HOST` or `HOST:PORT` (port 443 when none): where the tool gateway opens each connection for a call to a host of the tool, in place of the host. TLS still checks the certificate for the host, and the `Host` header does not change. It applies to the call of a caller and to an exchange or adapter request alike. Any change of it waits for a proof, because it moves the secret.
_Avoid_: upstream override, proxy host, connect-to

**AWS tool**:
A tool of `kind: aws`. It has no hosts and no header, because AWS signs each request on the client and the tool gateway cannot only change a header. Each secret names an `access_key_id` (not a secret), a `duration`, a `role_arn` when the keys must be those of a role, a `session_policy` when the keys must have fewer rights, and an `mfa` device when the keys must call IAM, and its `reference` points to the secret access key. A caller of kind agent may have a grant only to a secret with a session policy, or with an approval on use (ADR 0058). The tool gateway gives STS keys for it at `/credentials/<tool>/<secret>`, or at `/credentials/<tool>` for the one secret of the tool that the caller has a grant for. `vakhter aws credentials tool` or `vakhter aws credentials tool/secret` is the credential_process of an AWS profile that asks for them.
_Avoid_: AWS integration, AWS proxy

**STS keys**:
The access key ID, secret access key and session token that AWS STS gives for a secret of an AWS tool: by AssumeRole of its role, by GetFederationToken when it names no role and has a session policy, or by GetSessionToken of the IAM user when it names neither. They end after the `duration` of the secret, 1 h by default. A caller holds them in the memory of its AWS process, and the tool gateway keeps them for each caller, session and secret until 5 minutes before they end. They are not a secret of the tool gateway: the secret access key in its memory is the one secret.
_Avoid_: temporary credentials, session token (for all three values)

**MFA keys**:
STS keys that GetSessionToken gives with the serial of a virtual MFA device and its current code, so they may call IAM. The `mfa` of a secret of an AWS tool names the device and the reference of its TOTP seed. The tool gateway loads the seed as a second value of the secret, `<tool>/<secret>/mfa`, and makes each code itself. A grant to such a secret must have an approval on use: the passkey on the phone is the human step, not a typed code.
_Avoid_: MFA session, 2FA keys

**Session policy**:
The IAM statements in the `session_policy` of a secret of an AWS tool. The tool gateway sends them to STS with the call, and the STS keys then have only the rights that both the session policy and the IAM user or role give. A session policy only takes rights away, but vakhter cannot tell whether one session policy gives fewer rights than another, so any change of its text other than a new one waits for a proof.
_Avoid_: scope, permission set, inline policy

**SSH tool**:
A tool of `kind: ssh`. It has no hosts and no header. The `reference` of each secret points to an SSH private key, and the secret names its `public_key`. The tool gateway signs with the key for the callers that have a grant, and it never gives the key out. A secret can have a host limit, a namespace limit, or both. Several secrets can have the same key with other limits; a caller may hold more than one of them, and the gateway signs when one of them allows the request.
_Avoid_: SSH integration, key store

**Host limit**:
The `hosts` of a secret of an SSH tool: each host name with the list of its host keys. The key then signs only a login whose session-bind names one of these host keys. The host keys decide, and the name is only a label.
_Avoid_: allowed hosts, host pattern

**Namespace limit**:
The `namespaces` of a secret of an SSH tool, for example `git`. The key then signs only sshsig data (`ssh-keygen -Y sign`) in one of these namespaces.
_Avoid_: signing scope, purpose

**SSH agent**:
`vakhter ssh-agent`: a process that serves the ssh-agent protocol on a Unix socket, holds the gateway token of one caller, and sends each list and sign request to the tool gateway. It holds no key. `vakhter run` starts one for a caller that has a key, and sets `SSH_AUTH_SOCK` to its socket.
_Avoid_: key agent, SSH proxy

**Owner SSH agent**:
`vakhter ssh-agent --listen`: the SSH agent of the owner's human caller on a fixed socket, for the owner's apps. A LaunchAgent runs it, and launchd gives its socket as `SSH_AUTH_SOCK` to each app that starts after it. It reads the token file at each connection. It refuses a process of another user, and a process that an agent session started.
_Avoid_: login agent, app agent

**Secret**:
The real token of a tool. A tool can have several secrets, each with a name, for example a narrow one for agents and a broad one for you. A secret exists only in the memory of the tool gateway. It can have a `title` in the policy: what it opens, in the words of the owner. A request for an approval on use shows the title next to `tool/secret`.
_Avoid_: credentials, key, real token (in code)

**Secret source**:
A store that the tool gateway reads secrets from: one 1Password account, or one account and region of AWS Secrets Manager. The policy names each secret source, and each secret names its source. A secret source has a `kind`, the store adapter that knows its references (`1password` today), and a required `read_by`: `gateway` or `owner`. See Owner reads.
_Avoid_: backend, provider, store

**Reference**:
Where a secret is in its secret source, in the format of that source, for example `op://Gateway/item/field`. A reference is a pointer, not a secret.
_Avoid_: path, secret ID

**Secret zero**:
The secret that the tool gateway keeps at rest to read one secret source, for example the token of a service account. A tool gateway has one secret zero for each secret source with `read_by: gateway`. A secret source with `read_by: owner` has none.

**Owner reads**:
A secret source with `read_by: owner`. The owner reads its store with their own session, for example 1Password with Touch ID, and `vakhter secrets load` sends the values to the tool gateway. When op cannot reach the 1Password app, or when the owner presses Enter, `vakhter secrets load` signs in to the op CLI with the account password, and keeps the session only in its own memory. The tool gateway never reads such a source by itself, so its secrets are not loaded after each restart until the owner loads them. A source with `read_by: gateway` is the other mode: the tool gateway reads it with a secret zero. The approved policy of an older version has no `read_by`, and it reads as `gateway`.
_Avoid_: unlock, session source

**Load**:
To put the value of a secret in the memory of the tool gateway. It is the only step: nothing is kept on disk. The tool gateway loads a `read_by: gateway` source by itself, at start and at each policy change. A `read_by: owner` source loads only with `vakhter secrets load [SOURCE...]`, which needs a proof, and a restart takes the values away, unless root hands them over (see Handoff). `--refresh` loads every granted secret again and replaces the values, so a rotated secret needs no restart. A secret that is not loaded gets 503 on a call.
_Avoid_: unlock, resolve, fetch

**Handoff**:
The carry of the loaded secrets of `read_by: owner` sources across a restart that root does for an upgrade. `sudo vakhter setup` and `sudo vakhter doctor --fix` ask the old tool gateway for them, restart it, and give them to the new one. They pass only through the memory of that root process. The new tool gateway takes a value only for a secret that its policy grants from the same source and reference, and that it does not hold. A restart by any other means, or after a crash, is not a handoff.
_Avoid_: backup, migration

**Start notice**:
The notice that the tool gateway sends once for each start, 30 seconds after it, when secrets of `read_by: owner` sources are still not loaded. It holds a count and the command `vakhter secrets load`, and no nonce, so a tap opens the root of the approval page. An app gets the count alone. A handoff in full leaves nothing to tell, and then no notice goes out.
_Avoid_: alert

**Service account**:
The 1Password identity of a tool gateway in one 1Password account. It reads only the Gateway vault of that account, with no person present.

**Gateway vault**:
The 1Password vault that holds the secrets of the tools in one 1Password account. A service account cannot read your Private vault, so each 1Password secret that the tool gateway uses is in a Gateway vault.

**Shim**:
A link to the vakhter binary that is named for another command, for example `gh` or `ssh`, in a folder at the front of PATH. It finds the real command further on PATH and runs it as `vakhter run` does, or plain when the gateway does not answer. `vakhter shims sync` makes the links.
_Avoid_: wrapper, alias

**Agent shim**:
A link to the vakhter binary in the agent shims folder, named for a harness, for example `claude`. It starts the real harness as a new agent session: it sets `VAKHTER_SESSION` and removes `VAKHTER_TOKEN`. `vakhter shims sync --agent` makes the links. It replaces the launcher of a harness.
_Avoid_: launcher, agent wrapper

**Shell-init**:
`vakhter shell-init zsh|bash`: it prints the code that a profile evals. The code puts the agent shims folder and then the shims folder first on PATH, and sets `VAKHTER_TOKEN` from the human token file, but not in an agent session.
_Avoid_: shell hook, env script

### Callers

**Caller**:
A person or an agent that sends API calls through the tool gateway. Each caller has a name and a kind: human or agent.
_Avoid_: client, user, identity

**Agent session**:
One run of an agent, for example one Claude Code session in a tmux pane. It holds one gateway token of the caller `coding` that ends after the caller's `session_ttl` with no call, and the token names the session. `vakhter run` sees the session by `VAKHTER_SESSION`, which the agent shim of a harness sets, or else by `CLAUDECODE=1` and `CLAUDE_CODE_SESSION_ID`, gets the token with no proof, and keeps it in the owner's cache folder.
_Avoid_: lease, run (for the session)

**Agent skill**:
The text that teaches an agent to use vakhter, `skills/vakhter/SKILL.md`. The program holds a copy, and `vakhter skill install` writes it for the agents of the user, so it fits the installed version. It holds nothing about one owner.
_Avoid_: agent guide, prompt

**Proof**:
What a person shows one time to approve an operation that adds rights, for example a passkey on the phone. A caller can also show one to get a gateway token: its tailnet machine, or a platform token. A proof is never sent with an API call. An agent cannot give one.
_Avoid_: credentials, authentication (for the proof itself)

**Passkey**:
The key on the owner's phone, or in 1Password, that signs a proof. It signs only from an approver device. A passkey counts only after the person at the CLI confirms the IP of the device that registered it. A passkey signs only for the passkey address that it was made for. A gateway with a roster takes none (ADR 0083). `vakhter proof export` and `vakhter proof import` give it to another gateway with the same address.
_Avoid_: credential, device key

**Approver device**:
A tailnet IP that the approval page takes a proof from, with a name, kept in `state/approvers.json`. Any passkey of the gateway can sign from it. Enroll adds the device that registers the passkey. `vakhter proof device add` adds another device after it signs with a known passkey and the person confirms its IP.
_Avoid_: phone (for the address), trusted device

**Passkey address**:
The rpId of the approval page: the name that a passkey is made for. By default it is the page name. With `--approve-rp-id` it is a suffix of the page name, for example `tail7b22fc.ts.net`, and then one passkey signs on every gateway of the tailnet. The origin stays the page name.
_Avoid_: domain, RP (for the address itself)

**Notice**:
A message that the tool gateway sends to the owner's devices when an operation waits, ends, or needs them. It goes to the approval page as a Web Push message, encrypted for the phone, with the nonce and the first line of the gateway's text. It goes to a vakhter app through Apple, which can read it, so there Apple reads only its kind, the names of gateways, numbers and the nonce (ADR 0075). The notice of a request also carries whose work asks and for which access, encrypted with the notice key of the app (ADR 0093). A tap opens the page of the operation, or the app. A notice is not a proof.
_Avoid_: alert, push (for the message itself), approval

**Notice key**:
The key of one vakhter app on an iPhone or iPad that opens the encrypted words of its notices, and does nothing else. The app gives the public half to each gateway whose notices reach the apps. An app that gave none gets a notice with no such words.
_Avoid_: push key (that is the Apple push key), encryption key

**Notice hub**:
The gateway that sends the notices of other gateways, so that the owner needs one Home Screen app and one Apple push key. `notices_to` under `gateway:` names it for all gateways, and `notices_to` in the `gateways:` block names it for one, for example `macbook-tds-1: {notices_to: hetzner-workbench}`. A policy has one of the two forms. The gateway sends it a signed message with the nonce and the first line of the text, and the hub makes the link to the operation page of that gateway. A tap opens that page, which shows its own text and takes the proof. When the hub does not answer in 3 seconds, the gateway sends its own notice.
_Avoid_: push server, approval server, notification relay

**Apple push key**:
The `.p8` key of the owner's Apple team that signs each notice for Apple. Only the notice hub needs it, in `state/apple-push-key.json`. `sudo vakhter notices key` reads it from standard input. Who has it can send false notices to the app, and cannot approve anything.
_Avoid_: APNs certificate, signing key

**Push address**:
Where Apple delivers the notices of one vakhter app on one device: a value that Apple gives the app, the app ID, and if Xcode installed the app. The app gives it to each gateway that has an Apple push key.
_Avoid_: device token (a token is what a caller holds), subscription (that is for the approval page)

**Reset**:
`sudo vakhter reset`: root removes everybody who can approve on this gateway, the roster or the passkeys with their approver devices, and the audit log names each one. Then it pairs or enrolls again. The policy, the loaded secrets and the gateway tokens stay. It is for lost phones, and to change between the app and passkeys (ADR 0083).
_Avoid_: re-pairing, proof reset, factory reset

**Doctor**:
`vakhter doctor`: it checks the parts of the tool gateway in the order of their dependencies. The first failed check of a chain is the root cause, and the checks after it do not run. `sudo vakhter doctor --fix` also fixes the faults that root alone can fix and that need no proof.

**Gateway token**:
The value that a caller holds in place of a secret. It names the caller to the tool gateway and has no value at the API.
_Avoid_: lease token, API key, sentinel (for the value a caller holds)

**Sentinel**:
The value that srt masking puts in a sandbox in place of a secret. A gateway token is a sentinel and a caller identity at the same time.

### Control

**Policy**:
The folder of files that lists the tools, the callers and their grants, and the deny rules of each grant. The tool gateway keeps the policy that runs in its own state folder. You change it only through staging.
_Avoid_: config, ACL, allowlist

**Staging**:
`vakhter policy stage`: you send a policy folder to the tool gateway over the control socket. It needs no proof and applies nothing: the whole change waits until a person approves it (ADR 0079). `--removals-now` also applies the removals on this gateway. chezmoi runs a stage when the policy source changes.
_Avoid_: apply, push, deploy (for sending the policy folder)

**Addition**:
A policy change that gives rights: a new grant or caller, a new host for a tool that has a secret, a changed reference or header, a wider operation rule, or a change to the accepted proofs. It waits until `vakhter policy approve` and a proof.

**Removal**:
A policy change that only takes rights away. It waits with the rest of the staged policy. `vakhter policy stage --removals-now` applies it at once on one gateway, with no proof.

**Local change**:
What runs on one gateway and is not in the newest shared version: a change that a passkey approved there, or the removals of `--removals-now`. The next shared version replaces it.
_Avoid_: drift, override

**Shared version**:
One policy that an app signed for every gateway: a number, the hash of the version before it, and the hash of its files. Each gateway checks it by itself, keeps the chain of all versions, and brings it to the others with the files of the newest one (ADR 0078).
_Avoid_: signed config, policy bundle, signed policy

**Policy version**:
The number of the policy that runs on a gateway: the one of the newest shared version, or, before there is one, the number that a passkey reached. It is not in the policy files. `vakhter status`, `vakhter policy show` and doctor show it.
_Avoid_: revision, serial, generation

**Waiting CA**:
A gateway CA for new hosts that a Mac does not trust yet. It lies beside the one that signs, and `vakhter ca trust` starts to use it (ADR 0080). There is none once a phone root signs the CAs.
_Avoid_: next CA, pending CA

**Phone root**:
The root certificate of an iPhone or iPad on the roster: its approve key in a certificate of its own. It signs one CA for each gateway, and a Mac trusts it once with `vakhter ca trust` (ADR 0102).
_Avoid_: master CA, root CA

**CA key**:
The key of the gateway CA that a phone root signs. Each gateway makes its own, and tells the others the public half in advance, signed with its gateway key.

**Control socket**:
The Unix socket of the tool gateway. The CLI asks it to stage the policy, issue a gateway token, renew the gateway CA and the like. It answers only its owner and root.
_Avoid_: admin API, control port

**Owner**:
The one person whose user may ask the control socket. `install` records the owner's uid. An agent that runs as the owner's user can stage a policy, but it cannot approve one.

**Gateway name**:
The tailnet machine name of a tool gateway, for example `macbook-tds-1`: the first label of the name of its approval page. The `gateways` of a secret lists gateway names, and only those gateways load the secret. A secret with no list loads on every gateway, so when the policy lists more than one, `vakhter policy stage` refuses a secret with no list.
_Avoid_: host name, node, replica

**Gateway key**:
The Ed25519 key of one tool gateway, in `gateway-key.pem` in its state folder. The gateway makes it at its first start. `vakhter status` shows its public half, and the `gateways:` block of the policy lists that half under the gateway name. A gateway signs each relay message with it, and the other gateway checks the signature against the policy.
_Avoid_: host key, identity, certificate

**Approver**:
One vakhter app on one device of the owner, with two keys of its own: the approve key and the read key. Its kind is `phone` (iPhone or iPad) or `mac`. Each approver may sign requests and the policy; only a `phone` may change the roster (ADR 0072).
_Avoid_: signer device, authenticator, client

**Approve key**:
The P-256 key in the secure chip of an approver's device that signs an approval, after a face or a finger each time. On an iPhone or iPad it also signs the gateway CAs. The roster lists its public half.
_Avoid_: signing key, device key

**Read key**:
The P-256 key of an approver that needs no face or finger. It only proves which app asks to read, so it never signs an approval.
_Avoid_: session key, app token

**Roster**:
The signed list of the approvers and the gateways of one owner, with their public keys. It also names the newest policy that its signer knew, which says that this policy is good. It holds no secret. Each version names the version before it, and a `phone` approver of that version signs it. Every gateway keeps a full copy and checks each version by itself (ADR 0072). The key of a gateway in the roster wins over its key in the policy.
_Avoid_: device list, trust store, member list

**Gateway state**:
What a gateway says about itself to another gateway of the roster: the commit of its program, its policy version, its roster version, how its last upgrade ended, and what needs its owner: a new gateway CA or a staged policy that waits, the number of secrets that are not loaded, and when its approval certificate ends. It is signed, but only that gateway vouches for it (ADR 0084). `vakhter status` compares the states and names what is old. An app gets the same state, with the names of the secrets that are not loaded (ADR 0106).
_Avoid_: health, inventory, attestation

**Computer status**:
What the app shows for one computer, from the gateway states of all of them: up to date, updating, needs you, or no answer. Up to date means that `vakhter status` finds no problem there. Needs you has a reason for the owner to act on (ADR 0106).
_Avoid_: online, synced, healthy

**Release**:
A new vakhter for every computer of the owner: a commit, its changes, and the hash of each file: a program for each kind of computer, and the Mac app. A `phone` approver signs it, and a `mac` may not. Each release names the one before it. The gateways carry the newest one and its files to each other and only keep them. The upgrader installs it.
_Avoid_: update, version, package

**Upgrader**:
The root job on each computer that installs the newest release. It trusts nothing that the gateway says: it keeps its own copy of the roster, which only `sudo vakhter setup` and `sudo vakhter reset` start, and checks each signature and each hash itself.
_Avoid_: updater, installer, agent

**Trial**:
The time from the start of a new program until the upgrader sees that its gateway answers. The gateway answers calls then, but keeps no change of its state. If it does not answer in 90 seconds, the upgrader puts the old program and the old state back.
_Avoid_: canary, health check, probation

**Release code**:
The 16 hex digits that the owner compares between the terminal and the iPhone before they sign a release. They come from everything in the release.
_Avoid_: checksum, fingerprint

**Split**:
Two different versions of the roster, of the policy or of the releases, that both name the same version before them, because two devices signed at the same time. The next version names both, and repairs it.
_Avoid_: fork, conflict, split brain

**Pairing**:
How a gateway gets its first roster. The gateway shows an invite, a phone answers it with the roster, and the owner types the 6 digits that the phone shows. Until then the gateway keeps nothing (ADR 0073). A pairing removes the passkeys of the gateway.
_Avoid_: enrollment (that is for a passkey), registration, onboarding

**Invite**:
The QR code of a gateway that waits for its pairing: its address, its gateway key and a one-time secret. It takes one answer, for 5 minutes. `sudo vakhter setup` and `sudo vakhter reset` show it.
_Avoid_: pairing code (the 6 digits are another thing), token

**Mac invite**:
The code that a new Mac app shows: its two public keys, the gateway key of that Mac, and a secret for one use. A phone scans it, puts the app on the roster under the name of the gateway, and sends the Mac welcome.
_Avoid_: invite (that is the code of a gateway)

**Mac welcome**:
The roster that adds a Mac app, with a check that only a phone with the secret of the Mac invite can make. The phone gives it to the gateway of that Mac, which only carries it to the app (ADR 0076).

**Scan back**:
The QR code that a phone shows to a new iPhone or iPad after it signed the roster with it: the address and the key of one gateway, and the hash of the roster that the new device must get (ADR 0074).
_Avoid_: invite (that is the code of a gateway), sync code

**Sandbox**:
Two tool gateways that `make sandbox` starts apart from the installed one, with fake secrets and a fake API. Only a build with the tag `sandbox` can start them.
_Avoid_: test mode, dev gateway, demo

**Lead gateway**:
A tool gateway with `role: lead` in the `gateways:` block. It holds the owner secrets of all the gateways and sends them, and any lead gateway can do it for the others. It uses only its own secrets for calls. It approves nothing (ADR 0104).
_Avoid_: main gateway, primary, master, source (that is the gateway in `secrets_from`)

**Send**:
What the vakhter app signs so that a lead gateway may give secrets to other gateways: the names of the secrets for each receiver, and an end time of at most 24 hours. Each receiver checks the signature itself and takes the send once.
_Avoid_: push, transfer, delivery

**Batch**:
All that waits at one time on a tool gateway, for one approval in the vakhter app: a release, a policy version, a send, and a load with no send. `vakhter up` makes it. It has one code. The app signs each part on its own, and the gateway takes all the parts or none (ADR 0105).
_Avoid_: list (that is the roster), bundle, transaction

**Relay**:
The send of the owner secrets of one tool gateway by another. With lead gateways, each of them can send (see Lead gateway). Without them, `secrets_from` in the `gateways:` block names the sending gateway, for example `hetzner-workbench: {secrets_from: macbook-tds-1}`. The receiving gateway asks the sending one when it has owner secrets that are not loaded. The sending gateway shows a notice, and after one proof it sends the values, sealed to the ask key. The receiving gateway takes a value only for a secret that its policy grants from the same source and reference. A loaded secret gets a new value only when the receiving gateway itself finds the approval of the vakhter app good. The sending gateway loads and holds these secrets, but it never serves them.
_Avoid_: replication, mirror, and sync for the relay itself

**Secrets sync**:
The order of the owner, `vakhter secrets sync` on the sending gateway, that makes each receiving gateway start a relay now, also when it misses no secret. It carries no secret. A lead gateway asks for one approval for all receivers. With `secrets_from`, each send needs its own. An agent cannot run the command.
_Avoid_: push, refresh (a refresh reads the source again)

**Secrets compare**:
The question of a receiving gateway to its sending gateway if both hold the same owner secrets. It carries one code over all of them together, made with a new random number and sealed to a key that the source makes for it, and no value. With lead gateways, each gateway asks each lead gateway. `vakhter status` shows the answer (ADR 0101). The source answers only when the code is of all the secrets that it sends there.
_Avoid_: checksum, fingerprint, secrets sync (a sync changes values)

**Wrong code**:
A code of a secrets compare that is not the code of the values on the source. It comes after a rotation, and also from somebody who has the gateway key of the receiver and guesses. After 10 in a minute the source gives that receiver no answer.
_Avoid_: failed login, mismatch

**Compare warning**:
What the source tells the owner when one receiver sends many wrong codes: a notice, and a line in `vakhter status` for 7 days. It can be an attack or a bug (ADR 0103).
_Avoid_: alert, report, incident

**Ask key**:
The X25519 key pair that a receiving gateway makes for one relay ask. The ask carries its public half, signed with the gateway key. The sending gateway seals the values to it, so only the process that made the ask can open them. The private half stays only in memory, and goes when the ask closes or the gateway restarts.
_Avoid_: encryption key, session key, relay key

**Owner load**:
A load of owner secrets on the tool gateway that uses them, with `vakhter secrets load`. A gateway with `secrets_from` still allows it, so it can work when the sending gateway is off. `owner_load: refused` in its `gateways:` entry turns this off, and then its owner secrets come only by the relay. With lead gateways, `refused` is the default for each gateway that is not one.
_Avoid_: local load, direct load

**Grant**:
An entry in the `grants` of a caller that lets it use one named secret of one tool, with the whole rule for that secret: `openai/work: 15m`. The rule is `free`, a mark, or a map with a `default` and rules (ADR 0100).
_Avoid_: permission, scope, role

**Deny rule**:
An operation rule with `deny`, at the secret in the `grants` of a caller: `github/work: {default: free, "POST /repos/*/*/transfer": deny}`. It names a call that the grant may not make: an HTTP method and a path pattern, `POST /orgs/*/repos`, and for a GraphQL endpoint a field, `POST /graphql createRepository`. The tool gateway refuses a call that it matches with 403, before any approval on use. A new deny rule is a removal; a dropped one is an addition (ADR 0069).
_Avoid_: block rule, denylist entry, blacklist

**Ask rule**:
An operation rule with a mark, at the secret in the `grants` of a caller: `github/work: {default: free, "POST /orgs/*/repos": command}`. The `default` of a grant with an ask rule is `free`. A call of the grant that it matches waits for an approval on use with that mark; the other calls of the grant go through with no approval. Its approval holds only for that rule. The deny rules come first. When a call matches several ask rules, the strictest mark asks. A GraphQL ask rule asks also when the gateway cannot read the body. A new ask rule is a removal; a dropped one is an addition (ADR 0070).
_Avoid_: approval rule, confirm rule, gated operation

**Pick**:
The name of the secret that a call asks for, after `#` at the end of its gateway token: `vkt_…#nonprod`, or `vkt_…~i7f3a#nonprod` with an intent. The tool gateway allows a pick only from the caller's grant.
_Avoid_: selector, choice

**Token reference**:
A value in an env file that names a tool and, with a pick, a secret: `vakhter://newrelic#prod`. `vakhter run` replaces it with the caller's gateway token and the pick. With a user, `vakhter://me@github#work`, it gives the `user:token` pair that git and Bundler send as Basic auth: `me:<gateway token>%23work`. A pointer, like a reference, but it points at a grant and not at a place in a secret source.
_Avoid_: vakhter reference, gateway reference

**Trust domain**:
A set of secrets that must stay closed when another set is broken into. Each trust domain has its own tool gateway. Personal and work secrets may be in one trust domain.
_Avoid_: tenant, zone

**Approval**:
A person's yes or no on one marked operation, given on the phone while the tool gateway holds the request.
_Avoid_: confirmation, consent

**Approval diff**:
The text of `vakhter policy approve`: a unified diff from the policy that runs to the staged policy, of the owner's own files, with the `loads` and `gateway-ca` files after them. Each line of it is a line of a file. It is empty exactly when nothing waits.
_Avoid_: change list, summary

**Approval on use**:
A mark on a grant or on an ask rule, written in the caller's `grants` as `tool/secret: 15m`, `tool/secret: session`, `tool/secret: command`, `tool/secret: reason` or `tool/secret: reason 30m`. A call of a token that uses a marked grant waits for an approval on the phone, unless the token holds a live one. The proxy holds the call up to 30 seconds. After the approval, the token holds that grant for the time of the mark, or for the rest of its life with `session`. With `command`, only the calls that carry the same intent hold it, until the command ends; each other command asks again, and a call with no intent asks each time. With `reason`, the calls of each command of the token that gives the same reason hold it, until the token ends or for the time after `reason`; case and spaces of the reason do not count, a command with another reason asks again, and a call with no reason asks each time. With no answer the call gets 403, and the request stays open for its own 10 minutes, so a retry joins it, and a retry after the approval goes through. The request says if a command waits for it now, or when the last try was. With `command`, the request ends when its command ends. The mark applies to any token of the caller, a human's too. Making a mark weaker is an addition.
_Avoid_: elevation, step-up, unlock

**Open access**:
An approval on use that would let a call through now. The apps list the open accesses of each gateway, and "Close" ends one, so the next call asks again (ADR 0092). It is not open when its command or its token ended.
_Avoid_: live approval, active session, lease

**Intent**:
What one command tells the tool gateway about itself before it calls a tool: its command line, its folder, its reason and its session label. `vakhter run` and `vakhter aws credentials` register it when `VAKHTER_REASON` is set, and the gateway gives an ID. Each call of the command carries the ID after a `~` in its gateway token (`vkt_…~i7f3a#work`), or in the header `Vakhter-Intent` for the gateway's own AWS and SSH endpoints. A request for an approval on use shows the intent. The gateway also keeps which process the command is, to know when it ends (ADR 0091). An intent is kept in memory for 8 hours, and only the token that registered it can use it.
_Avoid_: context, justification

**Ask**:
The facts of one approval on use: who asks, for which secret, the command, the folder, the call, the reason, and what an approval gives. The gateway makes them safe to show and sends them to the apps next to the words that it writes from them. An approver signs the ask, or the words (ADR 0090).
_Avoid_: payload, request details

**Reason**:
Why a command runs, in the words of the agent: the value of `VAKHTER_REASON`. It is a claim, and the request for an approval on use shows it under "The agent says (not checked)". A call of an agent that uses a marked grant with no reason gets 403 at once, and no request goes to the phone. A human caller with no reason gets the request with "No reason given."
_Avoid_: justification, purpose

**Session label**:
The name of an agent session that a request for an approval on use shows after its harness: `VAKHTER_LABEL`, or else what the label command prints (`VAKHTER_LABEL_COMMAND`), or else the name of the tmux session of the harness's pane. Each intent carries it, so a new name counts at the next command. The token of the session also keeps the one of its issue, for a call with no intent. It is a claim.
_Avoid_: title, topic (for the label)

**Audit log**:
The record of each API call through the tool gateway: who called, which tool, which operation, and the result. It also records each change of the policy that the tool gateway applies, with the grants that changed, and each gateway token that was issued or revoked. It never holds a secret or a gateway token.
_Avoid_: access log, journal

**History**:
How each request to the owner ended on one gateway: approved, expired or cancelled, when, and by which device. It has the signed versions of the policy and the roster too. The vakhter apps join the histories of all gateways. It holds the last 500 entries, or fewer when many commands were long; the audit log is the full record.
_Avoid_: approval log, activity

**Gateway CA**:
The certificate authority of one tool gateway. It can sign certificates only for the hosts of the tools, so that the tool gateway can open the TLS of a caller. A phone root signs it; before there is one, the tool gateway makes it itself.
_Avoid_: root cert, MITM CA

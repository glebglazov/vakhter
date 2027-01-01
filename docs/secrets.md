# Secrets

A secret is the real token of a tool. It exists only in the memory of the
tool gateway. This page tells the four ways that a secret gets to a gateway,
what each way keeps at rest, and what an attacker gets when they break into
each part. It also tells how to set up the relay between two gateways.

A test runs the relay steps of this page on two gateways in one process
(`cmd/vakhter/secrets_guide_test.go`). The other commands are examples, and
the test does not run them.

## The four ways

Each secret source of the policy names who reads it, with `read_by` in
`sources.yaml`. There is no default ([ADR 0037](adr/0037-a-secret-source-names-who-reads-it-and-the-owner-loads-what-only-the-owner-reads.md)).

| Way | How the value gets to the gateway | At rest | After a restart | What you trust |
|---|---|---|---|---|
| The gateway reads (`read_by: gateway`) | The gateway reads 1Password with a service account, at each start and each policy change. | The secret zero: a file that only the system user `_vakhter` can read. | It loads by itself. | Root on the gateway, and each backup of its disk. |
| You load (`read_by: owner`) | `vakhter secrets load` reads 1Password with your own session and sends the values. One proof on the phone. | Nothing. | 503 until you load again. The phone gets a start notice after 30 seconds. | Your proof: without it, no process can put a value in the gateway. |
| Root hands over (handoff) | `sudo vakhter setup` and `sudo vakhter doctor --fix` take the values from the old gateway and give them to the new one. | Nothing. They pass only through the memory of root. | Only for a restart that root does for an upgrade. A crash loses them. | Root, which can read the memory of the gateway already. |
| Another gateway sends (relay) | The receiving gateway asks the sending gateway. After one proof, the sending gateway sends the values, signed and sealed. | Nothing. | The receiving gateway asks again by itself. | The sending gateway, which holds the secrets of the receiving gateway too. |

### The gateway reads

Use this way for a gateway that must start with no person present. The
gateway reads the secret source with a service account of 1Password. The
token of the service account is the secret zero. The gateway keeps it in a
file of its state folder, mode 0600, that only `_vakhter` can read
([ADR 0029](adr/0029-a-system-users-secret-zeros-are-files-only-it-can-read.md)).

A service account cannot read your Private vault. Put each secret of this
source in a Gateway vault, which the service account can read.

1. Set `read_by: gateway` on the source in `sources.yaml`.
2. Give the gateway the secret zero. The command reads it from stdin:

<!-- journey: skip an example: the relay steps below use read_by: owner -->
```sh
sudo vakhter source set personal
```

### You load

Use this way when nothing must be at rest. Set `read_by: owner` on the
source. You read 1Password with your own session, for example with Touch
ID, and the command sends the values to the gateway after one proof:

<!-- journey: skip an example: Getting started runs the load in setup -->
```sh
vakhter secrets load
```

After a rotation in 1Password, load each secret again. No restart is
necessary:

<!-- journey: skip an example: the test rotates no secret -->
```sh
vakhter secrets load --refresh
```

Each restart of the gateway takes the values away, unless root hands them
over. 30 seconds after a start, the phone gets a start notice with the count
of the secrets that are not loaded. Until you load them, a call that needs
one gets 503.

The load asks the 1Password app first. When Touch ID waits on a screen that
you cannot touch, for example because you use the terminal from your phone,
press Enter and type the account password. When op cannot reach the app, as
in a plain SSH session, the load asks for the password at once. It keeps the
session only in its own memory, and it signs out at its end
([ADR 0089](adr/0089-a-load-asks-the-1password-app-first-and-enter-changes-to-the-password.md)).

### Root hands over

`sudo vakhter setup` and `sudo vakhter doctor --fix` restart the gateway for
an upgrade. Before the restart, they ask the old gateway for the values of
the `read_by: owner` sources. After it, they give them to the new gateway.
The values pass only through the memory of that root process. The new
gateway takes a value only for a secret that its policy grants from the same
source and reference
([ADR 0039](adr/0039-root-hands-the-owner-secrets-across-a-restart-and-the-phone-hears-when-some-are-missing.md)).

This needs no proof, because root can already read the memory of the
gateway. A restart by other means, or a crash, is not a handoff: load
again, or let the relay send the values.

### Another gateway sends

Use this way for a second gateway, for example a server, where you do not
want to sign in to 1Password. The receiving gateway names the sending
gateway with `secrets_from`. The sending gateway loads the secrets of the
receiving gateway with its own load, holds them, and never serves them
([ADR 0046](adr/0046-one-gateway-sends-another-its-owner-secrets-after-one-proof.md)).

When the receiving gateway has owner secrets that are not loaded, it asks:

1. The receiving gateway makes an ask key, an X25519 key pair that lives
   only in its memory and only for this ask.
2. It sends the ask to the approval page of the sending gateway, signed
   with its gateway key. The ask holds the public half of the ask key.
3. The sending gateway shows a notice on the phone. It asks you to send the
   secrets to the receiving gateway.
4. You approve with one tap.
5. The sending gateway seals the values to the ask key, signs the message,
   and sends it to the approval page of the receiving gateway.

Each gateway takes a message only when the signature matches the gateway
key of the other gateway in its own policy, and when its time is within 5
minutes of its own clock. A send must carry the nonce of an open ask, and
the nonce closes at its first use. The receiving gateway takes a value only
for a secret that its policy grants from the same source and reference.

The sealed box means that a proxy, or a log where TLS ends, sees no value.
The private half of the ask key goes when the ask closes, so a recording of
the traffic and a later theft of a gateway key give no value
([ADR 0052](adr/0052-the-relay-seals-the-values-to-a-key-that-each-ask-makes.md)).

When the sending gateway does not answer, the receiving gateway asks again
after 30 seconds, then after double the wait each time, up to 10 minutes.

### Lead gateways

With `secrets_from`, only one gateway can send, so the others get nothing while
it is off. With lead gateways, two or more can send, and any of them is enough.
Lead gateways need the vakhter app, and the new version of vakhter and of the app
on each computer and device
([ADR 0104](adr/0104-any-lead-gateway-sends-secrets-and-the-receiver-checks-your-signature.md)).

```yaml
gateways:
  mac-1: {key: "ed25519:…", role: lead}
  mac-2: {key: "ed25519:…", role: lead}
  server: {key: "ed25519:…"}
```

- Run `vakhter secrets load --refresh` on each lead gateway before the first sync,
  also when it has its secrets already. It reads the secrets of all the gateways,
  and uses only its own for calls. Secrets from before the role have no load time,
  so an old value could replace a new one.
- Keep the clock of each lead gateway right. The newest load time wins.
- A gateway that misses secrets asks one lead gateway, and the next one when that
  one does not answer. You approve in the vakhter app.
- Your app signs the names of the secrets, who gets them, and an end time. The
  receiver checks this signature itself and takes the secrets once.
- A send is good for 24 hours. A gateway that is off gets its secrets when it is
  back in that time, with no second approval. The lead gateway that you
  ran the sync on must be on, with each secret of the send loaded.
- After a rotation, a lead gateway that was off does not replace the new value with its
  old one. A gateway that restarted and has no value can still get the old one, with a
  new approval.
- A sync leaves out a gateway that is not paired with the app, and says so.
- A gateway that is not a lead gateway refuses `vakhter secrets load`. Add
  `owner_load: allowed` to its entry to allow it.
- A policy has `role: lead` or `secrets_from`, not both.

A lead gateway that restarts can also get its secrets from the other one.

### Send rotated secrets to the other gateways

A gateway asks only when a secret is missing. After you rotate a secret, load
it on the sending gateway and start the relay from there:

<!-- journey: skip it needs the vakhter app, and these gateways use passkeys -->
```sh
vakhter secrets load --refresh
vakhter secrets sync
```

Each gateway that names this one in `secrets_from` then asks at once, and the
vakhter app shows one request for each. After your approval, the receiving
gateway replaces its values and sends a notice with their count.

The receiving gateway checks your approval itself before it replaces a loaded
secret. When it cannot, it takes only the secrets that it misses. This is so
when a gateway approves with passkeys, or runs an older vakhter
([ADR 0090](adr/0090-the-source-can-start-a-relay-and-the-asker-checks-the-approval-itself.md)).

From a lead gateway, the app shows one request for all the gateways, the other
lead gateways too. There, [`vakhter up --refresh`](using.md#update-every-computer-you-iphone-or-ipad)
does both commands with one approval.

An agent cannot run `vakhter secrets sync`.

`vakhter status` says for each receiving gateway if its secrets are in sync with
the sending gateway.

### Many wrong codes

For that line, the receiving gateway sends a code made from all its secrets, and
the sending gateway says if it is right. It is wrong after you rotated a secret,
until the sync. But somebody who stole the gateway key of the receiving gateway
can also send codes, to guess your secrets. So the sending gateway stops its
answers after 10 wrong codes in a minute. It warns you then, and after 100 in a
day, with a notice on the phone and a line in `vakhter status` for 7 days.

When you get the warning:

1. Think if a script ran `vakhter status` again and again while the secrets were
   not in sync. If so, run `vakhter secrets sync`. Nothing else is wrong.
2. If not, take the receiving gateway for one that somebody took over, and do
   what [Security](../SECURITY.md) says under "A server was taken over".
   First replace each secret that is short or that a person chose. Nobody can
   guess a long random token.
3. If you find no attack, it is a bug in vakhter. The lines with
   `secrets.compare` in the audit log of the sending gateway show when the
   codes came.

([ADR 0103](adr/0103-a-source-answers-few-wrong-codes-and-warns-the-owner.md))

## Keep a secret on some gateways only

The gateway with the least protection decides how safe a secret is. Give a
secret `gateways`, and only the gateways in the list load it
([ADR 0045](adr/0045-a-secret-names-the-gateways-that-load-it.md)). When the
policy lists more than one gateway, each secret must have this list, and
`vakhter policy stage` refuses a policy where one has none
([ADR 0071](adr/0071-with-more-than-one-gateway-each-secret-names-its-gateways.md)):

```yaml
tools:
  aws-admin:
    kind: aws
    secrets:
      admin:
        reference: "op://Dev/AWS/secret_access_key"
        access_key_id: AKIAEXAMPLE
        gateways: [mac]
```

A gateway name is the tailnet machine name of the gateway: `vakhter status`
shows it. A gateway that is not in the list never reads, holds or grants the
secret. A call to it there gets the refusal of a call with no grant.

## Say what a secret opens

A request on the phone names a secret as `tool/secret`. Give the secret a
`title`, and the request says in your words what it opens:

```yaml
      workbench:
        reference: "op://Dev/Workbench/private key"
        title: SSH to the workbench
```

The request then says `SSH to the workbench (ssh/workbench)`. A title is one
line of at most 60 characters. It gives no right, but a changed title waits for
your approval, so that no request shows words that you did not approve. Do not
write a secret in it. An older vakhter refuses a policy with a title, so run
`vakhter upgrade` first.

## Keep the 1Password password off a receiving gateway

By default, a gateway with `secrets_from` still allows `vakhter secrets
load`, so that it can work when the sending gateway is off. Set
`owner_load: refused` on its entry to turn this off. With lead gateways, this is
the default for each gateway that is not one. Then it refuses owner
values from `vakhter secrets load` and from `vakhter policy approve`, and its
owner secrets come only from the relay. Nobody types the 1Password password
on it.

## Set up the relay

These steps make the gateway `server` get its owner secrets from the gateway
`mac`, with `secrets_from` and passkeys. With the vakhter app, use
[lead gateways](#lead-gateways). Before you start:

- Each machine has a gateway, set up as in
  [Getting started](getting-started.md).
- Both gateways have one passkey address: your tailnet. Then one passkey on
  the phone signs on both
  ([ADR 0047](adr/0047-one-passkey-address-for-all-gateways-of-the-tailnet.md)).
  Give it to setup on each machine:

<!-- journey: skip the test sets up both gateways before the guide runs -->
```sh
sudo vakhter setup --approve-rp-id tail1234.ts.net
```

- Both gateways have the same policy source: the same files, for example
  from one dotfiles repository. With [the vakhter app](app.md#approve-a-policy),
  one approval gives the files to every gateway. With a passkey, stage and
  approve on each one.

On a server, run the commands of `server` over SSH.

### 1. Find the gateway keys (agent, on mac and on server)

Each gateway signs its relay messages with its gateway key. The policy
lists the public half of each key, so that each gateway can check the
other. On the Mac:

```sh
vakhter status
```

```output
gateway name: mac
gateway key: {{any}}
...
```

On the server:

<!-- journey: on server -->
```sh
vakhter status
```

```output
gateway name: server
gateway key: {{any}}
...
```

### 2. Name the gateways in the policy (you, on mac and on server)

Add the file `gateways.yaml` to the policy source. Put the gateway key of
`mac` in place of `MAC_KEY`, and the gateway key of `server` in place of
`SERVER_KEY`:

<!-- journey: on mac server, file ~/Library/Application Support/vakhter/policy.d/gateways.yaml -->
```yaml
gateways:
  mac: { key: "MAC_KEY" }
  server: { key: "SERVER_KEY", secrets_from: mac, owner_load: refused }
```

`secrets_from: mac` makes `server` ask `mac` for its owner secrets.
`owner_load: refused` makes `server` refuse a load of its own.

With two gateways in the policy, each secret must name the gateways that load
it. Leave `server` out for each secret that it does not need. In
`tools/github.yaml`:

<!-- journey: on mac server, edit ~/Library/Application Support/vakhter/policy.d/tools/github.yaml -->
```diff
-      you: { source: personal, reference: "op://Dev/GitHub/token" }
+      you: { source: personal, reference: "op://Dev/GitHub/token", gateways: [mac, server] }
```

### 3. Approve the policy on each gateway (you: phone ×2)

Stage the policy on the Mac. The whole change waits for your approval:

```sh
vakhter policy stage
```

```output
waiting:
--- /dev/null
+++ b/gateways.yaml
@@ -0,0 +1,{{n}} @@
+gateways:
+  mac:
+    key: {{any}}
+  server:
+    key: {{any}}
+    secrets_from: mac
+    owner_load: refused
--- a/tools/github.yaml
+++ b/tools/github.yaml
...
run vakhter policy approve to apply what waits
```

<!-- journey: taps 1 -->
```sh
vakhter policy approve
```

The phone shows:

```phone
policy approve on {{any}}: files {{hex}}
--- /dev/null
+++ b/gateways.yaml
...
```

```output
...
the policy is applied
```

A tap on the approval page of a gateway counts on that gateway only. So
approve on `server` too:

<!-- journey: on server -->
```sh
vakhter policy stage
```

```output
waiting:
--- /dev/null
+++ b/gateways.yaml
@@ -0,0 +1,{{n}} @@
+gateways:
+  mac:
+    key: {{any}}
+  server:
+    key: {{any}}
+    secrets_from: mac
+    owner_load: refused
--- a/tools/github.yaml
+++ b/tools/github.yaml
...
run vakhter policy approve to apply what waits
```

<!-- journey: on server, taps 1 -->
```sh
vakhter policy approve
```

```output
...
the policy is applied
```

With a vakhter app, you do this step once: one touch in the app approves the
policy on every gateway ([The vakhter app](app.md)).

### 4. Check the relay (you: sudo, phone ×1)

A restart takes the owner secrets of `server` away, and `server` asks `mac`
for them at once. Restart the gateway on `server`. On Linux:

<!-- journey: skip the test machines are Macs -->
```sh
sudo systemctl restart vakhter
```

On a Mac:

<!-- journey: on server, taps 1 -->
```sh
sudo launchctl kickstart -k system/dev.glebglazov.vakhter
```

The phone shows the notice of `mac`. Approve it:

```phone
Send 1 secret: personal 1 to server.

Asked by the gateway server, signed with its key.
```

A call on `server` now goes through with the secret that `mac` sent:

<!-- journey: on server, wait -->
```sh
export GH_TOKEN=vakhter://github
gh api user
```

```output
{"host":"api.github.com","path":"/user","you":"alex"}
```

From now on, after each restart of `server`, the phone asks you to send.

## What an attacker gets

This is about secret values. [Security](../SECURITY.md) has the rest: the policy,
the approvals and a lost device.

| If this is broken into | The attacker gets | The attacker does not get |
|---|---|---|
| A process that runs as you, for example an agent | Your gateway token, so calls with your grants on that machine. It can stage a policy. | A secret value. An approval, a load or a relay, which need a proof on the phone. |
| A stolen gateway token | Calls with the grants of its caller, through the proxy on loopback of that machine, until the token ends. A grant with an approval on use still asks the phone. | A secret value. A change of the policy. |
| Root on a gateway whose source is `read_by: gateway` | The secret zero, so each secret of the Gateway vault, also the ones that no policy grants. The loaded values in memory. | Your Private vault, which the service account cannot read. |
| Root on a gateway whose source is `read_by: owner` | The values that are loaded in memory now. | A value after the next restart, until you load again. Your 1Password session outside a load. |
| Root on the receiving gateway | The values that its policy grants it, in memory. | The secrets that `gateways` keeps on other gateways. Your 1Password session. The pages of what waits on `mac`, which answer only approver devices ([ADR 0053](adr/0053-only-an-approver-device-reads-the-pages-of-what-waits.md)). |
| Root on the sending gateway | The values in its memory: its own secrets, and the owner secrets that it holds for the receiving gateway. It can put other values into a send that you approve, and into the secrets that the receiving gateway misses. | The secrets that no policy grants to either gateway. |
| A backup of the disk | The secret zero of each `read_by: gateway` source. The gateway key. With it and access to your tailnet, it can guess the owner values at the sending gateway, 10 times a minute. This works only when all of them are weak, and it warns you. | Any owner value: it is never on a disk. |
| A recording of the relay traffic, and later a gateway key | Nothing: the ask key is gone after the send. | |

In short: `read_by: owner` keeps nothing at rest, and costs a tap after each
restart that is not a handoff. `read_by: gateway` starts alone, and keeps one
token of a service account at rest. The relay keeps nothing at rest on the
receiving gateway, and costs one tap after each of its restarts.

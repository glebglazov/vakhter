# Getting started

vakhter is a tool gateway. It keeps the secrets of your tools in memory, and
it adds them to the API calls of callers that hold only a gateway token: you
in your shell, and your agents. This guide takes you from nothing to a call
through the gateway, on one Mac.

The guide is for an agent first, and for a person second. A test runs every
command in it and compares the output (`cmd/vakhter/guide_test.go`), so the
commands and the output are those of the current code.

## How to read this guide

Each step has the same parts:

- A heading that names who does the step.
- Why the step is necessary.
- The exact commands, in a `sh` block.
- What success looks like, in an `output` block. `{{id}}`, `{{token}}` and
  the like are values that change on each run. A line `...` stands for lines
  that the guide leaves out.
- A check, usually `vakhter doctor`.

The heading names one of these:

- **agent**: an agent, or you, runs the command.
- **you: sudo**: you run the command and type your password.
- **you: phone ×N**: you run the command and approve N times on your phone.
- **you**: you do it by hand, for example an edit or a choice.

### For an agent

1. Run `vakhter doctor --json`. Its `next` is the next step, and its `who`
   says who does it: `agent`, `sudo`, `phone` or `person`.
2. Do the steps for `agent` yourself.
3. Give each `sudo`, `phone` and `person` step to the person, with its exact
   command from this guide. Do not try to do it yourself. An agent cannot
   give a proof, and it must not ask for the password.
4. Run `vakhter doctor --json` again. When `next` is `null`, the gateway
   works.

## Prerequisites

You need these before you start:

- **Go** 1.26 or later, to build vakhter.
- **Tailscale** on the Mac, with MagicDNS and HTTPS certificates on for your
  tailnet (in the admin console, on the DNS page). The approval page uses
  the tailnet name and its certificate.
- **A phone on the same tailnet**, with the Tailscale app. The phone holds
  the passkey that approves each change that adds rights.
- **1Password** and its CLI, `op`, with your tokens in it. It is the one kind
  of secret source today.

To check each one:

<!-- journey: skip the test has its own Go, Tailscale and 1Password -->
```sh
go version
tailscale status
op account list
```

`tailscale status` shows the Mac on the first line and the phone on
another line. `op account list` shows your 1Password account.

## 1. Build and install vakhter (you: sudo)

The command goes in `/usr/local/bin`, so that you and root find it on PATH.
Run this in a clone of the vakhter repository:

<!-- journey: skip the test runs the vakhter of its own build -->
```sh
make build
sudo make install
```

Later, `sudo vakhter setup` copies this program to
`/usr/local/libexec/vakhter`, and makes `/usr/local/bin/vakhter` a link to
the copy. The command and the gateway are then always the same version.

To install with no sudo, use `make install PREFIX=~/.local`, with
`~/.local/bin` on your PATH. After setup, `vakhter doctor` gives the command
that makes this file a link too.

Check: `vakhter doctor` runs, and it names the next step. It exits with
status 1 while a step is left.

<!-- journey: exit 1 -->
```sh
vakhter doctor
```

```output
...
✗ policy source: no policy source at /Users/alex/Library/Application Support/vakhter/policy.d
...
Next step (agent): vakhter init
...
```

## 2. Write a starter policy (agent)

The policy tells the gateway its tools, its secrets and its callers. `vakhter
init` writes a starter policy: one secret source that you read, a human
caller named for you, the agent caller `coding`, and one tool, GitHub.

```sh
vakhter init
```

```output
wrote a starter policy to /Users/alex/Library/Application Support/vakhter/policy.d, with the human caller alex and the agent caller coding
set the reference of your GitHub token in /Users/alex/Library/Application Support/vakhter/policy.d/tools/github.yaml, then run:
  sudo vakhter setup
```

Check: `vakhter doctor`.

## 3. Set the reference of your GitHub token (you)

A reference tells the gateway where the secret is in 1Password. It is a
pointer, not a secret. In 1Password, open the item of your GitHub token and
copy the reference of its field (`op://vault/item/field`). Put it in
`tools/github.yaml` of the policy:

<!-- journey: edit ~/Library/Application Support/vakhter/policy.d/tools/github.yaml -->
```diff
-      you: { source: personal, reference: "op://Private/GitHub/token" }
+      you: { source: personal, reference: "op://Dev/GitHub/token" }
```

Check: `vakhter doctor`.

## 4. Choose who reads the secrets (you)

The secret source `personal` in `sources.yaml` has `read_by: owner`. There
are two choices:

- **owner** (the default): you read 1Password with your own session, and
  vakhter sends the values to the gateway. Nothing is kept at rest. After
  each restart of the gateway, you load the secrets again with one tap.
- **gateway**: the gateway reads 1Password by itself with a service account.
  The token of the service account is the secret zero, and the gateway keeps
  it at rest. A restart needs no tap.

[Secrets](secrets.md) tells the four ways that a secret gets to a gateway,
and what each one protects against. To use the gateway choice, set
`read_by: gateway` in `sources.yaml`. After step 5, give the gateway its
secret zero. The command reads it from stdin:

<!-- journey: skip the guide keeps read_by: owner -->
```sh
sudo vakhter source set personal
```

## 5. Set up the gateway (you: sudo, phone ×3)

Setup installs the gateway as a system service and starts it. Then it asks
the phone three times:

1. Say how you want to approve. Type `1` for the vakhter app, which you must
   have on an iPhone or iPad ([The vakhter app](app.md)). This guide types `2`,
   for a passkey. Open the link on the phone, or scan the code. Then setup asks
   if the address is your phone: type `y`.
2. Issue a gateway token for you.
3. Load your secrets.

Setup also trusts the gateway CA in your login keychain, makes the shims, and
installs the upgrader, a root job that installs the vakhter releases that you
sign on an iPhone or iPad ([Security](../SECURITY.md#the-upgrader-runs-as-root)).

<!-- journey: taps 3, type 2, type y -->
```sh
sudo vakhter setup
```

```output
✓ tailnet name mac.tail1234.ts.net, address 100.64.0.1
...
+ gateway running
...
How do you want to approve on this gateway?
  1  with the vakhter app on your iPhone or iPad
  2  with a passkey, on a web page
...
Open this link on the phone, or scan the code:
https://mac.tail1234.ts.net:7843/enroll/{{id}}
[QR code]
The passkey came from 100.64.0.31. Is this your device? [y/N] enrolled the passkey phone from 100.64.0.31
100.64.0.31 is the approver device phone
+ passkey enrolled
...
+ token for alex
...
+ upgrader, which installs the releases that you sign
+ gateway CA trusted in the login keychain
+ shims gh, npm in /Users/alex/Library/Application Support/vakhter/shims
+ agent shims claude, codex, opencode, pi in /Users/alex/Library/Application Support/vakhter/agent-shims
...
✓ 1 loaded. They stay loaded until the gateway restarts.

Setup is done. Add this line to your shell profile (~/.zshrc, or ~/.bashrc
with bash in place of zsh): it puts the shims first on PATH and sets your
token, except in an agent session:
  eval "$(vakhter shell-init zsh)"
...
```

Check: `vakhter doctor`.

## 6. Add the profile line (agent)

The profile line puts the shims first on PATH, and sets your gateway token in
your shell. In an agent session, it does not set your token. Add it to your
profile, then run it in this shell. With bash, use `~/.bashrc` and `bash`.

```sh
echo 'eval "$(vakhter shell-init zsh)"' >> ~/.zshrc
eval "$(vakhter shell-init zsh)"
```

Check: `vakhter doctor`.

## 7. Make your first call (you)

A caller holds a token reference, `vakhter://github`, in place of the token.
The `gh` shim fills it with your gateway token, and the gateway puts the
GitHub token in the call.

```sh
export GH_TOKEN=vakhter://github
gh api user
```

```output
{"host":"api.github.com","path":"/user","you":"alex"}
```

## 8. Teach your agents (agent)

vakhter has a skill for agents. It tells them how to run a command through
the gateway, how to give a reason, and what to do when the gateway refuses a
call. Install it for the agents of your user:

```sh
vakhter skill install
```

```output
wrote /Users/alex/.agents/skills/vakhter/SKILL.md
```

With a `~/.claude` folder, the skill also goes in `~/.claude/skills`. An agent
that runs now can need a new session to see it.

Check: `vakhter doctor`.

## 9. Make a call as an agent (agent, you: phone ×1)

Start your agent harness as usual, for example `claude`. Its agent shim
starts it as an agent session, with its own gateway token. The starter
policy marks `github/you` for agents: the first call waits for your approval
on the phone, and the approval holds for 15 minutes.

The agent tells you why it calls in `VAKHTER_REASON`. The agent runs:

<!-- journey: agent, taps 1 -->
```sh
VAKHTER_REASON='read my GitHub login' gh api user
```

The phone shows:

```phone
claude asks for github/you
...
Call: GET api.github.com/user

The agent says (not checked): read my GitHub login

Approve, and this session may use github/you for 15m.
```

When you approve, the call goes through:

```output
{"host":"api.github.com","path":"/user","you":"alex"}
```

## 10. Check the gateway (agent)

Every check passes, and there is no next step:

```sh
vakhter doctor
```

```output
✓ policy source: the gateway has its policy
...
✓ token known to the gateway: alex, {{n}} days left
...
Every check passed.
```

## 11. Add a tool with a new host (you: phone ×1)

A new tool goes in its own file in `tools/`. This one is an example API at
`api.example.test`:

<!-- journey: file ~/Library/Application Support/vakhter/policy.d/tools/example.yaml -->
```yaml
tools:
  example:
    hosts: [api.example.test]
    header: Authorization
    secrets:
      you: { source: personal, reference: "op://Dev/Example/token" }
```

Give yourself a grant for it, in `callers/alex.yaml`:

<!-- journey: edit ~/Library/Application Support/vakhter/policy.d/callers/alex.yaml -->
```diff
-    grants: { github: you }
+    grants: { github: you, example: you }
```

Stage the change. An addition of rights waits for a proof. vakhter prints
what waits as a diff of your policy files, as `git diff` prints it:

```sh
vakhter policy stage
```

```output
waiting:
--- a/callers/alex.yaml
+++ b/callers/alex.yaml
...
+      example:
+        - you
...
--- /dev/null
+++ b/tools/example.yaml
@@ -0,0 +1,{{n}} @@
+tools:
+  example:
+    hosts:
+      - api.example.test
+    header: Authorization
+    secrets:
+      you:
+        source: personal
+        reference: op://Dev/Example/token
run vakhter policy approve to apply what waits
```

Approve it. One tap applies the policy, loads the new secret, and makes a
new gateway CA that covers the new host. The new CA waits beside the old one,
so nothing that runs now breaks:

<!-- journey: taps 1 -->
```sh
vakhter policy approve
```

The phone shows the same diff. After it come two files that are not in the
policy folder: `loads`, the secrets that the tap loads, and `gateway-ca`,
the CA that the tap makes. The SHA-1 of the new CA does not exist before the
tap:

```phone
policy approve on {{any}}: files {{hex}}
...
+++ b/tools/example.yaml
...
--- /dev/null
+++ b/loads
@@ -0,0 +1,1 @@
+example/you: personal
--- a/gateway-ca
+++ b/gateway-ca
@@ -1,3 +1,4 @@
-sha1: {{id}}
+sha1: (made after the tap)
 covers:
+  - api.example.test
   - api.github.com
...
```

```output
...
the policy is applied
✓ 1 secrets loaded. They stay loaded until the gateway restarts.
new gateway CA (SHA-1 {{any}}): /Library/Application Support/vakhter/public/next-ca/ca.pem
it waits beside the old one, and calls to the new hosts fail until then: run vakhter ca trust
...
```

Start to use the new CA. macOS asks you to trust it. After this step, each
program that `vakhter run` started must start again, because it trusts only
the old CA:

```sh
vakhter ca trust
```

```output
new gateway CA (SHA-1 {{any}}): /Library/Application Support/vakhter/public/next-ca/ca.pem
trusted in the login keychain
old CA kept in /Library/Application Support/vakhter/state/old-ca/{{any}}
old CA removed from the login keychain
...
```

Call the new tool. `vakhter run` fills the token reference for a program
that has no shim:

```sh
export EXAMPLE_TOKEN=vakhter://example
vakhter run -- sh -c 'curl -sSf -H "Authorization: Bearer $EXAMPLE_TOKEN" https://api.example.test/v1/me'
```

```output
{"host":"api.example.test","path":"/v1/me","you":"alex"}
```

Check: `vakhter doctor`.

## Next

- [Using vakhter](using.md): daily use, and what to do on each error.
- [The vakhter app](app.md): approve on an iPhone or iPad.
- [Secrets](secrets.md): how a secret gets to a gateway.
- `vakhter help` lists every command.

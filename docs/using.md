# Using vakhter

This guide comes after [Getting started](getting-started.md). The gateway
runs, you have your token, and the shims are on PATH. Here you find the
tasks of daily use, and the fix for each error.

The examples use the names of the first guide: the human caller `alex`, the
agent caller `coding`, the tool `github`, and the tailnet name
`mac.tail1234.ts.net`. Put your own names in their place.

Each task tells who does it:

- **agent**: an agent, or you, runs the command.
- **you: sudo**: you run the command and type your password.
- **you: phone**: you run the command and approve on your phone.

An agent gives each `sudo` and `phone` step to the person, with its exact
command. An agent cannot give a proof.

## Give a program a secret (agent)

A program gets a token reference in place of a secret. A token reference is
a whole env value, for example in a project's `.envrc`. It is a pointer, not
a secret, so it can go in a file:

| Value | `vakhter run` gives the program |
|---|---|
| `vakhter://github` | your gateway token. The grant has one secret. |
| `vakhter://github#work` | your gateway token with the pick `#work`. |
| `vakhter://alex@github#work` | `alex:TOKEN%23work`, the `user:token` pair that git and Bundler send as Basic auth. |

```sh
export GH_TOKEN=vakhter://github#work
```

`vakhter policy show --as alex` lists the tools and the secret names that
you can use.

Outside `vakhter run` and the shims, a token reference is only a string, and
the API refuses it.

## Run a program through the gateway (agent)

`vakhter run` fills each token reference with your gateway token. It also
sets `HTTPS_PROXY`, `SSL_CERT_FILE` and `NODE_EXTRA_CA_CERTS`, so the HTTPS of
the program goes through the gateway and trusts the gateway CA:

```sh
vakhter run -- sh -c 'curl -sSf -H "Authorization: Bearer $GH_TOKEN" https://api.github.com/user'
```

A shim does the same for one command, with no `vakhter run` in front. Setup
makes shims for `gh` and `npm`. To change the list, give every name you
want. `shims sync` removes the shims that are not in the list:

```sh
vakhter shims sync gh npm git bundle
```

When the gateway does not answer, a shim runs the command plain. Then the
API gets the token reference and refuses it.

## Work as an agent (agent)

An agent shim starts a harness as a new agent session. Setup makes agent
shims for `claude`, `codex`, `opencode` and `pi`. The agent shim sets
`VAKHTER_SESSION` and removes `VAKHTER_TOKEN`, so the agent never holds your
token. To change the list:

```sh
vakhter shims sync --agent claude codex
```

In the session, `vakhter run` and the shims get a token of the caller
`coding` for that session, with no proof. The token ends after the
`session_ttl` of `coding` with no call. The next command gets a new one by
itself. Claude Code with no agent shim is also an agent session, because it
sets `CLAUDECODE=1` and `CLAUDE_CODE_SESSION_ID`.

These variables tell the person about the agent's call:

- `VAKHTER_REASON` tells why the command runs. The phone shows it in
  quotation marks, because nobody checks it.
- `VAKHTER_LABEL` names the work. It is the first line of the request on the
  phone.
- `VAKHTER_LABEL_COMMAND` is a shell command that prints the name. vakhter runs
  it for each command that gives a reason, so a name that changes in another
  tool is always the newest one. It has 1 second, and only its first line
  counts. Set it once in your shell settings, not in the agent.

`VAKHTER_LABEL` wins over `VAKHTER_LABEL_COMMAND`. With neither, or when the
command prints nothing, the phone shows the name of the tmux session.

```sh
VAKHTER_REASON='read the open PRs of this repository' gh pr list
```

An agent can:

- run commands through the shims and `vakhter run`;
- read the policy with `vakhter policy show`;
- edit the policy source and stage it with `vakhter policy stage`.

An agent cannot:

- approve a policy change, issue a human token, or load the secrets of a
  source that the owner reads. Each needs a proof of yours.
- run `sudo`. It must not ask for the password.

## Teach your agents to use vakhter (agent)

vakhter has a skill for agents: how to run a command, how to give a reason, and
what to do when the gateway refuses a call. Install it as yourself, without
sudo, on each computer where agents run:

```sh
vakhter skill install
```

It writes `~/.agents/skills/vakhter/SKILL.md`, and the same file in
`~/.claude/skills` when you have a `~/.claude` folder. When one folder is a link
to the other, it writes the file once.

The skill fits the vakhter that you have. After an upgrade, `vakhter doctor`
says when the installed skill is old. Run the command again to replace it.

The command does not replace a file that you changed: it says so, and exits with
status 1. Put your own rules in another file, for example your `AGENTS.md`. To
get the skill of vakhter back, move your file away and run the command again.

With Node, `npx skills` is the other way. It downloads the newest skill of the
repository, which can be newer than your vakhter:

```sh
npx skills add glebglazov/vakhter -g
```

Use one of the two ways. `vakhter skill install` does not replace a skill from
`npx skills` that has another text, and `vakhter doctor` cannot tell its age.

## Approve a call on use (you: phone)

Each secret that a caller may use has one entry in its `grants`, with the whole
rule of that secret:

- `free`: each call goes through with no approval.
- a mark, such as `15m`: each call asks for your approval before a token uses
  the secret.
- a map with a `default` and rules: each rule names some calls, and says that
  they ask (a mark) or that the gateway refuses them (`deny`). The `default` is
  for all other calls.

```yaml
callers:
  coding:
    kind: agent
    session_ttl: 8h
    grants:
      github/you: 15m
      aws/admin: reason 30m
      openai/work: free
      github/work:
        default: free
        POST /orgs/*/repos: command
        POST /graphql createRepository: command
        POST /repos/*/*/transfer: deny
```

A secret with no entry is not granted. An entry with no rule is an error, so
that no secret is free by accident. When a rule has a mark, the `default` must
be `free`. A `default` with a mark can have `deny` rules only. The form of a
rule is in "Refuse some calls of a grant" below. Rules are for `http` tools
only.

The marks are:

- a duration, for example `15m`: after the approval, the token holds the
  grant for that time.
- `session`: the token holds the grant until it ends.
- `command`: only the calls of the same command hold the grant, until the
  command ends. Each other command asks again. A process that the command
  leaves behind asks each time. A call with no `VAKHTER_REASON` has no intent, so it
  asks each time.
- `reason`, or `reason` with a duration, for example `reason 30m`: the
  commands of the token that give the same reason hold the grant, until the
  token ends or for that time. A command with another reason asks again.
  Case and spaces do not count, and any other change of the words does. A
  call with no `VAKHTER_REASON` asks each time.

Use `command` or `reason` for wide grants. With `reason`, you approve a
purpose, not a command: tell the agent to give the purpose of its task as
the reason, with the same words for each command of the task. The reason is
a claim, so the mark keeps the agent in line with what you approved, and
does not stop an agent that lies.

The mark applies to every token of the caller, a human token too.

An approval of a rule holds only for the calls of that rule, for the time of
its mark. A call of another rule of the grant asks again. When a call matches
more than one rule, the rule with the strictest mark asks, so one call asks
once. A GraphQL rule also asks when the gateway cannot read the body: larger
than 1 MiB, compressed, or not JSON. You see the call on the phone and decide.

The app shows a card with the work, the access, the reason and the whole command:
see [Read a request](app.md#read-a-request). The page for a passkey, and an app
from before the card, show the same facts as text:

```
claude · review-bot asks for github/you

Command (seen by the gateway): gh pr list
Folder: /Users/alex/src/app
Session: claude-1f0c...
Call: GET api.github.com/graphql

The agent says (not checked): read the open PRs of this repository

Approve, and this session may use github/you for 15m.
```

The command is there as a shell takes it: whole, with its quotes and its line
breaks. Each further line of it starts with `|`. After 4,000 characters the
request says how many are missing.

The gateway holds the call for 30 seconds. When you approve in that time, the
call goes through. When you do not, the call gets 403, and the request stays
open on the phone for 10 minutes. A retry in that time sends no new request,
and a retry after you approve goes through.

The request says if a command waits for you now. When none waits, it says so and
shows the time of the last try: your tap then lets the next try in. The apps
change this line by themselves. The approval page shows it as it was when the
page loaded.

With the mark `command`, the request ends when its command ends, because an
approval lets no other command through. The gateway sees the end about one
second later. When it cannot see the command, the request ends after the last
call that waits on it.

An agent with no `VAKHTER_REASON` gets 403 at once, and the phone gets
nothing. A human caller with no reason gets a request that says "No reason
given."

The audit log names the command and the reason of each call that uses an
approval on use, in `command` and `because`. A call that uses an approval that
is already open has its own command there, not the command that you approved.
A call with no `VAKHTER_REASON` has no intent, so its line has neither of them.
A gateway token in the command or in the reason shows as `vkt_[vakhter]`. The
gateway cannot find other secrets that a caller writes in its command.

## Refuse some calls of a grant (you: phone)

A grant can refuse the calls that its secret could make but the caller must
not. Write each one as a rule with `deny`, at the secret in `grants`. This
keeps an agent from transferring a GitHub repository with the same token that
it uses for all other work:

```yaml
callers:
  coding:
    kind: agent
    grants:
      github/work:
        default: free
        POST /repos/*/*/transfer: deny
```

A rule is `METHOD /path`, or `METHOD /path field` for a GraphQL endpoint:

- METHOD is an HTTP method in capitals, such as `POST`, or `*` for any. Put a
  rule that starts with `*` in quotes, as YAML needs: `"* /user/keys": deny`.
  `vakhter policy stage` refuses a method that does not exist, such as `PSOT`.
  It cannot find a typo in the path.
- Each `*` in the path is one whole segment: `/orgs/*/repos` matches
  `/orgs/acme/repos`, and not `/orgs/acme/repos/x`. Case does not count.
- The field is a GraphQL field name. The rule refuses each call whose
  document names it anywhere, also as an alias or in a fragment. It also
  refuses a call whose body the gateway cannot read: larger than 1 MiB,
  compressed, or not JSON.

A refused call gets 403 and a line in `vakhter audit`, and it does not go
upstream or to your phone: the gateway checks the deny rules before the ask. Rules are for `http` tools only. A new rule
waits for `vakhter policy approve`, as each change does. `vakhter policy show` lists the rules, and
`vakhter policy show --as coding` shows them on the line of each host.

`vakhter policy stage --removals-now` applies a new deny rule, a new ask rule and
a stricter mark at once, on this gateway. It does not apply a grant that changes
from a mark to a map, or back.

The rules cover only the calls that they name. When an API has another
way to do the same thing, add a rule for it too
([ADR 0069](adr/0069-a-grant-may-deny-listed-operations.md),
[ADR 0070](adr/0070-a-grant-may-ask-before-the-calls-that-its-rules-name.md)).

## Change the policy (agent, you: phone)

The policy source is the folder that `vakhter init` wrote,
`~/Library/Application Support/vakhter/policy.d` on a Mac. Edit the files
there. Never edit the state folder of the gateway. Then stage the folder:

```sh
vakhter policy stage
```

Nothing changes yet. The output shows what waits, as the diff that `git diff`
prints ([ADR 0079](adr/0079-a-staged-policy-waits-whole.md)).

To take a right away at once, for example after a leak, add `--removals-now`:

```sh
vakhter policy stage --removals-now
```

It applies what only takes rights away, on this gateway only and with no
approval. Approve the staged files too. Else the next policy version can give
the right back, and the app says so.

Approve what waits:

```sh
vakhter policy approve
```

With [the vakhter app](app.md#approve-a-policy), one approval changes every
gateway. On the web page, a tap changes this gateway only.

Check the result. `--as` shows what the calls of one caller get:

```sh
vakhter policy show --as coding
```

A policy that is not valid is refused at stage. The error names the file,
and the old policy keeps running.

### Add a secret

1. Put the secret in 1Password, and copy the reference of its field
   (`op://vault/item/field`).
2. Add the secret under its tool, in `tools/github.yaml`:

   ```yaml
   work: { source: personal, reference: "op://Dev/GitHub work/token" }
   ```

3. Add it to `grants` of the caller, in `callers/alex.yaml`: `github/work: free`.
   A caller with grants to more than one secret of a tool needs a pick in each
   call.
4. Stage and approve. The approval also loads the new secret.

### Add a tool

A new tool goes in its own file in `tools/`, with its `hosts`, the `header`
that carries the secret, and its `secrets`. A host is in one tool only.
[Getting started, step 11](getting-started.md#11-add-a-tool-with-a-new-host-you-phone-1)
shows a full example.

The gateway CA signs only for the hosts of the policy. Your iPhone or iPad signs
a new CA for each computer, with the same touch that approves the policy. Each
Mac must trust the device first, one time
([Sign the gateway CAs with your iPhone or iPad](app.md#sign-the-gateway-cas-with-your-iphone-or-ipad)).
Then a new host needs no command and no restart.

If no device signs the CAs yet, the approval makes a new CA beside the old one. On
Linux it works at once. On a Mac, run this on each Mac:

```sh
vakhter ca trust
```

It trusts the new CA in your login keychain, starts to use it, and removes the old
one. Until then only the calls to the new host fail. Then restart each program
that `vakhter run` started before. It trusts only the old CA.

### Add a grant

Add `tool/secret: free` to `grants` of the caller, then stage and approve. To
make it ask for an approval on use, write a mark in place of `free`, for example
`tool/secret: 15m`.

## Renew your token (you: phone)

A human token lives 30 days. `vakhter doctor` and `vakhter shell-init` warn
3 days before it ends. Issue a new token:

```sh
vakhter token issue --as alex
```

The phone asks you to approve. The command writes the token to
`~/Library/Application Support/vakhter/alex.token` (`~/.config/vakhter` on
Linux), and prints only the path. The token is never on the screen. Load it
in the shell that runs:

```sh
eval "$(vakhter shell-init zsh)"
```

`vakhter token list` shows each token and when it ends.
`vakhter token revoke --as NAME` revokes every token of a caller, with no
proof.

## Update every computer (you: iPhone or iPad)

One command does all that waits, and you approve it once. First get the newest
version of your policy files on this computer, for example with `chezmoi update`.
vakhter does not merge the files of two computers. Stage them if your setup does
not do it. Then run this as yourself, without sudo, on a Mac that is a
[lead gateway](secrets.md#lead-gateways):

```sh
vakhter up
```

1. It looks what is missing on each computer. It builds the newest vakhter,
   as [`vakhter upgrade`](#upgrade-vakhter-you-iphone-or-ipad) does, and reads
   the missing secrets from 1Password.
2. It prints a code of 16 characters and each part of the approval: the new
   vakhter, the policy change, and the secrets with the gateways that get them.
   The app shows the same.
3. Compare the code, then approve. You approve all the parts or none.
4. Each computer gets its parts. One that is off gets the policy and the new
   vakhter when it is back, and the secrets when that is in 24 hours.

It says `nothing waits` only when each computer answered and all of them are up to
date. It does not see policy files that you did not stage. Else it names what is open: a computer that is off or not paired, a request on your phone,
a secret that is missing, a policy change or a new vakhter that is not there yet. When something failed, run it
again: it asks only for what is left.

It tests each secret before you approve, as far as the policy lets it: an SSH key
must be the key of its `public_key`, and an MFA seed must give a code. It names one
that is wrong in the terminal before you approve, sends it to no computer, and keeps
the good one that it has. The app shows it too when you approve a policy change or a
load, but not when only secrets go to another computer. When the new policy cannot
use the value that works now, for example because you changed its `public_key`, the
approval says that the secret stops. Then do not approve: correct the value in
1Password first. When a gateway reads the source itself, it reads the secret again
after you approve, and the approval says that.

After you changed a secret in 1Password, read each one again and send it:

```sh
vakhter up --refresh
```

It leaves a source as it is that a gateway reads itself. For that one, run this on
each computer that reads it:

```sh
vakhter secrets load --refresh SOURCE
```

To leave vakhter itself as it is, which also needs no git, Go or Xcode:

```sh
vakhter up --no-release
```

- When your policy uses a field that only the new vakhter knows, this gateway
  refuses to stage it. Run `vakhter up`, stage the policy, and run `vakhter up`
  again.
- When `vakhter status` says that another gateway holds other secrets, the command
  cannot know which value is newer. It tells you to use `--refresh`.
- A Mac cannot approve a new vakhter or a new host. Without them, the vakhter app
  on a Mac can approve it.
- With passkeys and no app, use the commands below. An agent cannot run
  `vakhter up`.

## Load the secrets after a restart (you: phone)

A source with `read_by: owner` keeps no secret at rest. After a restart of
the gateway, its secrets are not loaded, and a call that needs one gets 503.
30 seconds after the start, the phone gets a notice, from the approval page and
from [the app](app.md#notices). Load them with one tap:

```sh
vakhter secrets load
```

After you rotate a secret in 1Password, load every granted secret again.
This needs no restart:

```sh
vakhter secrets load --refresh
```

When other gateways get their secrets from this one, send them the new values
too. You approve in the app, once from a [lead gateway](secrets.md#lead-gateways):

```sh
vakhter secrets sync
```

`sudo vakhter setup` and `sudo vakhter doctor --fix` hand the loaded secrets
to the new gateway (the handoff), so they need no load. [Secrets](secrets.md)
tells how secrets get to a gateway, and how one gateway sends them to
another (the relay).

## Upgrade vakhter (you: iPhone or iPad)

Upgrade every gateway before you stage a policy that uses a new field. An
old gateway refuses a field that it does not know. On a computer with git and
Go, run this as yourself, without sudo:

```sh
vakhter upgrade
```

1. It gets the newest commit of vakhter in a new clone, and builds a program
   for each kind of computer that you have. On a Mac with the vakhter app and
   Xcode, it also builds the app.
2. It prints a code of 16 characters and the changes. The app on your iPhone or
   iPad shows the same request.
3. Compare the code, then approve. A Mac cannot approve a release.
4. Each computer checks your signature and installs the program. The command
   shows the result of each one:

```text
Release 4 is signed. Each computer installs it now:
✓ mac: runs commit 1a2b3c4 of 2026-12-27 16:00:00
✗ server: release 4 (1a2b3c4) did not start, so the old program runs again: ...
```

Each Mac that has the vakhter app gets the new one too, when both have the same
Apple team and app ID. The app closes and opens again. With another app ID, the
result line says so and the old app stays: run `make install-mac` once on that Mac
with the `apple/Local.xcconfig` of the Mac that builds, and pair it again. To
leave the app out, add `--no-app`.

When the code of the iPhone app changed, the command then uploads that app to
[TestFlight](app.md#with-testflight-and-no-cable), from a Mac with the vakhter
app. Install it on each iPhone and iPad in the TestFlight app. If you do not use
TestFlight, add `--no-testflight`.

The loaded secrets stay. While a computer tries the new program, at most 90
seconds, its gateway keeps no change, so a command or an approval can fail:
try it again after that. When the new gateway does not answer, the computer
puts the old one back.

A computer that is off gets the release from another gateway when it is back.
You can stop the command after you approve, and the upgrade goes on.
`vakhter status` shows the result later. An agent cannot run this command.

To build another repository, or the commit that a clone of yours has checked
out, name it. Open changes in that folder do not go into the release:

```sh
vakhter upgrade --from ~/src/vakhter
```

### Upgrade one computer by hand (you: sudo)

A computer needs this once, before it has an upgrader. It is also the way out
when the upgrader does not work. In a clone of the vakhter repository on that
computer:

```sh
make build && sudo bin/vakhter setup
```

Setup installs the program and the upgrader, and keeps the loaded secrets (the
handoff). When that computer has no Go, build the program on another one and
copy it, for example for Linux:

```sh
GOOS=linux GOARCH=amd64 go build -trimpath -o vakhter-linux ./cmd/vakhter
```

Setup loads the secrets that you read with 1Password. On a Mac, the
1Password app asks for Touch ID in a window on the Mac screen. If you use the
terminal from away from the Mac, for example from your phone, press Enter when
the load waits for the app. Then op asks for your 1Password account password on
the terminal. To never ask the app, run `sudo vakhter setup --password-signin`.
The session stays only in the memory of the load, and the load signs out at its
end.

`sudo vakhter setup` makes `/usr/local/bin/vakhter` a link to the installed
program. `vakhter doctor` names each other copy of vakhter on your PATH,
because an upgrade does not change it, and gives the command that makes it a
link.

## Errors

The gateway answers a refused call with a `vakhter:` message. The CLI starts
its errors with `vakhter:` too. In the table, `TOOL`, `SECRET`, `NAME`,
`VAR`, `VALUE`, `FILE`, `ERROR` and `SOCKET` stand for the values in the
message. `vakhter audit -n 20` shows the reason of each refused call. It
never holds a gateway token, or the secret that the gateway adds to a call.

| Error | Cause | Fix |
|---|---|---|
| 401 `vakhter: a valid gateway token is required` | The call has no gateway token, or the token ended, or it was revoked, or its caller is not in the policy. The audit log says which: `unknown gateway token`, `expired gateway token`, or `caller not in policy`. | `vakhter token issue --as alex`, then `eval "$(vakhter shell-init zsh)"`. An agent runs the command again, through a shim or `vakhter run`. |
| `vakhter: the token of NAME has ended; get a new one with: vakhter token issue --as NAME` | Your human token is older than 30 days. | `vakhter token issue --as NAME` |
| `vakhter: VAKHTER_TOKEN is not set` | The env has a token reference, and the shell has no token. | `eval "$(vakhter shell-init zsh)"`. Put the line in your profile. |
| `vakhter: VAR: "VALUE" is not a token reference: ...` | The env value of VAR starts with `vakhter://` and has a wrong form. | Use `vakhter://TOOL`, `vakhter://TOOL#SECRET`, or `vakhter://USER@TOOL#SECRET`. |
| 403 `vakhter: this caller has no grant for this tool` | The policy gives the caller no grant for the tool. | Add the grant, then `vakhter policy stage` and `vakhter policy approve`. |
| 403 `vakhter: this caller has no grant for secret SECRET of tool TOOL` | The pick after `#` is not in the grant. | Fix the pick, or add the secret to the grant. `vakhter policy show --as NAME` lists the grants. |
| 403 `vakhter: this caller may use several secrets of tool TOOL; add one to the gateway token: #SECRET or #SECRET` | The grant has more than one secret, and the call has no pick. | Use `vakhter://TOOL#SECRET` in the env. |
| 403 `vakhter: TOOL/SECRET needs your approval, and an agent must say why: set VAKHTER_REASON to the purpose of your task, with the same words for each command of that task, and run the command again` | An agent used a marked grant with no reason. No request went to the phone. | `VAKHTER_REASON='<purpose of the task>' CMD` |
| 403 `vakhter: caller NAME may not use TOOL/SECRET for this call: deny rule RULE` | A deny rule of the grant refuses the call. | Do the work in another way, or as another caller. To allow the call, remove the rule, then stage and approve. |
| 403 `vakhter: TOOL/SECRET needs an approval: the request waits on the owner's phone for N more minutes. …` | Nobody approved in the 30 seconds that the gateway holds the call. | Approve on the phone, then run the command again. |
| 403 `vakhter: TOOL/SECRET needs an approval, and nobody gave it in time. The request ends with this command. …` | The same, for the mark `command`. | Run the command again, and approve the new request in 30 seconds. |
| 403 `vakhter: TOOL/SECRET needs an approval, and the request ended with no answer. …` | The request ended with no approval. | Run the command again, and approve the new request. |
| 403 `vakhter: TOOL/SECRET needs your approval: no approval can be asked: nobody can approve here yet (sudo vakhter setup)` | The gateway has no app and no passkey. | `sudo vakhter setup` |
| 503 `vakhter: the secret of this grant is not loaded` | The gateway restarted, and the secrets of a `read_by: owner` source are not loaded. | `vakhter secrets load` |
| 403 `vakhter: this host is no longer a host of a tool; connect again` | The policy changed while the program kept its connection. | Run the program again. |
| The program reports a TLS or certificate error. | The program does not trust the gateway CA. It runs with no `vakhter run` and no shim, or `vakhter run` started it before a new CA. | Run it as `vakhter run -- CMD`. Restart it after each new CA. `vakhter doctor` checks that you trust the CA. |
| `restart each program that vakhter run started, ...` | The gateway uses a new CA. | Restart those programs, for example each agent session. |
| `vakhter: the policy is approved, but the new gateway CA is not trusted: ...` | The keychain did not take the new CA. | `vakhter doctor` prints the command that trusts it. |
| Connection refused on `127.0.0.1:7841` | The gateway does not run. | `sudo vakhter doctor --fix` |
| `vakhter: the gateway does not answer at SOCKET: ...` | The gateway does not run, or its socket is not there. | `sudo vakhter doctor --fix` |
| `vakhter: cannot get a coding token for agent session NAME: ...` | `vakhter run` in an agent session cannot reach the gateway. | `sudo vakhter doctor --fix` |
| `vakhter: ERROR; NAME runs without the gateway` | A shim could not use the gateway, so it ran the command plain. | Read ERROR in this table. |
| `vakhter: no proof can be given: ...` | No proof that the policy accepts can be given now. The rest of the message says why, for example that the approval page does not run. | `vakhter doctor`, then do its next step. |
| `vakhter: no proof came in time; nothing was done` | Nobody approved on the phone in time. | Run the command again, and approve on the phone. |
| `vakhter: policy: tool TOOL is in FILE and FILE` | `vakhter policy stage` refused the policy. The message names the file. The same form names a source, caller or gateway. | Fix the file, then `vakhter policy stage`. The old policy runs until then. |

## When nothing here fits

Run `vakhter doctor`. It checks each part of the gateway in order, stops at
the first part that fails, and names the next step and who does it.

```sh
vakhter doctor
```

An agent runs `vakhter doctor --json`, does the `agent` steps, and gives
each `sudo`, `phone` and `person` step to the person.

# Sketch: callers, grants and agent sessions (identity steps 1 and 2)

Goal: each caller uses only the secrets that its grants name. An agent
session gets a gateway token that ends after its caller's `session_ttl` with
no call (ADR 0057).
The policy is a folder that chezmoi, a project or zavod can each add a file
to. Decisions: ADRs 0010, 0011 and 0014. Out of scope: approval (`proof:
approval` is parsed, and the token is refused until approval exists),
the remote tool gateway. Secret sources (ADR 0015, below) came later.
The gateway runs as a system user and keeps its policy in its own state
folder. You send a policy folder with `vakhter policy stage`, and
`system-user-and-proofs.md` says how a removal applies at once and an
addition waits for `vakhter policy approve`.

## Policy folder

`policy.d/` in the gateway's state folder holds the policy that runs. You
do not write it. You keep a source folder of the same shape, with every
`*.yaml` under it at any depth, and `vakhter policy stage` sends its files
to the gateway. The gateway reads them in sorted order. Each file has the
same schema, and any part may be absent:

```yaml
sources:                           # optional; 1Password accounts only for now
  personal: { kind: 1password, account: my.1password.com }
  work:     { kind: 1password, account: tripledotstudios.1password.eu }
tools:
  pagerduty:
    hosts: [api.pagerduty.com]
    header: Authorization
    secrets:
      account: { source: work, reference: op://Backend/pagerduty/password }
  github:
    hosts: [api.github.com, uploads.github.com]
    header: Authorization          # required, no default
    secrets:
      agent: op://Gateway/github-agent/token
      you:   op://Gateway/github-you/token
callers:
  gleb:
    kind: human
    grants: { github: you, newrelic: [prod, nonprod] }   # one name, or a list
  coding:
    kind: agent
    session_ttl: 12h               # agent only; default 8h
    proof: none                    # none | approval; default none
    grants: { github: agent }
```

Checked at load, each error naming the file (and both files for a
duplicate): a tool or caller name in two files; a host in two tools; a
grant to a tool or secret name that does not exist; a kind that is not
human/agent; `session_ttl` on a human; a proof that is not none/approval;
a grant list that is empty or names a secret twice; the checks of today for
hosts, header and `op://`; a source in two files, a source whose kind is
not `1password` or that has no account, and a secret that names an unknown
source. A secret that names no source reads from op's default account when
the policy declares no source, and from the one source when it declares one.
When it declares more, each secret must name its source: an `op://`
reference has no account, and two accounts can have a vault of the same
name. `vakhter serve` runs `op read --account <account>` for a secret with a
source. The old single
`policy.yaml` is not read any more. The checks above run on each staged
folder, and the gateway refuses a folder that is not valid at once.

## Data shapes

- `policy`:
  ```go
  type Policy struct { Sources []Source; Tools []Tool; Callers []Caller }
  type Source struct { secrets.Source; File string }
  type Tool struct { Name string; Hosts []string; Header string; Secrets map[string]secrets.Location; File string }
  type Caller struct { Name string; Kind Kind; SessionTTL time.Duration; Proof Proof; Grants map[string][]string /* tool → secret names, sorted */; File string }
  type Kind string  // human | agent  — the policy owns it now
  type Proof string // none | approval
  type SecretID struct{ Tool, Name string } // prints as "github/agent"
  func Load(dir string) (Policy, error)
  func (p Policy) ToolFor(host string) (Tool, bool)
  func (p Policy) Caller(name string) (Caller, bool)
  type Refusal string // "" | no grant | pick not granted | pick required
  func (c Caller) Secret(tool, pick string) (SecretID, Refusal)
  func (p Policy) GrantedLocations() map[SecretID]secrets.Location // only secrets that a grant names
  func (p Policy) Hosts() []string
  ```
- `secrets.Vault` is keyed by `policy.SecretID` (or a string form of it, if a
  cycle forces it). `Load` reads only the granted references.
- `callers` (token store) keeps `sha256`, `name`, optional `expires`. It no
  longer keeps the kind: the policy owns it. `Identify` returns the name.
  `Issue(name, ttl, now)`.

## Request path change in `proxy.forward`

After the gateway token is known: look up the caller in the policy. A name
the policy does not list (the caller was removed) → 401, outcome `refused`,
reason "caller not in policy". Then `Caller.Secret(tool, pick)`, where the pick is the name after the
last `#` of the gateway token. No grant for this tool → 403, reason "no
grant". A pick that the grant does not name → 403, reason "pick not
granted". No pick and a grant of several secrets → 403, reason "pick
required", and the answer lists the names to pick from. Each 403 has
outcome `refused`, and nothing goes upstream. Else the secret goes in. The audit entry gets two new fields: `secret` (the secret's
name, for example `agent`, never its value) and `token` (the first 8 hex
characters of the token's SHA-256, so the entries of one agent session can
be grouped). The caller's kind comes from the policy.

## CLI

- `vakhter token issue --as NAME [--ttl D] [--sudo]`: asks the gateway over
  the control socket, and the gateway writes `tokens.json`. For a human
  caller, the CLI writes the token to
  `~/Library/Application Support/vakhter/NAME.token` (mode 0600) and prints
  only the path and the expiry. For an agent caller, the CLI prints the token
  one time on stdout. NAME must be a caller in the policy. Human: 30 days unless `--ttl` (ADR 0019). Agent: expiry is
  `--ttl` or the caller's `session_ttl`, and `--ttl` may not be longer than
  `session_ttl`. A caller with `proof: approval`: refused, "this caller needs
  an approval, and vakhter cannot ask for one yet". Replaces `--name/--kind`.
- `vakhter policy show [--as CALLER]`: the joined policy that runs, and what waits for approval: each source with its
  account, each tool with its
  hosts, secret names and references, and each caller with kind, ttl, proof,
  grants and its file. References are pointers, not secrets, so they may be
  printed.

## Tests (through the path a caller uses)

- Proxy, real listener and client: caller `coding` with grant `github: agent`
  gets the `agent` secret upstream; caller `gleb` with `github: you` gets the
  `you` secret on the same host; a caller with no grant for todoist gets 403
  and the fake upstream gets nothing; a token whose caller was removed from
  the policy gets 401. Audit entries have `secret` and `token` and never a
  value. The test of today, that no secret reaches the client, keeps passing.
- Policy: two files that define the same caller → error naming both files;
  each check above; a secret that no grant names is not in
  `GrantedLocations`.
- CLI: an agent token expires at `session_ttl`; `--ttl` longer than it is
  refused; a `proof: approval` caller is refused; an unknown `--as` is refused.

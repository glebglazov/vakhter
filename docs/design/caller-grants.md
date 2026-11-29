# Sketch: callers, grants and agent sessions (identity steps 1 and 2)

Goal: each caller uses only the secrets that its grants name. An agent
session gets a gateway token that expires after its caller's `session_ttl`.
The policy is a folder that chezmoi, a project or zavod can each add a file
to. Decisions: ADRs 0010, 0011 and 0014. Out of scope: approval (`proof:
approval` is parsed, and the token is refused until approval exists),
several secret sources, the remote tool gateway. Hot reload came later
(ADR 0019, `forward-proxy.md`).

## Policy folder

`<home>/policy.d/`, every `*.yaml` under it at any depth, in sorted order.
Each file has the same schema, and any part may be absent:

```yaml
tools:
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
hosts, header and `op://`. The old single
`policy.yaml` is not read any more; `serve` fails with a message that says to
move it into `policy.d/` when `policy.yaml` exists and `policy.d/` does not.

## Data shapes

- `policy`:
  ```go
  type Policy struct { Tools []Tool; Callers []Caller }
  type Tool struct { Name string; Hosts []string; Header string; Secrets map[string]secrets.Reference; File string }
  type Caller struct { Name string; Kind Kind; SessionTTL time.Duration; Proof Proof; Grants map[string][]string /* tool → secret names, sorted */; File string }
  type Kind string  // human | agent  — the policy owns it now
  type Proof string // none | approval
  type SecretID struct{ Tool, Name string } // prints as "github/agent"
  func Load(dir string) (Policy, error)
  func (p Policy) ToolFor(host string) (Tool, bool)
  func (p Policy) Caller(name string) (Caller, bool)
  type Refusal string // "" | no grant | pick not granted | pick required
  func (c Caller) Secret(tool, pick string) (SecretID, Refusal)
  func (p Policy) GrantedReferences() map[SecretID]secrets.Reference // only secrets that a grant names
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

- `vakhter token issue --as NAME [--ttl D] [--home DIR]`: NAME must be a
  caller in the policy. Human: 30 days unless `--ttl` (ADR 0019). Agent: expiry is
  `--ttl` or the caller's `session_ttl`, and `--ttl` may not be longer than
  `session_ttl`. A caller with `proof: approval`: refused, "this caller needs
  an approval, and vakhter cannot ask for one yet". Replaces `--name/--kind`.
- `vakhter policy show [--home DIR]`: the joined policy: each tool with its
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
  `GrantedReferences`.
- CLI: an agent token expires at `session_ttl`; `--ttl` longer than it is
  refused; a `proof: approval` caller is refused; an unknown `--as` is refused.

# Sketch: the forward proxy (plan step 2)

Callers, grants and the policy folder replaced the single `policy.yaml`, the
one secret of a tool and the kind in the token file after this sketch. Where
this page differs, `caller-grants.md` is right.

Goal: `gh issue list` in your shell goes through vakhter, with no `op://`
variable in its env, and the audit log shows the call. The real secret never
reaches the caller.

## Request path

1. The caller sends `CONNECT api.github.com:443` to `127.0.0.1:7841`.
2. The host is a host of a tool: vakhter answers the TLS with a leaf
   certificate from the gateway CA, and reads the plain HTTP/1.1 requests.
   A host of no tool: vakhter opens a blind TCP tunnel and writes one audit
   entry with outcome `tunnel`. CLIs also call hosts that are not tools, for
   example release downloads, and must not break.
3. For each request: vakhter reads the tool's header (each tool names its
   header in the policy; there is no default). The last space-separated field is the gateway
   token, with an optional pick after its last `#` (`vkt_…#prod`); the words
   before it (`token`, `Bearer`) stay.
4. No gateway token, or one that the token store does not know or that has
   expired: 401, an audit entry with outcome `refused`, and nothing goes
   upstream.
5. Else (a caller with no grant for the tool gets 403 instead; see
   `caller-grants.md`): the header gets the secret in place of the gateway token,
   `Accept-Encoding` is removed (so the answer is plain and can be scrubbed),
   and the request goes to the real host over real TLS. The upstream
   transport never uses a proxy from the environment.
6. The answer goes back with each copy of the secret in its headers and body
   replaced by `[vakhter]`. The body scrubber streams, and it finds a secret
   that spans two reads.
7. One audit entry for each request: outcome `forwarded` (or `error` for a
   502).

Policy rules (D3) are not in this step: every request that has a known
gateway token goes through.

## Files

All in one directory, the vakhter home: `--home`, default
`os.UserConfigDir()/vakhter`. Later, `vakhter install` points it at the home
of the gateway user.

| File | Mode | Who writes it |
|---|---|---|
| `policy.d/*.yaml` | 0600 | you, chezmoi, projects |
| `tokens.json` | 0600 | `vakhter token issue`, atomic rename |
| `ca.pem` | 0644 | `serve`, at first start |
| `ca-key.pem` | 0600 | `serve`, at first start |
| `ca-bundle.pem` | 0644 | `vakhter run`: the public roots plus the gateway CA, for `SSL_CERT_FILE` |
| `audit.log` | 0600 | `serve`, JSON lines, append only |

```yaml
# policy.d/tools.yaml (the schema is in caller-grants.md)
tools:
  github:
    hosts: [api.github.com, uploads.github.com]
    secrets:
      agent: op://Gateway/github-agent/token
      you: op://Gateway/github-you/token
  newrelic:
    hosts: [api.newrelic.com]
    header: Api-Key
    secrets:
      default: op://Gateway/newrelic/key
```

## Packages and their one owner of state

Module `github.com/glebglazov/vakhter`, Go 1.24. Only dependency outside the
standard library: `gopkg.in/yaml.v3`.

- `internal/policy` owns the tools, the callers and their grants. It reads
  the folder `policy.d/` and checks it at the boundary (see
  `caller-grants.md`).
  ```go
  func Load(dir string) (Policy, error)
  func (p Policy) ToolFor(host string) (Tool, bool)
  func (p Policy) Hosts() []string
  ```
- `internal/secrets` owns the secrets in memory. A `Secret` prints as
  `[secret]` in `%v`, `%s` and `%#v`, so a log line cannot leak it.
  `Load` resolves the granted references at start and fails with the secret
  ids (`github/agent`, never the values) of those that did not resolve.
  ```go
  type Reference string // op://vault/item/field
  type Source struct{ Name, Account string } // one 1Password account; the zero Source is op's default account
  type Location struct{ Source Source; Reference Reference }
  type Secret struct{ value string }
  func (s Secret) Value() string
  type Resolver func(ctx context.Context, at Location) (string, error)
  func OpCLI(ctx context.Context, at Location) (string, error) // op read --no-newline [--account A]; uses OP_SERVICE_ACCOUNT_TOKEN when set
  type ID struct{ Tool, Name string } // policy.SecretID is an alias
  type Vault map[ID]Secret
  func Load(ctx context.Context, locs map[ID]Location, resolve Resolver) (Vault, error)
  ```
- `internal/callers` owns the token store. A gateway token is `vkt_` and 32
  random bytes in base64url. The store keeps only its SHA-256 (as zavod
  does), the caller's name, and an optional expiry. The policy owns the kind. `Identify` reads the file again
  when its modification time or size changes, so a new token works, and a
  revoked one stops, with no restart. Each write replaces the file with one
  rename.
  ```go
  type Store struct{ /* path, cached entries, mtime, mutex */ }
  type Token struct{ ID, Name string; Expires *time.Time } // ID: the first 8 hex of the SHA-256
  func Open(path string) *Store
  func (s *Store) Issue(name string, ttl time.Duration, now time.Time) (token string, err error) // ttl 0: no expiry
  func (s *Store) Identify(token string, now time.Time) (name string, err error) // ErrUnknownToken, ErrExpiredToken
  func (s *Store) List() ([]Token, error)
  func (s *Store) Revoke(match func(Token) bool) ([]Token, error)
  ```
- `internal/gatewayca` owns the CA and the leaf cache. ECDSA P-256. The CA
  has `PermittedDNSDomains` = the policy hosts, marked critical. Its subject
  is `O=vakhter, OU=<user>@<host>, CN=vakhter gateway CA <date> <key id>`, so
  a keychain with several CAs tells them apart. When the stored CA does not
  cover a policy host, `serve` (or a reload) fails, names the old CA and its
  SHA-1, and says to run `vakhter ca renew`. That command moves the old CA to
  `old-ca/<SHA-1>/`, makes a new one for the policy hosts, trusts it in the
  login keychain (macOS asks for a password or Touch ID), and removes the old
  one from the keychain. A running `serve` sees the new `ca.pem` and uses it
  from its next reload. Leaves live 7 days and are
  made again when less than 1 day is left.
  ```go
  func LoadOrCreate(dir string, hosts []string) (*CA, error)
  func Open(dir string) (*CA, error)                                 // no host check; a reload uses it
  func Renew(dir string, hosts []string) (old, renewed *CA, err error)
  func (ca *CA) Covers(hosts []string) error                         // the same message; a reload uses it
  func (ca *CA) SHA1() string
  func (ca *CA) CertPath() string
  func (ca *CA) Leaf(host string) (*tls.Certificate, error)
  ```
- `internal/audit` owns the audit log. It never takes a header value. Besides
  API calls, it records each policy reload (`reloaded` with `changes`, or
  `error` with reason "policy reload failed"), and each `token issue`
  (`issued`, with `expires`) and `token revoke` (`revoked`). A token line has
  the token ID, never the token.
  ```go
  type Outcome string // forwarded | refused | tunnel | error | reloaded | issued | revoked
  type Entry struct{ Time time.Time; Caller string; CallerKind policy.Kind; Secret, Token, Tool, Host, Method, Path string; Status int; Outcome Outcome; Reason string; Duration time.Duration; Expires time.Time; Changes []string }
  func Open(path string) (*Log, error)
  func (l *Log) Write(e Entry)
  ```
  `Path` is without the query string.
- `internal/proxy` is the forward proxy. Its policy and vault are one
  `State`, which a reload swaps whole. Each request reads the state once, so
  a request in progress finishes with the policy it started with. A
  connection can outlive a reload, so each request inside it finds its tool
  again; a host that no longer belongs to a tool gets 403.
  ```go
  type State struct { Policy policy.Policy; Vault secrets.Vault; CA *gatewayca.CA }
  func (g *Gateway) Use(s State)
  func (g *Gateway) State() State
  type Gateway struct {
      Callers  *callers.Store
      Audit    *audit.Log
      Upstream http.RoundTripper // nil: a clone of http.DefaultTransport with Proxy = nil
      Now      func() time.Time
  }
  func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request)
  ```
  A plain HTTP proxy request (absolute `http://` URL) to a host of no tool
  goes upstream as it is, with outcome `plain`, because Ruby's
  net-http-persistent (Bundler) takes `http_proxy` for HTTP and HTTPS, so
  `vakhter run` sets `http_proxy` too. The same request to a tool host gets
  403: a secret never goes over plain HTTP. Any other request that is not
  CONNECT gets 405.
- `cmd/vakhter`:
  - `vakhter serve [--home DIR] [--listen 127.0.0.1:7841]`: loads the policy,
    loads the granted secrets, opens the CA (it prints `ca.pem`'s path), serves.
    Every 2 seconds it compares the size and modification time of each
    `policy.d/*.yaml` file. On a change it loads the whole policy, checks
    that the CA covers each host, resolves only the references that are new
    or changed (a new account of a source counts as a change), and then swaps
    the state. Any failure keeps the old policy
    and prints the reason (ADR 0019).
  - `vakhter token issue --as NAME [--ttl 12h] [--home DIR]`: prints the new
    gateway token one time. `vakhter policy show` prints the joined policy.
  - `vakhter ca renew [--home DIR]`: a new gateway CA, trusted, with the old
    one kept aside and removed from the keychain.
  - `vakhter token list [--home DIR]`: each token's ID, caller and expiry.
  - The gateway token's place in a tool's header: the last word (after its
    last `=` when it has one, as in PagerDuty's `Token token=<key>`), or in a
    `Basic` header the password of the decoded pair (the user when the
    password is empty), with the pick as `#` or `%23`. The answer is scrubbed
    of the secret and of the encoded pair. A 401 carries a Basic challenge
    for git. `vakhter run` fills `vakhter://<user>@<tool>#<secret>` as
    `<user>:<token>%23<secret>`.
  - `vakhter token revoke (--as NAME | ID...) [--home DIR]`: removes the
    tokens with these IDs, or each token of the caller. A whole `vkt_` token
    is taken as its ID.

## The test that proves the secret stays in the gateway

In `internal/proxy`, through the real `ServeHTTP` on a real listener: a fake
upstream (TLS) that records the header it got and echoes the header value in
its body and in a response header. The `Gateway` gets a policy with host
`api.github.com`, a resolver stub that returns the secret, and an `Upstream`
whose dialer goes to the fake upstream and trusts its certificate. The
client is an `http.Client` with `Proxy` = the gateway and `RootCAs` = the
gateway CA, and it sends `Authorization: token <gateway token>`.

- The fake upstream got `token <secret>`.
- No byte of the secret is in the client's response body or headers.
- The audit log has one `forwarded` entry with the caller's name, and the file
  has neither the secret nor the gateway token.
- An unknown gateway token gets 401, and the fake upstream gets nothing.
- A leaf for a host that is not in the policy does not verify against the
  gateway CA.

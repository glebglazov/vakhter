# A tool names its token place, or an adapter script, and may exchange its secret

This replaces the parts of [ADR 0014](0014-the-policy-is-a-folder-of-files-and-no-file-overrides-another.md) and [ADR 0017](0017-each-tool-names-the-header-that-carries-its-secret.md) that say that the policy folder holds only `*.yaml` files and that each tool names a header. Before this decision, a tool that did not take its token in a header, or that needed a signature or a short token, needed a change of vakhter. Now a user adds such a tool with no change of vakhter.

## What is decided

**A tool names its token place.** A token place is where the caller puts its gateway token and where the gateway puts the secret. `header: NAME` is the short form of `token: {header: NAME}`; `token: {query: NAME}` is a query parameter. A caller of a query tool writes `?api_key=vkt_…%23pick`, because a URL cannot hold a `#`. Exactly one place is named. The `policy show --as` line still says "gateway token in Authorization" for a header, and says "in query parameter NAME" for a query.

**A tool may have an `exchange:` block.** The block makes the gateway ask a token URL for a short token, with a form that holds `{secret}` and the named `with:` values of the secret, and put the short token in the place. It is for OAuth `refresh_token` and `client_credentials`. The URL must be https, with no user and no port, at a host of the tool. The gateway keeps the short token for each secret until 5 minutes before it ends, sends one exchange at a time for a secret, and keeps a rotated `refresh_token` in memory only: a restart loses it. An answer with no `expires_in` is not kept. A secret may have `with: {name: op://…}`, more values that its own source reads, held and relayed as the MFA seed of an AWS secret is.

**A tool may name an adapter instead of a place.** `adapter: NAME` runs `adapters/NAME.star` from the policy folder. The script defines `find_token(req)`, which returns the gateway token word or `None`, and `apply(req, secret)`, which changes the outgoing headers and query. It may define `exchange(secret)`, which returns the request of an exchange; the gateway sends it, checks its URL as it checks the URL of an `exchange:` block, keeps the token as above, and gives it to `apply` as `secret.token`. A tool has one of a place or an adapter, never both. `adapter_body: true` lets `apply` read the request body, up to 1 MiB; a larger body gets 413. `find_token` never sees the body.

**The script is sandboxed.** The language is Starlark. A script has no `load()`, no network, no file and no output; `print` goes nowhere. Each run has a limit of steps and of time. The built-ins are `hmac_sha256`, `sha256`, `hex`, `base64`, `json`, `now()` and `sign_jwt` (RS256, ES256, HS256). The script compiles when the policy loads, so a syntax error fails the stage. A script failure gives the caller 502 with no detail, and the audit reason names the adapter and the function, never a value. When a script leaves the gateway token in a header or in the query, the call gets 502 and nothing goes upstream. Each value that a script writes into a header or a query parameter, and is 12 characters or longer, joins the scrub list of the call, with the secret, its `with:` values and the short token.

**The folders `adapters/` hold policy files.** A `*.star` file in a folder called `adapters` is a policy file, at any depth. It is in the staged files, in the hash that the passkey signs, and in the text of the approval. A new adapter is an addition and shows its text. A changed adapter is an addition and shows a line diff, and `Meet` keeps the old script, so a changed script never runs with no proof. A removed adapter is a removal. Any change of the token place, the exchange, the adapter name or `adapter_body` of a tool, and of a `with:` value, is an addition, because the secret then goes to another place or a script decides where.

**vakhter ships no adapter.** `examples/adapters/` holds files that a user copies, each with a test that runs it against a recorded request. They are examples, not a supported list.

## Considered Options

- A Go interface that each new tool implements: no sandbox is needed, but each new tool is a change of vakhter and a new binary that the owner must approve.
- Only YAML (header, query, exchange): no script to review, but a signature of the request, a JWT and a custom exchange cannot be said.
- A script in any language run as a process: more freedom, but the script then runs outside the gateway with the secret in its memory.

## Consequences

- Starlark has no memory limit in this implementation. A script can allocate a large string before the step limit stops it. The approval shows the whole script, so this is a risk that the person who approves accepts; it is not a defence against a script that the owner did not read.
- A rotated `refresh_token` of an `exchange:` block is lost when the gateway restarts, and the next exchange uses the secret again.

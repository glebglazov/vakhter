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
One API that the tool gateway serves, for example GitHub. A tool has its hosts, its secret and the header that carries the secret.
_Avoid_: vendor, service, integration

**Secret**:
The real token of a tool. A tool can have several secrets, each with a name, for example a narrow one for agents and a broad one for you. A secret exists only in the memory of the tool gateway.
_Avoid_: credentials, key, real token (in code)

**Secret source**:
A store that the tool gateway reads secrets from: one 1Password account, or one account and region of AWS Secrets Manager. The policy names each secret source, and each secret names its source.
_Avoid_: backend, provider, store

**Reference**:
Where a secret is in its secret source, in the format of that source, for example `op://Gateway/item/field`. A reference is a pointer, not a secret.
_Avoid_: path, secret ID

**Secret zero**:
The secret that the tool gateway keeps at rest to read one secret source, for example the token of a service account. A tool gateway has one secret zero for each secret source.

**Service account**:
The 1Password identity of a tool gateway in one 1Password account. It reads only the Gateway vault of that account, with no person present.

**Gateway vault**:
The 1Password vault that holds the secrets of the tools in one 1Password account. A service account cannot read your Private vault, so each 1Password secret that the tool gateway uses is in a Gateway vault.

### Callers

**Caller**:
A person or an agent that sends API calls through the tool gateway. Each caller has a name and a kind: human or agent.
_Avoid_: client, user, identity

**Agent session**:
One run of an agent, for example one Claude Code session in a tmux pane. It holds one gateway token that expires when the session should end.
_Avoid_: lease, run (for the session)

**Proof**:
What a caller shows one time to get a gateway token: a person's approval, its tailnet machine, or a platform token. It is never sent with an API call.
_Avoid_: credentials, authentication (for the proof itself)

**Gateway token**:
The value that a caller holds in place of a secret. It names the caller to the tool gateway and has no value at the API.
_Avoid_: lease token, API key, sentinel (for the value a caller holds)

**Sentinel**:
The value that srt masking puts in a sandbox in place of a secret. A gateway token is a sentinel and a caller identity at the same time.

### Control

**Policy**:
The folder of files that lists the tools, the callers and their grants, and later the rules for the operations that each caller may do.
_Avoid_: config, ACL, allowlist

**Grant**:
A policy entry that lets one caller use one or more named secrets of one tool.
_Avoid_: permission, scope, role

**Pick**:
The name of the secret that a call asks for, after `#` at the end of its gateway token: `vkt_…#nonprod`. The tool gateway allows a pick only from the caller's grant.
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

**Audit log**:
The record of each API call through the tool gateway: who called, which tool, which operation, and the result. It also records each policy reload with the grants that changed, and each gateway token that was issued or revoked. It never holds a secret or a gateway token.
_Avoid_: access log, journal

**Gateway CA**:
The certificate authority of one tool gateway. It can sign certificates only for the hosts of the tools, so that the tool gateway can open the TLS of a caller.
_Avoid_: root cert, MITM CA

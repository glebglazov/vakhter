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
The real token of a tool. It exists only in the memory of the tool gateway.
_Avoid_: credentials, key, real token (in code)

**Secret zero**:
The one secret that the tool gateway keeps at rest to get all other secrets: the token of its service account.

**Service account**:
The 1Password identity of a tool gateway. It reads only the Gateway vault, with no person present.

**Gateway vault**:
The 1Password vault that holds the secrets of the tools. A service account cannot read your Private vault, so each secret that the tool gateway uses is in this vault.

### Callers

**Caller**:
A person or an agent that sends API calls through the tool gateway. Each caller has a name and a kind: human or agent.
_Avoid_: client, user, identity

**Gateway token**:
The value that a caller holds in place of a secret. It names the caller to the tool gateway and has no value at the API.
_Avoid_: lease token, API key, sentinel (for the value a caller holds)

**Sentinel**:
The value that srt masking puts in a sandbox in place of a secret. A gateway token is a sentinel and a caller identity at the same time.

### Control

**Policy**:
The file that lists the tools, and later the rules for the operations that each caller may do.
_Avoid_: config, ACL, allowlist

**Approval**:
A person's yes or no on one marked operation, given on the phone while the tool gateway holds the request.
_Avoid_: confirmation, consent

**Audit log**:
The record of each API call through the tool gateway: who called, which tool, which operation, and the result. It never holds a secret or a gateway token.
_Avoid_: access log, journal

**Gateway CA**:
The certificate authority of one tool gateway. It can sign certificates only for the hosts of the tools, so that the tool gateway can open the TLS of a caller.
_Avoid_: root cert, MITM CA

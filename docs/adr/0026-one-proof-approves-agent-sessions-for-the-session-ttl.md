---
status: superseded by ADR-0030
---
# One proof approves the agent sessions of a caller for its session_ttl

> **Superseded by [ADR-0030](0030-agent-sessions-with-base-grants-need-no-proof.md):** an agent session with base grants gets its token with no proof. An approval each 12 h did not limit what an agent does in the middle of the day.

Agent sessions do not take your token from `~/.zshenv` any more. There is one agent caller, `coding`, for every agent session, until two kinds of agent need different grants. You give one proof (see [ADR 0025](0025-each-installation-names-the-proofs-it-accepts.md)), and the tool gateway then gives each new agent session of `coding` its own gateway token, with no prompt, until the caller's `session_ttl` ends. The policy sets the `session_ttl`, 12 h for `coding`. Each session token expires with the approval, and the audit log names the session.

This answers the open part of [ADR 0021](0021-system-user-and-touch-id-proof.md) for agent sessions on your Mac. It changes [ADR 0011](0011-a-proof-one-time-then-a-short-lived-gateway-token.md): a local agent caller with base grants now needs a proof too, because after ADR 0021 an agent can no longer issue a token by writing `tokens.json`. During the approval, a process that runs as you can still get a `coding` token. That token has only base grants and lasts at most 12 h, which is less than your 30-day token with all grants.

## Considered Options

- A proof for each agent session: each session is a choice that you make, but you run many sessions and would approve all of them without reading.
- One caller for each kind of work (coding, triage, zavod): useful only when their grants differ, and no grant differs yet.

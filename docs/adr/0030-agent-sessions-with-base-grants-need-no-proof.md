# Agent sessions with base grants need no proof

> **Amended by [ADR 0057](0057-an-agent-session-token-ends-after-its-session-ttl-with-no-use.md):** the token of an agent session ends after the `session_ttl` with no use, not after the `session_ttl` from its issue.

> **Amended by [ADR 0038](0038-an-agent-session-gets-its-own-token-and-a-marked-grant-needs-a-phone-approval-on-use.md):** no launcher asks for the token. `vakhter run` sees a Claude Code agent and asks for its `coding` token itself, and the default `session_ttl` stays 8 h. Grants that spend money are no longer base grants: they need a phone approval on use.

A launcher asks the tool gateway over its socket for a gateway token of `coding` for each new agent session. The gateway gives it with no proof. The token has base grants only and expires after the caller's `session_ttl`, 12 h at most. The launcher gets a new token when the old one ends.

A daily approval does not limit an agent that goes wrong. A prompt injection at 11:00 has the same tools until the evening, with or without an approval at 08:00. What limits it is the grant, the operation rules ([ADR 0033](0033-operation-rules-limit-each-grant-to-listed-methods-and-paths.md)), the approval of marked operations, and the scope of each secret at its API. A short token life still helps: a token that leaks into a log stops working. It needs no prompt for that. Fewer prompts also make each remaining prompt a real choice, and not a reflex.

Any process that runs as you can get a `coding` token, as it could during an approval in [ADR 0026](0026-one-proof-approves-agent-sessions-for-the-session-ttl.md). That token gives base grants only, so the base grants must be narrow enough for an agent.

## Considered Options

- One proof each 12 h, as ADR 0026 says: it limits nothing that the base grants do not already limit, and it trains you to approve without reading.
- One proof each week: the same problem, less often.

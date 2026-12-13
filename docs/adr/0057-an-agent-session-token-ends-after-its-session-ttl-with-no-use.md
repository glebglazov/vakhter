# An agent session's token ends after its session_ttl with no use

[ADR 0055](0055-a-launcher-names-the-agent-session-of-a-harness.md) let `vakhter run` start a harness, such as Claude Code on `claude-personal`, with the session's `coding` token in its environment. The harness holds that token for its whole run, and nothing can give it a new one. The token ended 8 h after its issue, so each harness that ran longer stopped at its next model call with 401. The commands of the agent got a new token by themselves, and that hid the fault until the model call.

## What is decided

**The token of an agent session slides.** Each call that the gateway takes with the token moves its end to the `session_ttl` after that call. A session in use keeps its token. A session that stops ends its token one `session_ttl` later, as before.

- A token slides when it names an agent session. The store keeps the `session_ttl` of the issue with the token (`idle_seconds` in `tokens.json`), so a later change of the policy does not change it.
- The gateway writes the new end to `tokens.json` when it moves by a minute or more. So `vakhter token list` and a restart see the end within a minute of the last call, and a token in use costs at most one write a minute.
- `vakhter run` asks the gateway when a session's token ends, and no longer keeps an end of its own in the session's file.
- There is no hard limit on the life of a token in use.
- A human token, and an agent token with no session (`token issue --as coding --ttl`), do not slide. ADR 0019 still applies to them.

## Consequences

- A leaked session token that someone uses does not end by itself. It works only from the owner's machine, with the grants of `coding`, and `vakhter token revoke` stops it.
- An approval on use with the time `session` lasts as long as the token: now while the session is in use, not 8 h at most.
- A token that a gateway of an older version issued has no `idle_seconds` and ends at its first end.

## Considered Options

- A hard limit, for example 7 days after issue: it stops a leaked token that someone uses, but a harness that runs longer stops again with the same fault.
- Sliding expiry for the human token too: its fault is not this one, because `vakhter run` reads it for each command. A copy that someone uses would never end, which undoes ADR 0019.
- Claude Code's `apiKeyHelper`, run again from time to time for a new token: it must print the token, which ADR 0038 forbids, and it covers Claude Code only.
- Renew in `vakhter run`, which stays the parent of the harness: it cannot change the environment of a process that runs.

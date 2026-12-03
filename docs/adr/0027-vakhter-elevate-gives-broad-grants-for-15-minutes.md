---
status: superseded by ADR-0038
---
# vakhter elevate gives broad grants for 15 minutes

> **Superseded by [ADR 0038](0038-an-agent-session-gets-its-own-token-and-a-marked-grant-needs-a-phone-approval-on-use.md):** `vakhter elevate` is not built. A grant that needs more than base rights is marked in the policy, and its use waits for an approval on the phone, for any token.

[ADR 0007](0007-same-base-rights-approval-to-elevate.md) gives you and your agents the same base grants, and an approval on the phone for more. Phone approval ([ADR 0003](0003-phone-approval-for-marked-operations.md)) is not built yet. Until it is, `vakhter elevate -- CMD` asks for a proof (see [ADR 0025](0025-each-installation-names-the-proofs-it-accepts.md)) and runs one command with a gateway token that has the broad grants and expires after 15 minutes. Your own token then has base grants only.

When phone approval is built, `vakhter elevate` stays, with the phone passkey as its proof ([ADR 0032](0032-a-passkey-on-the-phone-is-the-proof-on-every-machine.md)). An approval of a marked operation covers one call. An elevation covers a run of calls that need broad grants, such as a migration, with one proof.

## Considered Options

- Your token keeps broad grants for 30 days, as today: no prompt, but every process of yours holds the broad grants.
- No broad grants until phone approval: the strongest, but it stops your own work that needs them.

# Until phone approval exists, vakhter elevate gives broad grants for 15 minutes

[ADR 0007](0007-same-base-rights-approval-to-elevate.md) gives you and your agents the same base grants, and an approval on the phone for more. Phone approval ([ADR 0003](0003-phone-approval-for-marked-operations.md)) is not built yet. Until it is, `vakhter elevate -- CMD` asks for a proof (see [ADR 0025](0025-each-installation-names-the-proofs-it-accepts.md)) and runs one command with a gateway token that has the broad grants and expires after 15 minutes. Your own token then has base grants only.

When phone approval is built, it replaces `vakhter elevate` for marked operations, and this ADR ends.

## Considered Options

- Your token keeps broad grants for 30 days, as today: no prompt, but every process of yours holds the broad grants.
- No broad grants until phone approval: the strongest, but it stops your own work that needs them.

# A receiving gateway asks its source if both hold the same secrets

After the owner rotated a secret and loaded it on the source, the receiving gateways keep the old value until `vakhter secrets sync` ([ADR 0090](0090-the-source-can-start-a-relay-and-the-asker-checks-the-approval-itself.md)). No secret is missing, so `vakhter status` said that they were up to date.

## What is decided

**The receiver sends a code to its source, and the source answers yes, no or that it cannot tell.** The code is one HMAC over all owner secrets that the receiver holds. Its key is a random number that is new for each ask. The ask names the secrets and their references, which the policy on both gateways has already. Ask and answer are signed with the gateway keys, and an ask works once.

**Only the source gets the code.** The source sends these secrets to that receiver, so it may hold all of them. The gateway where the owner runs `vakhter status` sees only the answer, in the gateway state ([ADR 0084](0084-the-gateways-of-a-roster-tell-each-other-what-they-run.md)).

**No answer means no claim.** The source cannot tell when it lacks one of the secrets, or has another reference for one. The receiver waits 2 seconds, so a source that is off or reads secrets does not hold the state.

**`vakhter status` names `vakhter secrets load --refresh` before the sync.** The owner can also load on the receiver, and its value is then the newer one. A sync alone would put the old value back.

## Consequences

- A receiver that somebody took over can test guesses of its own secrets at the source, one for each ask. It holds these secrets, or can ask the owner for them. A guess of a long random token does not succeed. Each "no" writes an audit line on the source.
- When secrets differ, each `vakhter status` writes one such line for each receiver.
- The answer does not say which secret differs.
- A secret that the owner rotated in 1Password and loaded nowhere stays unseen. To find it, a gateway would have to read 1Password for each status.

## Options not taken

- **Each gateway puts a code of its secrets in its state.** Then every gateway of the roster gets it, also one that may not hold these secrets.
- **The time of the last load.** Two gateways can load the same value at different times, and the time is lost at a restart.
- **A code for each secret.** It would name the secret that differs, and it lets a program that reads the ask test guesses of one value alone.

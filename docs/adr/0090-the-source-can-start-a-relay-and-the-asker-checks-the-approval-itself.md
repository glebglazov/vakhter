# The source can start a relay, and the asker checks the approval itself

> **Changes [ADR 0046](0046-one-gateway-sends-another-its-owner-secrets-after-one-proof.md):** the source can start the ask, a new ask replaces the request that waits, and a loaded secret changes only with an approval of the vakhter app.
>
> **Changed by [ADR 0104](0104-any-lead-gateway-sends-secrets-and-the-receiver-checks-your-signature.md):** with lead gateways, one approval is for all the receivers, and the receiver takes nothing without it.

A gateway asks its source for owner secrets only when one is missing. After the owner rotated a secret and loaded it on the source, the other gateways kept the old value until their next restart, or until the owner loaded there too.

The relay also had a gap. The gateway that asks took the values because the source signed them, and it replaced the secrets that it held. Only the source knew if the owner had approved the send.

## What is decided

**`vakhter secrets sync` on the source makes the other gateways ask now.** The source sends a signed message to `POST /relay/sync` on each gateway that names it in `secrets_from`. That gateway then sends a normal ask, also when it misses nothing. The rest is the relay: one request in the app for each gateway, and one approval for each.

**The gateway that asks checks the approval of the owner itself.** The source sends what the app signed together with the values. The asker accepts it only from an approver on its own roster, for an operation of the source, for this ask, and with the words that match the count and the sources of what came. Without a good approval, the values fill the secrets that are missing and replace nothing.

**An approval is for one ask.** Both gateways compute the challenge of the request from the nonce and the ask key of the ask. Thus a recorded approval does not work again. A new ask replaces the request that waits, and the app then shows the new one. A second sync with nothing new keeps the request, so it sends no more notices.

**The owner gets a notice when loaded secrets change.** It has the count and the name of the source.

**An agent cannot run the command.** The command looks at its own process and its parents, as the owner SSH agent does. The control socket cannot make this check, because the gateway may not read the environment of the processes of the owner. A program that speaks to the socket directly can make a request appear in the app, and it cannot approve it.

## Consequences

- The source needs the vakhter app. A gateway that approves with passkeys has no signature that another gateway can check, so its relay fills missing secrets only.
- Both gateways need this version before a sync works. A relay between an old and a new version still fills the missing secrets.
- The values are not a part of what the owner signs. Root on the source can put other values into a send that the owner approves. So the source needs the best protection of all the gateways.
- Root on the source can also still fill a secret that is missing, with no approval.

## Options not taken

- **The source pushes the values with no ask.** The ask key makes the values readable only for the process that asked, and a push has none.
- **The sync asks for one approval for all gateways.** Then each gateway would accept an approval that is not for its own ask, and a recorded approval would work again.
- **Each gateway asks by itself from time to time.** The owner would get requests with no reason, and would learn to approve them without a look.

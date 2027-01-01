# Any lead gateway sends secrets, and the receiver checks your signature

> **Changes [ADR 0046](0046-one-gateway-sends-another-its-owner-secrets-after-one-proof.md), [ADR 0090](0090-the-source-can-start-a-relay-and-the-asker-checks-the-approval-itself.md) and [ADR 0101](0101-a-receiving-gateway-asks-its-source-if-both-hold-the-same-secrets.md)** for a policy with lead gateways. With `secrets_from`, they stay as they are.

With `secrets_from`, one Mac sends the owner secrets to the others. When that Mac is off and the server restarts, the server has no secrets until the Mac is back. An approval is also for one open ask of one gateway. So a sync asks once for each gateway, and a gateway that is off gets nothing.

## What is decided

**`role: lead` in the `gateways:` block takes the place of `secrets_from`.** A policy can have several lead gateways. Each holds the owner secrets of all the gateways, and uses only its own for calls. Any of them can send. A policy with both words is refused.

**The app signs a send.** A send has an ID, an end time, and the names of the secrets for each receiver. The app writes its own words from it. One signature is good for all the receivers in it.

**The receiver checks the send itself.** It takes the values only when an approver on its own roster signed the send, the send names this gateway and each secret that came, and the end time is not over and at most 24 hours away. It takes a send once, and keeps the IDs on the disk before it takes the values, so a restart does not make a send good again. Without a good signature it takes nothing, also not a secret that is missing.

**An old value does not replace a newer one.** A lead gateway that was asleep can still have a send from before a rotation. So each value goes with the time when you loaded it, and a gateway leaves out a value that is older than the one it has. It does not compare the sends: a send gives the value that the lead gateway holds at that moment, so an older send can bring a newer value. A gateway that lost its values in a restart takes an older one only with an approval from after that.

**A send outlives its ask.** The values still travel only as the answer to an open ask, sealed to its ask key. A lead gateway tells the receiver to ask, and tries again until the receiver took the send or its time is over. It keeps the signed send on the disk, and the values only in memory. It sends all the secrets of the send or nothing, because the receiver takes a send once.

**A gateway asks one lead gateway after the other.** It keeps to one that answers, so there is one request in the app and not one for each lead gateway. A request goes away when its gateway asks no more. Before it asks for a new approval, it asks each lead gateway for a send that you signed already, because only the one that made the request has it.

**Only a lead gateway takes an owner load,** if the policy does not say `owner_load: allowed` for another one.

**With lead gateways, only the vakhter app approves a send.** A passkey signs a challenge of one gateway, which another gateway cannot check.

## Consequences

- The signature has no values and no code of them. Root on a lead gateway can put another value into a send that you approve. More lead gateways are more computers where this is so. `SECURITY.md` said to use only one Mac. Now it says to give the role only to Macs that you protect well.
- A lead gateway can no longer fill a missing secret with no approval, as the source of `secrets_from` can.
- For 24 hours, a lead gateway can choose when a receiver takes an approved send. It can do this once.
- The load times come from the clocks of the lead gateways, and they are not signed. A lead gateway that lies about them can also choose the value. A lead gateway that missed a rotation can still ask for a new approval with its old value. Run `vakhter secrets load --refresh` on it, or let the other one send to it first.
- A lead gateway that restarts has no values, so it cannot finish a send until its secrets are loaded again.
- An older vakhter refuses a policy with `role`. An older app cannot approve a send, and the gateway says so. So each computer and device needs the new version first.

## Options not taken

- **A code of the values in the send.** The app cannot check it, so it proves nothing about a lead gateway that lies. A code of a weak secret also helps somebody to guess it.
- **The lead gateways agree on which one sends.** They would need to know who is on. The receiver knows it: it is the one that gets an answer or not.
- **The values wait on the disk of the lead gateway.** Then a stolen disk has them.
- **`secrets_from` with a list.** The name would say nothing about the other work that only these gateways will do.

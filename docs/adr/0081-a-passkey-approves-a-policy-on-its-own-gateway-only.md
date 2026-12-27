# A passkey approves a policy on its own gateway only

> **Changes [ADR 0050](0050-one-passkey-tap-approves-a-policy-change-on-every-gateway.md).**
>
> **Changed by [ADR 0083](0083-a-gateway-approves-with-the-app-or-with-passkeys-never-both.md):** a paired gateway takes no passkey, so the page is not a way in there.

The approval page is the way in when no app works. Its text comes from its gateway, so a tap there must not count anywhere else.

## What is decided

**A tap signs a random number, as for each other operation.** It is good for one approval on that gateway. A gateway no longer accepts the page of another gateway for anything.

**The files then run on that gateway only.** It still knows the last shared version. The next one replaces the local files, and the app shows the difference before that.

**The page is not offered when there is nothing local to do.** When the staged files run here already and only the other gateways need them, only an app can approve.

## Consequences

- With no roster, the page approves as before, on one gateway at a time.
- `state/policy-version.json` keeps only the number that a passkey reached. The first shared version comes after it.

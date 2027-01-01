# A new gateway CA waits beside the old one

> **Changed by [ADR 0102](0102-an-iphone-or-ipad-signs-the-ca-of-each-gateway.md):** once an iPhone or iPad signs the CAs, a new host makes no CA that waits.

> **Changes [ADR 0063](0063-policy-approve-makes-the-new-gateway-ca-under-the-same-proof.md):** on a Mac, the approval makes the new CA and does not start to use it.

A new host needs a new CA, and a Mac trusts it only when its owner answers the keychain there. A policy now changes every gateway with one approval, and some of them have no owner in front of them. With the old rule, every call through such a Mac failed until somebody came.

## What is decided

**The new CA waits in `next-ca`, and the old one signs on.** Until the owner trusts the new one, only the calls to the new hosts fail. `vakhter status`, `vakhter doctor` and the output of `vakhter policy approve` say so.

**`vakhter ca trust` starts to use it.** It puts the new CA in the login keychain, tells the gateway to change, and then takes the old CA out. In this order no call fails. It needs no proof: the approved policy already names the hosts.

**On Linux the new CA works at once.** `vakhter run` makes the bundle of each program, so nobody has to trust anything.

**A newer policy can replace a CA that waits.** The new one covers the hosts of the policy that runs. Nobody trusts a CA that waits, so a start removes one that is not whole and makes a new one.

## Considered Options

- **Use two CAs at the same time.** The gateway would have to know for each program which one it trusts.
- **Trust it from the daemon.** The keychain asks a person, and the daemon runs as another user.

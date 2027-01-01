# An iPhone or iPad signs the CA of each gateway

> **Changes [ADR 0080](0080-a-new-gateway-ca-waits-beside-the-old-one.md):** once an iPhone or iPad signs the CAs, a new host makes no CA that waits on a Mac.

> **Changes [ADR 0063](0063-policy-approve-makes-the-new-gateway-ca-under-the-same-proof.md):** the touch on the device signs the new CAs too, and no gateway makes one.

> **Changes [ADR 0006](0006-forward-proxy-with-name-constrained-ca.md):** you trust the root of a device, and not the CA of a gateway.

Each gateway made a CA of its own, and each Mac trusted only the CA of its own gateway. So a policy with a new host needed the owner at each Mac, for `vakhter ca trust` and for a restart of the programs there.

## What is decided

**Each iPhone and iPad has a phone root.** It is a certificate for the approve key, signed with that key. The key stays in the secure chip, and each signature needs a face or a finger. A Mac app has no root, because a program on that Mac could trick a touch out of its owner.

**A phone root signs one narrow CA for each gateway.** The CA names the hosts of the tools there and can sign for no other host. It ends after 5 years, and the gateways ask for a new one 30 days before. The root ends after 20 years.

**A gateway tells the others its CA key in advance.** It makes the key when it joins the roster, and signs the public half with its gateway key. So the device signs the CA of a gateway that is off, and the other gateways keep it until that one answers. The private half never leaves its gateway.

**One touch signs the policy and the CAs.** The app gives the CAs to the gateway first. The gateway refuses a policy with a new host until each CA for it is there.

**The app checks what it signs.** The CA key must have the signature of the gateway on the roster. Each host must be a word of the policy files that the owner approved or approves now. The app shows the hosts of each gateway.

**Each Mac trusts each phone root one time.** `vakhter ca trust` shows a code, and the owner compares it with the one in the app on that device. Only after that does the Mac use a CA under this root. On Linux, `vakhter run` gives the trust to each program, so the gateway uses the CA at once.

**The CA that the gateway made itself stays.** It stays on disk, and a Mac keeps its trust in it. An older vakhter starts with it. On Linux the gateway still makes a new one for each new host, for the same reason. An owner with passkeys and no app uses only this CA, as before.

**A device that leaves the roster takes its root with it.** The CA that runs goes on until another device signs a new one, so that no call fails. Then `vakhter ca trust` removes the old root, and `vakhter status` and `vakhter doctor` ask for that.

## Consequences

- Programs that `vakhter run` started need one last restart, when the gateway first uses a CA under a phone root. Later CAs need none.
- A lost or replaced iPhone, or a new face or finger on it, means one `vakhter ca trust` on each Mac. Trust the root of an iPad in advance, and only the removal is left.
- A Mac app can no longer approve a policy with a new host. It says to use the iPhone or iPad.
- A phone root has no limit of hosts. If somebody can use the approve key, each Mac accepts their certificates for any host. That person could already approve each policy and each release, and a release is a program for root ([ADR 0094](0094-one-approval-upgrades-every-computer.md)).
- Each Mac now also accepts the CA of another gateway, for the hosts of the tools there. Root on one gateway could open the calls of another Mac to those hosts, if it also controls the network between them.
- A way back to an older vakhter works. On a Mac, hosts that came after this change need `vakhter ca trust` there again.
- The limit is for DNS names, as before. A CA can sign for an IP address.

## Options not taken

- **One CA for all gateways.** Each gateway would hold a key that signs for the hosts of all the others.
- **A root key on a gateway.** Root there could sign for each host, with no touch.
- **A key of its own for the root.** It would need a second question for a finger, and a new place in the roster. The approve key signs approvals, which start with the text `vakhter approval 1`, and a certificate starts with the byte `0x30`. So no signature counts as the other kind.
- **The iPhone alone.** Its loss would stop each new host until a new one is paired.

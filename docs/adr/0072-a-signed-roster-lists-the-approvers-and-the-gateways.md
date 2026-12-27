# A signed roster lists the approvers and the gateways

> **Built further by [ADR 0078](0078-the-apps-sign-the-policy-and-its-files-travel-with-the-signature.md):** the apps sign the policy too.

A passkey approves on a web page that the gateway itself sends. A gateway that somebody took over can show one text and ask for a signature on another. A vakhter app writes its own text and signs with a key in the secure chip of its device. The gateways then need one list of those apps and of each other, and no single gateway may be able to change it.

## What is decided

**An approval is a kind, a body and a signature.** The kind is `roster`, `policy` or `request`. The signature covers a fixed first line, the kind and the exact bytes of the body, so an approval of one kind never counts as another. It is ECDSA on P-256, the only key that the secure chip makes. The gateway checks the bytes before it acts on them.

**The hash of an approval leaves the signature out.** ECDSA gives a new signature each time. The same words signed again have the same hash.

**A gateway refuses a field that it does not know.** It must not act on a part of what was signed. So every gateway gets a new version of vakhter before an app writes a new field.

**The roster lists the approvers and the gateways with their public keys, and each version names the one before it.** A gateway takes a version only when it names the version that the gateway has, and an iPhone or iPad on that version signed it. A Mac approver may approve requests and the policy, but it may not change the roster.

**After a split, the next version names both sides.** A gateway on either side takes it.

**The roster names the newest policy that its signer knew.** That policy stays good after the approver that signed it leaves the roster.

**A roster always has an iPhone or iPad.** Without one, nobody could change it again.

**The signature of version 1 proves nothing about the owner.** Anybody can make a version 1. The owner confirms its hash when they pair the gateway.

**The Go tests read examples that the Swift tests of the apps will read too,** in `testdata/approval/`. They say which approvals and rosters are good, and which are not.

## Consequences

- Nothing uses the roster yet. The pairing comes next, and the gateway keys move from the policy to the roster.
- A gateway that missed a version needs each version between, in order.
- `go test ./internal/approval ./internal/roster -update` writes the examples again, with new keys.

## Considered Options

- **Sign the fields, not the bytes.** Go and Swift would each have to write the same JSON for the same fields, and one difference breaks every signature.
- **Two approvers for each change of the roster.** A lost device could block the owner. The kind of the approver is the limit in its place.
- **One gateway holds the roster.** Then a takeover of that gateway changes it for all.

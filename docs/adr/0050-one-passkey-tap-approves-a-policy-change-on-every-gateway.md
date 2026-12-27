# One passkey tap approves a policy change on every gateway

> **Changed by [ADR 0078](0078-the-apps-sign-the-policy-and-its-files-travel-with-the-signature.md) and [ADR 0081](0081-a-passkey-approves-a-policy-on-its-own-gateway-only.md):** an app signs a policy for every gateway, with its files. A passkey tap counts on one gateway only.

This follows [ADR 0046](0046-one-gateway-sends-another-its-owner-secrets-after-one-proof.md) and [ADR 0047](0047-one-passkey-address-for-all-gateways-of-the-tailnet.md). Before this decision, one policy change needed one `vakhter policy approve` and one proof on each gateway: on the Mac, and again over SSH on `hetzner-workbench`. All gateways have one passkey address now, so one passkey signature can be valid on each of them.

## What is decided

**The passkey signs the files and the next version.** `vakhter policy approve` asks one challenge: SHA-256 over a fixed prefix, the next policy version and the hash of the staged files. The hash covers all staged files before the gateway keeps only its own part (ADR 0045). It takes the paths in sorted order, with the length of each path and each content, so the same files give the same hash on each gateway. The text of the approval shows the version and the first 12 digits of the hash. The prefix keeps this challenge apart from the random challenge of each other operation, so a policy signature cannot prove another operation, and the reverse.

**Each gateway checks the signature itself.** A gateway takes a signed policy only when the signature is valid for its own passkeys and for the policy challenge of that version and hash. It applies the signed policy only when its own staged files have that hash. Then it applies all of its own part, as a local `policy approve` does. No gateway trusts another for a policy: the gateway key of the sender only says which gateway carried the signature.

**The version is a counter in the state of each gateway, not a field in the policy files.** `state/policy-version.json` keeps the version that runs and the newest signed policy. Only a passkey signature moves the version. The next version is one more than the highest version that the gateway knows. A gateway refuses a signed policy whose version is not higher than the version that runs and the newest one that it keeps. The versions of two gateways stay in step because each signed policy goes to each gateway, and each gateway takes the highest one. A version can skip numbers on a gateway. The owner keeps no number in the files, so there is no number to change by hand and no number to forget.

**The gateway where the owner taps sends the signature on.** Each gateway sends its newest signed policy, signed with its gateway key, to `POST /relay/policy` on the approval page of each other gateway in its `gateways:` block. It sends at the start, when a new signed policy comes, and again after 30 seconds, then after double the wait each time, up to 10 minutes, until each gateway takes it. A gateway that has it already says yes. A gateway that takes a new one sends it on too, so a gateway that was down gets it from any gateway that is up.

**The signature is kept until its files arrive.** A gateway whose staged files have another hash keeps the signature and waits. When a later stage brings the files with that hash, the stage applies them with no new tap. A gateway that starts applies a kept signature when its staged files match. The gateway writes the policy first and the version after it. If it stops between the two writes, the next start finds the approved files with the hash of the kept signature, and only sets the version.

**A gateway accepts the pages of the other gateways only for a policy challenge.** For every other proof, the origin must be the gateway's own page. For a signed policy, the origin can also be the page of a gateway in its `gateways:` block, made from the gateway name, the domain and the port of its own page. A signature from any other page fails.

**Each entry of `gateways:` can list its own proofs.** The Mac accepts Touch ID and a Linux gateway does not, so before this decision the `gateway:` block of the two machines had different files, and their hashes could not match. Now the files are the same on each gateway:

```yaml
gateway: {proofs: [passkey]}
gateways:
  macbook-tds-1: {key: "ed25519:…", proofs: [passkey, touch_id]}
  hetzner-workbench: {key: "ed25519:…"}
```

A gateway uses the proofs of its own entry when the entry lists them, and the proofs of `gateway:` when it does not. The proofs of another gateway are not part of what a gateway holds, so their change is no change for it.

**Some approvals stay on one gateway.** Removals still apply at once on each gateway, with no proof. Touch ID and the sudo password still approve on the gateway where they are given, and only there: they do not move the version, and nothing goes to the other gateways.

**You trust the page where you tap, for every gateway.** That page shows its own diff, and its approver device check allows the tap. The other gateways do not see the text and do not check the IP of the phone. They trust that page for both, because the signature covers the files and not the text. Root on one gateway can show false text and get a tap for its own files. That tap then applies on each gateway where an attacker can also stage the same files. Before this decision, such a lie worked on one gateway only. This is the cost of one tap.

## What the owner must do once

1. Make the policy files the same on each gateway. Move per-machine values out of the templates: proofs go to the `gateways:` entries, and secrets that only one gateway loads use the `gateways` list of the secret (ADR 0045).
2. Add the `gateways:` block with the gateway key of each gateway, and approve it on each gateway once in the old way. A gateway takes a signed policy only from a gateway in its own running policy.

## Known limits

- An authenticator with a sign count makes each gateway check the count. A carried signature that arrives after a newer local proof with the same key fails. The passkeys of iCloud and 1Password send no count, so they are not affected.
- A gateway that missed each newer signed policy still takes an old one with a higher version than its own. The signature is valid, but an attacker who keeps a copy of it and controls the network of that gateway could choose when it arrives.
- The version check stops a rollback. It does not stop a freeze: an attacker who blocks every stage and every carried signature keeps a gateway on an old policy.

## Considered Options

- A version field in the policy files: the owner must make it higher by hand for each change, and a gateway still cannot know that the number is new to the other gateways.
- One gateway applies the policy and pushes it to the others: then each gateway trusts the pushing gateway for its policy.
- The other gateways pull the signature from the gateway where the owner tapped: a gateway that was down must know where to look, and the tapping gateway can be down when it comes back.
- Keep it as before, with one approve and one proof on each gateway: two commands and two taps for each change.

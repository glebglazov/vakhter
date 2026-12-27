# The Touch ID program goes away

> **Supersedes [ADR 0028](0028-a-root-owned-prompt-program-shows-the-gateways-text.md) and [ADR 0040](0040-the-mac-prompt-program-gives-a-touch-id-proof-asked-with-the-phone-passkey.md).**

The program asked for a finger on the Mac when the only other proof was a phone. The Mac app now approves everything that it approved, for every gateway, and its key is on the roster.

## What is decided

**The program, its LaunchAgent, its pin and its key are gone.** `sudo vakhter setup` and `vakhter uninstall` remove what an older version left.

**A policy with `touch_id` in its `proofs` still loads.** The word does nothing, and the gateway warns about it. So a Mac that starts with its old policy runs on. When it was the only proof, the passkey is accepted.

## Consequences

- A Mac that is on no roster approves on the page, with a passkey.
- After a return to an older vakhter, `vakhter proof enroll --touch-id` makes a new key.

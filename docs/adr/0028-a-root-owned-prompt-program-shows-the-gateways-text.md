---
status: superseded by ADR-0082
---
# A prompt program that root owns shows the gateway's text for each Touch ID proof

> **Superseded by [ADR 0082](0082-the-touch-id-program-goes-away.md):** the Mac app approves, and the prompt program is gone.

> **Built by [ADR-0040](0040-the-mac-prompt-program-gives-a-touch-id-proof-asked-with-the-phone-passkey.md):** the program is built, and the gateway asks it at the same time as the phone. The ADR records how setup pins the program and what the limits are.

A Secure Enclave key signs whatever its caller gives it, and the caller also writes the Touch ID prompt. If the CLI that runs as you held the key, an agent could show "approve agent session" and get a new broad grant signed. So a separate prompt program holds the key. Root owns its binary, and a LaunchAgent starts it in your session. The tool gateway sends it the text of each operation, and accepts a Touch ID proof only from that program. The program runs as you, so the gateway checks its code and not its path. The binary has the hardened runtime, which refuses injected libraries and a debugger. `install` records its code hash, and the gateway checks the code of the socket peer against that hash through the peer's audit token. The key accepts a fingerprint only (`biometryCurrentSet`), so a password is accepted only where the policy names `sudo_password` (see [ADR 0025](0025-each-installation-names-the-proofs-it-accepts.md)).

The sudo password proof keeps this limit, because over SSH there is no prompt program, and a root peer is all that the gateway can check.

## Considered Options

- The CLI holds the key and writes the prompt until phone approval exists: fewer parts, but a proof then stops only an agent that does not try.
- `userPresence` for the key: works with the lid closed, but the macOS dialog then also takes the login password, which is the sudo password, and a policy with `proofs: [touch_id]` would accept a password.

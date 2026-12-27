# vakhter runs as a system user, and a human token needs a Touch ID proof

> **Changed by [ADR 0082](0082-the-touch-id-program-goes-away.md):** the Touch ID proof is gone.

On your Mac, vakhter runs as a system user from a LaunchDaemon, with a home that you cannot write. `token issue` and `token revoke` ask the tool gateway through a Unix socket and no longer write `tokens.json`. A human token, or a token for a caller with a broad grant, needs a proof that a person is present. `token issue` signs its request with a Secure Enclave key that needs Touch ID for each use, and the tool gateway checks the signature with the public key. An agent cannot press Touch ID, so it cannot become you. A system user cannot show a Touch ID prompt, so the prompt comes from the command that runs as you; the phone approval stays the proof for marked operations.

This replaces the part of the agent session decision that accepts that any process of yours can become any caller. It is built after the reload and token lifetime work, because those commands then move behind the socket one time.

Still open: how agent sessions get their tokens from the program that starts them, and whether agents run in the srt sandbox so that they cannot read your token file or other processes' env.

## Considered Options

- Build it first, before token references: the strongest fix first, but every other change then waits for it, and the secrets in the env files are the larger hole today.
- Keep the old decision until the remote tool gateway: grants on your Mac stay a guard against mistakes only.

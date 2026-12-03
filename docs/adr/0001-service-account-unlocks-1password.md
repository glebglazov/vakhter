# A 1Password service account unlocks the tool gateway

> **Amended by [ADR 0037](0037-a-secret-source-names-who-reads-it-and-the-owner-loads-what-only-the-owner-reads.md):** a service account is the way for a source with `read_by: gateway`, not the only way. A source with `read_by: owner` has no secret zero, and the owner loads its secrets from their own 1Password, Private vault included.

For a source with `read_by: gateway`, the tool gateway reads its secrets with a 1Password service account that can read only the Gateway vault. Thus the tool gateway starts with no prompt, also after a reboot, and a stolen service account token opens one vault, not your Private vault. The cost: each secret of such a source moves out of Private one time, because 1Password does not let a service account read a built-in vault.

## Considered Options

- Unlock once when the tool gateway starts: no secret zero at rest, but agents wait after each reboot until you unlock.
- A 1Password Connect server: a second server with its own token at rest, and its cache solves rate limits that about 20 secrets do not reach.

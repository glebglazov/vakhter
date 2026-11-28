# A 1Password service account unlocks the tool gateway

The tool gateway reads its secrets with a 1Password service account that can read only the Gateway vault. Thus the tool gateway starts with no prompt, also after a reboot, and a stolen service account token opens one vault, not your Private vault. The cost: each secret moves out of Private one time, because 1Password does not let a service account read a built-in vault.

## Considered Options

- Unlock once when the tool gateway starts: no secret zero at rest, but agents wait after each reboot until you unlock.
- A 1Password Connect server: a second server with its own token at rest, and its cache solves rate limits that about 20 secrets do not reach.

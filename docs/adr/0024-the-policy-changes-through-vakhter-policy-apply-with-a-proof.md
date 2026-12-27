# The policy changes only through vakhter policy apply, with a proof that shows the change

> **Changed by [ADR 0079](0079-a-staged-policy-waits-whole.md):** a stage applies nothing by itself.

> **Changed by [ADR-0031](0031-chezmoi-stages-the-policy-and-only-additions-wait-for-a-proof.md):** chezmoi stages the policy, a removal applies at once, and only an addition waits for a proof.

After [ADR 0021](0021-system-user-and-touch-id-proof.md), the gateway's home, `policy.d/` included, belongs to its system user, and you cannot write it. `vakhter policy apply DIR` sends a new policy over the Unix socket. The tool gateway checks it, finds the grants that change, and the CLI asks for a proof whose prompt names those grants. Only with a valid proof does the tool gateway write the new policy into its home and reload it, as in [ADR 0019](0019-policy-reloads-and-human-tokens-expire.md). chezmoi keeps the source files, and `policy apply` takes them from there.

This closes the path that ADR 0019 accepted: an agent that runs as you can no longer add a grant by writing a file. ADR 0021 is built before agent callers, because without it every other change guards only against mistakes.

## Considered Options

- `sudo` copies the files into the gateway's home: no new command, but the prompt shows only a password, not the grants that change.
- `policy.d/` stays writable by you: no prompt, but any process of yours can give itself a grant.

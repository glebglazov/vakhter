# vakhter reloads the policy when it changes, and a human token lasts 30 days

vakhter reads `policy.d/` again when a file in it changes. It checks the whole new policy, reads only the references that are new, and then changes to it in one step. Calls in progress finish with the old policy. A policy that is not valid, or a reference that does not load, leaves the old policy in place, and vakhter logs the error. Each reload writes an audit line with the grants that changed. A removed grant thus stops at once, and a change needs no restart and no Touch ID for secrets that are already loaded.

A human's gateway token lasts 30 days unless `--ttl` says otherwise. `vakhter token revoke` removes a token, and each `token issue` and `token revoke` writes an audit line.

On your Mac this adds no new path for an agent: a process that runs as you can already change the policy, and the restart was no real check, because its Touch ID prompt does not show the new grant.

## Considered Options

- Reload only on `vakhter policy reload`: a half-written file is never read, but each change needs a command to remember.
- Human tokens with no expiry, and revoke only: no monthly step, but a copy in shell history or a backup works until someone revokes it.

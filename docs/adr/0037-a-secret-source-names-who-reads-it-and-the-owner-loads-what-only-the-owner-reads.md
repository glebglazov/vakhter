# A secret source names who reads it, and the owner loads what only the owner can read

Each secret source in the policy has two keys. `kind` names the store, for example `1password`, and picks the adapter that knows the references of that store. `read_by` is `gateway` or `owner`, and it is required, with no default, because it is a security choice. For `read_by: gateway`, the tool gateway reads the store with the secret zero of the source, as [ADR 0001](0001-service-account-unlocks-1password.md) says. For `read_by: owner`, the source has no secret zero. The owner reads the store with their own session, in their own terminal, and `vakhter secrets load` sends the values to the tool gateway. The secrets stay where they are, also in the Private vault, and no secret moves to a service account.

The tool gateway holds a loaded value only in memory. Nothing is on disk, in a log, in an error or in the audit log. So a restart leaves the secrets of an owner source not loaded until the owner runs `vakhter secrets load` again. Until then, a call that needs such a secret gets 503, and `vakhter doctor` names the command. The tool gateway never reads an owner source by itself, also not at start or at a policy change. It keeps the values that it holds when the policy changes.

The tool gateway says what it needs. `secrets.needs` lists the granted references that are not loaded, by source, and the owner or root can ask it with no proof. `secrets.load` takes the values, and it needs a proof, as a passkey on the phone, with a text such as "Load 11 secrets: personal 9, work 2." It refuses a value for any reference that the list does not hold. A process that runs as the owner can send a request too, so without the proof it could send a value that it made up, for example its own token in place of yours, and your calls would go to an account that it controls. The Touch ID of 1Password does not stop this, because that process does not call `op`. In the same request, the tool gateway reads its own sources again. With `--refresh`, it replaces every held value, so a rotated secret needs no restart. A change of `read_by` is an addition, so it needs a proof like any other right.

`vakhter policy approve` and `vakhter setup` run the load for the owner. The load after an approval is a second proof: the tool gateway knows which references it needs only after the policy applies, and the owner must read the values before the proof. `setup` runs the load as the owner's user, because root has no 1Password session.

The policy on disk that older versions approved has no `read_by`. The tool gateway reads such a source as `gateway`, the only mode that then existed. A staged policy must name `read_by` for every source.

## Considered Options

- One `kind` for each pair, for example `1password-session` and `1password-service-account`: every store has the same question of who reads it, so a second store doubles the names, and each part loses its own tests.
- A helper that runs as the owner and stays connected to the tool gateway: it loads after a restart with no command, but prompts then come with no command from the owner, and it is not known whether the 1Password app integration works for a process with no terminal.
- No proof for a reference that is not loaded: an agent that loads first after each restart wins.
- A read again when the API answers 401: it works only for sources that the gateway reads, and a 401 can also mean a bad call.
- AWS Secrets Manager in the same change: no secret is there today, so no real read can show that the adapter works. The `Store` interface keeps that addition to one more store.

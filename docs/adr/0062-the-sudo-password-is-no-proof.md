# The sudo password is no proof

> **Changed by [ADR 0082](0082-the-touch-id-program-goes-away.md):** `touch_id` is no proof any more.

> **Supersedes [ADR 0025](0025-each-installation-names-the-proofs-it-accepts.md)** for the sudo password. The policy no longer accepts `sudo_password`, and the CLI has no `--sudo` flag.

The proofs that the policy may name are `passkey` and `touch_id`. A policy that names `sudo_password` fails to load, and the error says which proofs are valid, as for any unknown proof. The CLI has no `--sudo` flag and no `prove` command, and the socket has no `prove` operation.

[ADR 0032](0032-a-passkey-on-the-phone-is-the-proof-on-every-machine.md) already limited the sudo password to a machine where no agent runs as your user. That is no machine that this tool gateway is for: its caller is an agent that runs as your user. On such a machine an agent can put a fake `sudo` in your shell files, or read the password from a terminal that it controls, so the proof proved nothing. A gate that guards nothing costs a flag on eight commands, a warning in `status`, and a rule that the owner must keep in mind. The passkey on the phone and Touch ID at the Mac work on every machine that the tool gateway runs on.

Root is still the proof of the operations that only root can send, and these do not use the sudo proof: `proof reset`, `source set`, the handoff of the owner secrets, and the enrollment of the first passkey while none can approve. The socket checks that the peer is root. These keep their behaviour. They are no approval of a policy change, a token or a grant.

## Considered Options

- Keep `sudo_password` as an option and warn: the flag and the proof stay, and the warning does not stop an agent.
- Keep it only where `sudo -n true` fails: the check says that sudo asks for a password, not that no agent can read it.

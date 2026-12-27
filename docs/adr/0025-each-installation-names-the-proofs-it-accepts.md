# Each installation names the proofs it accepts: Touch ID, the sudo password, or both

> **Changed by [ADR 0082](0082-the-touch-id-program-goes-away.md):** `touch_id` is no proof any more.

> **Superseded by [ADR 0062](0062-the-sudo-password-is-no-proof.md) for the sudo password:** the policy accepts `passkey` and `touch_id` only.
>
> **Changed by [ADR-0032](0032-a-passkey-on-the-phone-is-the-proof-on-every-machine.md):** a passkey on the phone is the proof on every machine, and the sudo password is a proof only where no agent runs as your user.

The policy of each installation names the proofs that a person can give: `touch_id`, `sudo_password`, or both. Every prompt from [ADR 0021](0021-system-user-and-touch-id-proof.md) on uses them: a policy change, a human token, the approval of agent sessions, and an elevation. On a Mac at the desk, Touch ID is the proof. Over SSH, or on a machine with no Touch ID, the sudo password is the proof.

For the sudo password, the CLI runs its socket request as `sudo -k`, so sudo asks for the password each time and does not use a password from the last minutes. The tool gateway accepts the request as proven when the peer of the socket is root.

The sudo password is the weaker proof. An agent can read a password that you type into its terminal, and it can then use the password again. A Touch ID signature is made in the Secure Enclave and cannot be copied. So an installation accepts the sudo password only when it needs one, and the policy says so in one line that a reader can see.

## Considered Options

- Touch ID only, as ADR 0021 says: the strongest proof, but no policy change and no token over SSH.
- The sudo password everywhere: one proof for each machine, but the weaker proof also on the Mac that has Touch ID.

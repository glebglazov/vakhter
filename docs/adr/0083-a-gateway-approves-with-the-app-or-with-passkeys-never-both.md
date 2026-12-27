# A gateway approves with the app or with passkeys, never both

> **Changes [ADR 0073](0073-a-phone-pairs-a-gateway-with-a-code-and-six-digits.md) and [ADR 0081](0081-a-passkey-approves-a-policy-on-its-own-gateway-only.md):** a paired gateway takes no passkey.

A gateway could have a roster and passkeys at the same time. These are two lists of who can approve, on two screens, with two commands to clear them (`proof reset` and `pair --replace`). An owner who removed a lost phone in the app could forget its passkey. A tricked touch in the Mac app could add a passkey, which then approved with no touch in the app.

## What is decided

**A roster ends the passkeys.** When the owner types the digits of a pairing, the gateway removes its passkeys, their approver devices and each registration that waits. While it has a roster, it refuses a new passkey, also from root. A gateway of an older vakhter that has both removes the passkeys at its next start, and the audit log names them.

**A gateway that is not on its own roster any more falls back to nothing.** No app and no passkey approves there. `vakhter doctor` says so and names `reset`.

**Three commands start and end everything.** `sudo vakhter setup` installs, updates, and makes the first approver: it pairs with the app or enrolls a passkey, as the owner says. `sudo vakhter reset` removes everybody who can approve and then makes the first approver again. `sudo vakhter uninstall` removes vakhter. `pair`, `pair --replace` and `proof reset` go away.

**A reset keeps the policy, the secrets and the gateway tokens.** It ends the approvals on use that still hold, and removes the browsers that get notices, because the lost phone could have made both.

**A pairing keeps the browsers that get notices.** A notice approves nothing. Its link opens a page that names the app.

## Consequences

- The app has no spare way on a paired gateway. The way back is `sudo` on that machine and an iPhone or iPad.
- Between the reset and the pairing, nobody can approve on that gateway. Before, `pair --replace` kept the old roster until the new phone answered. The owner now says yes to the reset first, and can run it again at any time.
- A reset does not stop the other gateways. They still list this one, and a phone that is on the list gives the same list back.
- A program that runs as root can do a reset, as it could with the two older commands.

## Considered Options

- **Keep passkeys as a spare way in.** The spare way is the one that nobody looks at. It also needs its own list, its own commands and its own part in each recovery.
- **Two approvals for a new passkey.** It protects the second list, and an owner with one device could not use it. With no second list there is nothing to protect.
- **`reset` leaves the gateway with nobody, and `setup` pairs.** Then each recovery needs two commands, and an owner who stops after the first one has a gateway that nobody can approve on.

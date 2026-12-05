# One passkey address for all gateways of the tailnet

This extends [ADR 0032](0032-a-passkey-on-the-phone-is-the-proof-on-every-machine.md). Before this decision, each gateway made its passkeys for its own page name, for example `macbook-tds-1.tail7b22fc.ts.net`. A passkey works only for the rpId that it was made for. Thus the owner had to make one passkey in 1Password for each gateway. With two gateways, 1Password shows two passkeys, and each new gateway adds one more.

## What is decided

**A gateway can use a passkey address that is a suffix of its page name.** `vakhter serve --approve-rp-id tail7b22fc.ts.net` sets the rpId of the approval page. The value must be the page name, or a suffix of it after a dot. The gateway refuses any other value at start. The origin does not change: it stays `https://<name>[:port]`, and the gateway still refuses a signature from another origin. Without the flag, the passkey address is the page name, as before.

**Setup writes the flag into the daemon definition and keeps it.** `sudo vakhter setup --approve-rp-id tail7b22fc.ts.net` writes the flag into the launchd plist or the systemd unit. A later setup or `doctor --fix` without the flag reads the value back from the installed definition, so a rerun does not reset it. To go back to the page name, give the full page name as the value.

**Each passkey records its passkey address.** A passkey that was made for another address cannot sign here. Status, setup and doctor count such passkeys and say so. While no passkey can approve, root can enroll with no proof, so a change of the address takes one enroll.

**One gateway can give its passkeys to another.** `vakhter proof export [--name N]` prints the public half of each passkey that can approve, one JSON line for each. `vakhter proof import [FILE]` reads these lines. An import adds rights, so it needs a proof, or root while no passkey can approve. The import refuses a passkey for another address and a key that is not P-256. A passkey that is already there with the same key is not an error, so an import can run again.

## Considered Options

- One passkey for each gateway, as before: each new gateway adds a passkey in 1Password and a new enroll on each device.
- A Related Origins file (`/.well-known/webauthn`) on one host: the browser support is not complete, and a gateway would depend on the page of another gateway.
- Make the passkey address the tailnet name with no flag: a gateway on a name with no dot, or on another domain, would then not start. The flag keeps the old behaviour as the default.
- Keep the passkey address in a second state file: setup and `doctor --fix` already write the daemon definition, and a second store can disagree with it.

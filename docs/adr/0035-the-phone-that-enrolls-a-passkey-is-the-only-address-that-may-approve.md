---
status: superseded by ADR-0048
---
# The phone that enrolls a passkey is the only address that may approve

> **Superseded by [ADR-0048](0048-approver-devices-are-a-list-apart-from-the-passkeys.md):** the IPs that may approve are a separate list of approver devices, and any passkey signs from each of them. Enroll still adds the device that registers, after the person confirms its IP.

Each enrolled passkey keeps the tailnet IP that its enrollment came from. The approval page accepts a proof only from an IP of an enrolled passkey. While an enrollment waits, its page accepts the registration from any tailnet IP. The CLI then shows that IP, and the passkey counts only after the person at the CLI confirms it. The `--approve-from` flag goes away.

The tailnet names do not tell the devices apart: both iOS devices on this tailnet are named `localhost`. So the person cannot pick the phone from a list, but they can tell whether the IP that just enrolled is the phone in their hand. Without the confirmation, another device on the tailnet could enroll its own passkey during the 5 minutes of an enrollment.

## Considered Options

- Keep `--approve-from` in the root-owned plist: the person must find the phone's IP first, which is the step this replaces.
- Trust the first registration without a confirmation: one step less, but a race on the tailnet gives another device the power to approve.

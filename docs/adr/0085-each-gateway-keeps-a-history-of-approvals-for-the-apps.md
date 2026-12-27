# Each gateway keeps a history of approvals for the apps

A request in the vakhter app goes away when it ends. The owner could not see later what they approved, or that a request came and nobody answered it. The audit log has this, but only on its own computer, between the lines of each API call, and its line of an approved call does not name the device.

## What is decided

**A gateway keeps how each request ended**: its text, when it was asked and ended, the outcome, and the device that approved. The outcome is approved, expired (nobody approved in time) or cancelled (who asked left). Signed versions of the policy and of the roster are in it too, also when an app or another gateway brought them.

**The history is a file of its own, with the last 500 entries.** The audit log grows with each API call, so a search in it takes longer each day. The audit log does not change, and stays the full record.

**An app asks each gateway, and joins the answers.** One signed version is on every gateway with the same ID, its hash, so the app shows it once. The app keeps nothing. When a gateway does not answer, the app says that its part is missing.

**Any app on the roster may read it.** Each app sees the same requests while they wait, so the history gives it nothing new. The call is signed like every other one.

## Consequences

- "Approved" says that somebody approved. It does not say that the operation then worked.
- A gateway that somebody took over can give a false history, as with its audit log.
- A command that the owner approved is in the history as it was in the request. A secret typed in a command is then in both, as it already was in the audit log.
- `sudo vakhter reset` keeps the history, so the next app reads what the earlier ones approved.
- The history starts with this version. A gateway does not fill it from the old audit log, whose lines do not name the device.
- A history that does not read starts again as an empty one. No decision depends on it, so it does not stop the gateway.

## Considered Options

- **Each app keeps what it saw.** An iPhone does not hear what the Mac approved, and a new app would start with nothing.
- **Read the audit log.** It needs a search of all of it for each look, and new fields in it, and the old lines would still not name the device.
- **The gateways send their entries to each other.** The app reaches each gateway by itself, so a second way for the same data adds only more to check.

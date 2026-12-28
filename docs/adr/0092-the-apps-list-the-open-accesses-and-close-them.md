# The apps list the open accesses and close them

An approval on use can hold for a duration, for a reason or for a whole session. After the owner gave it, no screen showed that it still let calls through. The only way to end it before its time was to revoke the token or to restart the gateway, which ends every other approval too.

## What is decided

**An app reads the open accesses from each gateway.** An access is one approval that would let a call through now. It has the facts that the owner approved, since when it is open, until when, and how many calls it let through. The gateway leaves out an access whose command or token ended, and one whose caller lost the grant, for no call can use it.

**An app closes one of them.** The next call then asks again. The answer is the list after it. To close an access that ended already is no error.

**Both calls carry the read key only**, so "Close" asks for no face and no finger. It only takes away, and the owner may be in a hurry. Every app on the roster can close the accesses that another one approved, as it can read the history.

**The audit log has a line for it**, with the outcome `closed` and the name of the device.

## Consequences

- "Close" does not reach what a command has already: AWS keys stay good until AWS ends them, and an SSH login stays open.
- An app that somebody took over can close accesses again and again. It can approve none, and the owner takes it off the roster.
- A restart of the gateway ends all accesses, as before, so the list is then empty.

## Considered Options

- **"Close" with Face ID or Touch ID.** It would protect nothing that matters: the worst result is one more question.
- **Only the history shows it.** It says what was approved, and not what works now.
- **The list in the answer of each pull.** Every use of an access would then end the open call of each app.

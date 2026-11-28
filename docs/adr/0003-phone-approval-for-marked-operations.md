# A person approves marked operations on the phone

The policy allows most operations directly. An operation that the policy marks, for example a merge or a delete, waits for an approval on your phone, and fails after a timeout. Unattended runs stop only on marked operations. The tool gateway runs as a system user outside your login session, so it cannot show a Touch ID prompt; the approval goes to the phone, and the phone calls the tool gateway back over the tailnet.

## Considered Options

- Policy only: never blocks on a person, but a risky operation is either always allowed or always refused.

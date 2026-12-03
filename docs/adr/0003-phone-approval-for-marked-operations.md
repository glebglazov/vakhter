# A person approves marked operations on the phone

> **Amended by [ADR 0038](0038-an-agent-session-gets-its-own-token-and-a-marked-grant-needs-a-phone-approval-on-use.md):** the first marks that are built are on a grant, not on a method and path: a use of a marked grant waits for an approval, and the approval holds for a time. Marks on operations wait for the operation rules of [ADR 0033](0033-operation-rules-limit-each-grant-to-listed-methods-and-paths.md).

The policy allows most operations directly. An operation that the policy marks, for example a merge or a delete, waits for an approval on your phone, and fails after a timeout. Unattended runs stop only on marked operations. The tool gateway runs as a system user outside your login session, so it cannot show a Touch ID prompt; the approval goes to the phone, and the phone calls the tool gateway back over the tailnet.

## Considered Options

- Policy only: never blocks on a person, but a risky operation is either always allowed or always refused.

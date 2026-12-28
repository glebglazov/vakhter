# An approval on use may hold for one command

> **Amended by [ADR 0068](0068-an-approval-on-use-may-hold-for-one-reason.md):** a fourth mark, `reason`, holds for the commands that give the same reason.

> **Amended by [ADR 0091](0091-the-approval-of-a-command-ends-with-the-command.md):** the approval ends when the command ends, and not after 8 hours.

An approval with the mark `session` lets every later command of the agent session use the grant. The owner approves one command, with its reason, and the next commands use the grant with no new request and no reason. For a wide grant, such as AWS keys with the owner's own rights (ADR 0058), that is too much.

## What is decided

**A third mark, `command`.** `approvals: {aws/tds-agent: command}` holds an approval for one intent (ADR 0059). The gateway keeps the approval under the token, the grant and the intent ID. A later call that carries the same intent uses the grant with no new request, until the intent ends after 8 hours. A call with another intent makes a new request, with its own command line and reason.

- A call with no intent cannot be told apart from the next command, so its approval holds for no later call. Only the calls that wait on that request go through.
- `command` is the strictest mark. A change from `command` to any duration or to `session` is an addition, and a change to `command` is a removal.
- An agent must give a reason for each command, so each request shows one.

## Consequences

- One command that calls many times, such as kubectl that gets a token again, or a script, asks once.
- A session that runs ten commands asks ten times. Use `command` for wide grants, and `session` or a duration for narrow ones.

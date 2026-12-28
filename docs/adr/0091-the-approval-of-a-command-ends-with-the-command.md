# The approval of a command ends with the command

A request with the mark `command` says "this command may use it until it ends". The gateway did not see the end of a command. It kept the approval for the 8 hours of the intent ([ADR 0060](0060-an-approval-on-use-may-hold-for-one-command.md)), so a process that the command left behind could use the grant long after the owner saw the command end.

## What is decided

**The gateway remembers the process of a command, and looks at it before each use of an approval.** The process is the one that registers the intent, or its parent for `vakhter aws credentials`. `vakhter run` becomes the command with an exec, which keeps the process. The process is its ID and its start time, because the kernel gives the ID of an ended process to a new one.

**A call after the end asks each time.** It still shows the command and its reason, because its intent stays. But no approval of it lasts, as for a call that names no command.

**When the gateway cannot see the process, the 8 hours stay.** This is so when the kernel does not show it, for example in another container.

## Consequences

- A command that starts a server in the background and ends takes the approval of that server away. Run the server itself with `vakhter run`.
- The other marks do not change: `session`, a duration and `reason` are not about one command.
- AWS keys that a command got before its end stay good until AWS ends them. The gateway cannot take them back.

## Considered Options

- **The command tells the gateway that it ends.** `vakhter run` becomes the command, so nothing of vakhter is left to tell it, and a command that is killed tells nothing.
- **The process ID alone.** A new process can get the same ID, and it would hold the approval.
- **A shorter limit.** A long command would ask in the middle, and a short one would still leave its approval open.

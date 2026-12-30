# A request waits as long as a call can use it

An approval on use holds the call for 30 seconds, and its request stayed on the phone for 60 seconds. An agent that got the 403 tried again, so each minute the phone got a new request for the same work. Most taps came when the command that asked had ended, and with the mark `command` such a tap let nothing through.

## What is decided

**A request for an approval on use stays open for 10 minutes.** This is the time that a policy change has. A retry in that time joins the open request and sends nothing to the phone. The other operations keep their 60 seconds, because their command waits for them.

**With the mark `command`, the request ends with its command.** The approval lets no other command through, so after the end a tap is of no use. The gateway looks at the process of the command ([ADR 0091](0091-the-approval-of-a-command-ends-with-the-command.md)) each second while the request is open. When it cannot see the process, or the call names no command, the request ends when no call waits on it.

**The refusal tells the agent what to do.** It says how long the request waits, and that the agent must not run the command in a loop. With the mark `reason`, it says to keep the words of the reason, because other words make a new request.

## Consequences

- A tap can come minutes after the call got its 403. The next call with the same mark then goes through. For the marks `session`, a time and `reason`, the time of the approval starts at the tap.
- A request can wait when no command waits for it now.
- A command that starts a process in the background and ends takes the request of that process away. A new call of the process asks again.

## Considered Options

- **Hold the call for longer.** Programs have their own time limits, and many end before 60 seconds.
- **Wait 10 minutes with the mark `command` too.** The phone would show requests that a tap cannot serve.
- **Refuse retries for some time.** It would also stop a person who runs the command again after the tap.

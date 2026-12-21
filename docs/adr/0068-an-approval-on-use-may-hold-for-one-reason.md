# An approval on use may hold for one reason

> Amends [ADR 0060](0060-an-approval-on-use-may-hold-for-one-command.md) with a fourth mark.

The mark `command` (ADR 0060) asks once for each command. Each `aws` or `kubectl` process is its own command, so a short piece of work on a cluster sends ten requests to the phone, and the owner taps through them without reading. The mark `session` and a duration ask once, but after that, the agent can use the grant for any other work, and the owner never hears of the change. The owner wants a request when the purpose of the agent changes, not one for each command. This is a check that keeps the agent in line with what the owner approved, not a guard: the reason is a claim, and an agent that lies gets through.

## What is decided

**A fourth mark, `reason`, or `reason` with a duration, such as `reason 30m`.** The gateway keeps the approval under the token, the grant and the reason of the intent (ADR 0059). A later call of any command of the same token that gives the same reason uses the grant with no new request, until the duration ends, or until the token ends when the mark names no duration. A call with another reason makes a new request, with its own command line and reason.

- The reasons match when they are the same after the gateway makes the letters lower case and puts one space between words. Any other change of the words is a new reason. A loose match would let an agent stretch one approval over other work.
- The gateway compares the reason that it keeps, which it cuts to 140 characters. The owner saw those characters.
- A call with no reason cannot be told apart from the next one, so its approval holds for no later call, as for `command`.
- Calls of one token with the same reason that wait at the same time share one request.
- The text says what the approval gives: "Approve, and each command of this session that gives this reason may use aws/tds-agent for 30m."

**A mark is now a scope and a hold.** The scope is which calls of the token one approval covers: one command, one reason, or every call. The hold is how long it holds: a duration, or until the token ends. The scopes go from `command` to `reason` to every call, and a shorter hold is stricter. When a staged policy changes a mark, the mark that applies at once has the narrower scope and the shorter hold of the two (ADR 0031). So `15m` to `reason 15m` applies at once, `reason 15m` to `reason 1h` waits for a proof, and `reason 1h` to `15m` waits, and until it is approved `reason 15m` applies.

**The 403 for an agent with no reason tells it to give the purpose of its task, with the same words for each command of that task.**

## Consequences

- An agent must keep the words of its reason the same for one task. An agent that writes a new sentence for each command asks for each command, as with `command`. The instruction to the agent decides how many requests the owner gets.
- An approval for one reason holds only for the token that asked. Another agent session with the same reason asks again.

## Considered Options

- A task intent that the agent starts with a command (`vakhter intent start`) and whose ID it gives to each command: more exact, but each shell call of an agent starts with no state, so agents would lose the ID. The reason text gives the same result with nothing new to learn.
- A loose match of reasons: fewer requests when the agent changes its words, but the owner could not tell which later work an approval covers.
- A shorter duration, such as `5m`: fewer requests than `command`, but a new purpose inside the 5 minutes asks nothing.

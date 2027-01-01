# The gateways give each other the staged policy

> **Changes [ADR 0079](0079-a-staged-policy-waits-whole.md):** a staged policy waits on every gateway of the roster, not only where it was staged.

A policy change waited only on the computer that staged it. When that computer was off, nobody could approve the change until it came back.

## What is decided

**Each gateway sends the staged policy to the others.** It tries again until each one has it, as it does for a policy version. A gateway that took it from another one also sends it on, so the one that staged it can go off.

**It still only waits.** A gateway checks the files as it checks its own stage, and applies nothing. Only your signature applies them. So the message needs no signature of yours, only the gateway key of the sender.

**The newest stage wins, on all gateways.** A stage takes the highest number that its gateway saw, plus one. No clock takes part. Two gateways that did not hear of each other can take the same number. Then the name of the gateway decides, so each one picks the same change.

**A gateway also says that a change waits no more.** The change was approved, or somebody staged the files that run. The number of the change stays on the disk, so an older change does not come back from a gateway that was off.

**The status says where a change comes from.** It names the other gateway that staged it. It warns when a policy version came after the stage, because the files can then take back what that version did. `vakhter policy stage` warns when it replaces the change of another gateway.

## Consequences

- Somebody who controls one gateway can make a change wait on all of them, or replace yours. They cannot apply it. Read the diff in the app before you approve, as before.
- The files that run take a change back on every gateway. So `vakhter policy stage` with old files on one computer can take away the change that you staged on another. The command names that other gateway.
- `--removals-now` still applies only on its own gateway.
- An older vakhter does not take a staged policy. The others try again until it is upgraded.
- A gateway that lost its state folder counts from the start. Its first stage can lose against an older change. Stage again.

## Options not taken

- **The newest time wins.** A computer with a wrong clock would win or lose each time.
- **Every staged change waits, one for each gateway.** You would have to choose between whole policies, and each of them leaves out the changes of the others.
- **Ask the other gateways at `vakhter policy approve`.** The computer that staged it can be off at that moment, which is the case to solve.

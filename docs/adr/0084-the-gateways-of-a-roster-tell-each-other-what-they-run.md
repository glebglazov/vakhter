# The gateways of a roster tell each other what they run

`vakhter status` showed only its own gateway. An owner with three gateways could forget to update one, and found out when a policy change failed there. A forgotten gateway can also keep a security bug that the others no longer have.

## What is decided

**`vakhter status` asks each other gateway of the roster.** For each one it shows the program, the policy version and the roster version, and what is old. The gateways are asked at the same time, for 5 seconds at most, so a laptop that sleeps does not hold the command.

**Ask and answer are signed with the gateway keys.** The answer names the nonce of the ask, so an older answer does not count. A gateway answers only a gateway that it knows. The answer has versions and short hashes, and no line of the policy. It also says if a new gateway CA waits there ([ADR 0080](0080-a-new-gateway-ca-waits-beside-the-old-one.md)), and does not name the hosts.

**The answer also says what else needs the owner there**: the number of secrets that are not loaded, if a staged policy waits, and when the certificate of the approval page ends. It names no secret. Before, only a look on that computer showed these. `vakhter status` shows them only when something is wrong.

**The program is the commit that it was built from, with the time of the commit.** Go writes both into the binary. The hash of the file differs between two kinds of processor, so it cannot compare a Mac with a Linux server.

**The newest program is the latest commit among the gateways and the command itself.** Nobody asks the internet. A build with changes that are in no commit is shown as such, and makes no other gateway old.

**A gateway that has no page for this question has an old program.** So the first use after this change already tells which gateways need the update.

## Consequences

- The answer finds a forgotten update. It does not find a gateway that somebody took over, because that one says what it likes. It can also name a commit from the future, so that the others look old.
- When every gateway and the command are old, all of them are "up to date".
- Go does not write the commit in a linked git worktree. Such a program has no age, and `vakhter status` says so.
- A good ask writes no audit line. A refused one does.

## Considered Options

- **A version number in the build.** Each build outside `make` would lack it, and two builds between two releases would have the same one.
- **Compare with the public repository.** It would tell a third party which gateways run, and an owner may build from their own copy.
- **Let each gateway send its state with the roster.** The state is then as old as the last send, and an owner asks to know how things are now.

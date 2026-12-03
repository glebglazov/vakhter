# vakhter doctor fixes only what root can fix, and never gives a proof

`vakhter doctor` checks the parts of the tool gateway in order, so that the first failed check is the root cause. `sudo vakhter doctor --fix` fixes the faults that root alone can fix, such as a stopped daemon, an old binary or an old certificate. For every other fault it prints the one command that fixes it. It never enrolls a passkey, issues a token or approves a policy change, because each of these needs a proof. If doctor could do them, a process of yours could run doctor to get past the proof.

## Considered Options

- doctor asks for sudo by itself when a fix needs it: one command less, but it asks for the password in the middle of a run, which teaches you to type it whenever asked.
- doctor only checks: the safest, but each mechanical fix stays manual.

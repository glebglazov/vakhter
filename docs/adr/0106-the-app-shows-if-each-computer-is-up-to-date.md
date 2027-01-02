# The app shows if each computer is up to date

> **Changes [ADR 0103](0103-a-source-answers-few-wrong-codes-and-warns-the-owner.md):** the app asks for a secrets compare too, when the owner opens the list or pulls it down.

The app showed "Online" for each computer that answered, also for one that waited for its owner. Only `vakhter status` in a terminal said which computer missed a policy, a secret or a certificate. An owner with only the phone at hand could not know.

## What is decided

**"Up to date" in the app means all that `vakhter status` checks under `gateways:`.** With fewer checks, a Mac with a new gateway CA that waits would look good while its calls fail. Each line is up to date, updating, needs you, or no answer. Updating normally ends by itself, such as a policy version on its way. Its line says what to run when it stays. Needs you gives the reason and the command.

**The app asks each gateway for its own state,** with a new signed call, `/app/state`. The gateway answers with the state that it gives to the other gateways ([ADR 0084](0084-the-gateways-of-a-roster-tell-each-other-what-they-run.md)). The app compares the answers itself. It asks when the list opens, and each minute while the list shows. While something is on its way to a computer, it asks each 5 seconds.

**Only an act of the owner compares the secrets.** While the secrets differ, each compare is a wrong code. An ask each minute would reach 100 wrong codes in a day, and the source would warn of an attack that is none. So the app asks for a compare when the owner opens the list or pulls it down, and keeps that answer between them. A gateway gives one answer to all apps for a minute, except after a pull down or after a load there.

**The app gets the names of the secrets that are not loaded,** with the name of their secret source. Another gateway still gets only the number. Each app already holds the whole policy, which has these names. It gets no value, no reference and no error text.

**The commands come from the app.** A gateway that somebody took over could otherwise tell the owner what to run. What a gateway says itself, such as why a release failed, is in quotes, and a name that the policy does not allow is not shown. For the same reason, the app names the source of the secrets only when it is a computer on its list.

**The rules are in Go and in Swift, and one file of examples checks both.** So a test fails when the command and the app disagree on one of them. The command also knows its own program, and the app knows its own list and policy. So one of them can see first that something newer exists.

## Consequences

- A gateway that somebody took over can say that it is up to date. The line finds what the owner forgot, and not an attack.
- After the owner repairs secrets that differ, the line stays until a compare works again after the owner opens the list or pulls it down. A source that is off does not remove it. But with two lead gateways, a good compare with the other one does, as in `vakhter status`.
- A computer that is off shows "No answer", and never its last state as the one of now. Its details show the last answer with the time.
- The Mac app shows the same lines and details. "Check again" is its pull down. It cannot change the list, so it sends the owner to an iPhone or iPad to repair it.
- The app shows the computers on its list. `vakhter status` also names one that only the policy has, because nobody paired it.
- When all computers have the same old program, each one is up to date, as in `vakhter status`. The app does not ask the internet.

## Options not taken

- **The state in each pull.** An app pulls all the time while it is open, also when nobody looks at the list.
- **One gateway asks the others for the app.** It can be off, and it would speak for the others.
- **Only the number of missing secrets.** With the name of the secret source, the owner knows which 1Password account to open.

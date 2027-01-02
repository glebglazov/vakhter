# A source answers few wrong codes and warns the owner

> **Changes [ADR 0101](0101-a-receiving-gateway-asks-its-source-if-both-hold-the-same-secrets.md):** the source answers only for all the secrets that it sends to the receiver, and only a few wrong codes.
>
> **Changed by [ADR 0106](0106-the-app-shows-if-each-computer-is-up-to-date.md):** the app asks about the secrets too, when the owner opens its list or pulls it down.

A receiver asks its source if both hold the same secrets. Somebody with the gateway key of the receiver, and with none of its secrets, could ask too: for one secret alone, as fast as the network lets them, with no approval. A test found a value of 4 digits in 2.3 seconds. The gateway key is in a file, so a backup of the disk can have it, and owner values are in no file.

## What is decided

**A code must be of all the secrets that the source sends to that receiver.** With any other list, the source says that it cannot tell. It also says this when it has not loaded one of them itself, because the set would shrink to the others. So one long random token in the set protects the weak secrets beside it: a guess is right only when all values are right.

**After 10 wrong codes in a minute, the source answers no code of that receiver,** also not a right one, because the answer would show it. This is for a receiver that gets weak secrets only. Right codes do not count, so `vakhter status` can run as often as you like while the secrets are the same.

**The source warns the owner** at the limit, and at 100 wrong codes in a day, because somebody who knows the limit stays below it. The phones get a notice, at most one each hour for each receiver. `vakhter status` shows the warning for 7 days, also after a restart. The notice is the alarm, because nobody runs `vakhter status` all the time, and the status is the record.

**The warning names an attack and a bug.** vakhter cannot tell them apart. A script that runs `vakhter status` again and again while secrets differ gives the same warning.

**Only `vakhter status` asks about the secrets.** `vakhter upgrade` asks each gateway for its state every 3 seconds. While secrets differ, each of these asks would be a wrong code, and the upgrade would set off the warning. A receiver says in its ask that a person wants to know. An older vakhter does not say it and compares each time, so the source answers that it cannot tell, and does not count the code. Somebody who leaves it out learns nothing.

**Each yes and each no writes an audit line.** Before, a right guess left no trace.

## Consequences

- With weak secrets only, slow guesses still work: 10 each minute try all values of 4 digits in 17 hours. The owner gets the warning after the first 100, or at most 10 minutes.
- With fewer than 100 guesses a day there is no warning, only audit lines. Then a value of 4 digits takes up to 101 days, when it is the only one that somebody does not know.
- A receiver that lacks a secret gets no answer about the others. `vakhter status` already says that it lacks one.
- Somebody with the gateway key can use up the limit, and then the status makes no claim for that receiver. The warning says why.
- The counts are only in memory. A restart of the source starts them again, and the warnings stay.
- While a receiver has an older vakhter, `vakhter status` makes no claim about its secrets.
- A notice hub with an older vakhter refuses the new notice. The source then sends its own, as when the hub is off.

## Options not taken

- **A limit on all codes.** A script that runs `vakhter status` each few seconds would then warn, with nothing wrong.
- **A stricter limit, such as one each hour.** After a rotation, the status would stop saying that the secrets differ while they do.
- **Only the audit log.** It has a line for each API call, and nobody reads it for this.

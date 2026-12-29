# One approval on an iPhone or iPad upgrades every computer

`make deploy` built vakhter for each gateway, copied it there with ssh, and ran `sudo vakhter setup` on each one. The owner typed a sudo password for each computer, and updated the Mac app and the iPhone app apart from that. A computer that was off stayed old until the owner thought of it.

## What is decided

**`vakhter upgrade` replaces it.** The command builds the newest commit from a clone of its own, and the owner signs the release once. Each computer then installs it with no password.

**Only an iPhone or iPad signs a release.** The program runs as root on every computer. An agent works on the Macs, so the approval must come from a device where no agent runs. An approval of the Mac app does not count.

**The owner signs hashes.** A release names its commit, its changes, and the hash and size of each file. The terminal and the app each make a code of 16 characters from all of it, and the owner compares them. It does not matter who carries the files.

**The gateways carry a release and trust nobody for it.** The Mac that built it gives the files to its own gateway, and the gateways send them to each other. Each one keeps the files of the newest release, so a computer that was off gets them later.

**A root job on each computer installs, and it does not trust its gateway.** The upgrader has its own copy of the roster, which starts at `sudo vakhter setup`, when the owner compares it with the app. It copies a file to a folder of root before it checks the hash.

**A new program is on trial for 90 seconds.** The upgrader keeps the old program and the old state. When the new gateway does not answer, both come back, and that release is not tried again. During the trial the gateway keeps no change, so the way back loses none.

**Each release names the one before it**, as the versions of the policy and the roster do. So nobody can bring back an old release.

**`sudo vakhter setup` stays.** It puts the first upgrader on a computer, and it is the way out when an upgrader does not work.

## Consequences

- An agent that changes the build before the approval gets its program signed: both codes are then the same. `make deploy` had this risk too. The clone of its own stops only a change in the owner's folder.
- The computer that builds needs git and Go. No other one does.
- A computer that does not have the newest roster yet can still take a release that a removed iPhone signed.
- After a power cut in the middle of an upgrade, the computer ends it or goes back by itself. The loaded secrets are then gone, as after each restart.

## Considered Options

- **Keep `make deploy` and make it easier.** It still needs ssh and a password for each computer, and a computer that is on.
- **Download signed builds from GitHub.** An account there, or its build machine, could then give a program to root on each computer. The owner has no build of their own to compare.
- **Let the Mac app approve too.** An agent on that Mac could control what the app shows.
- **Let the gateway install.** It would need root, and it reads messages from the network.

# A release brings the Mac app

[ADR 0094](0094-one-approval-upgrades-every-computer.md) upgrades the gateway of every computer with one approval. The owner still ran `make mac-app` on each Mac.

## What is decided

**`vakhter upgrade` builds the Mac app too**, and puts it in the release as one more file. The approval covers it, and the gateways carry it as they carry a program.

**The app that is on the building Mac says how to sign.** Its signature has the Apple team and the app ID, so the clone needs no configuration. A computer with no app makes a release without one, and says so. `--no-app` leaves it out.

**An app replaces only one with the same team and app ID.** macOS gives the keys of an app only to a program with these two values. Another app would start with no keys, and the owner would have to pair the Mac again. The upgrade then installs the gateway, leaves the app, and says why.

**Root checks the file, and a program of the owner replaces the app.** `/Applications` can hold links that a program of the owner made, so root writes nothing there. The two apps change places in one step. When the app was open, it opens again.

**A Mac with no vakhter app gets none.**

**The app keeps its development signature.** Its Apple profile names the Macs of the team, and an app that one of them signs starts on the others. We tried this with a small app on two Macs.

## Consequences

- An app that does not install does not stop the new gateway. `vakhter status` and the app show the reason.
- A new Mac needs `make mac-app` once, and so does a Mac whose Apple device ID is not in the profile.
- A program that runs as the owner can still change the app after it is there, as before.
- The computer that builds needs Xcode for the app. A gateway needs nothing new.

## Considered Options

- **Developer ID and notarization.** The app would start on each Mac with no list of devices. But Apple would get each build, and nothing here needs it.
- **Let each Mac build its own app.** It would need Xcode and the source on each one, and the owner could not compare one hash.
- **Let root replace the app.** Root would then follow links that a program of the owner made.

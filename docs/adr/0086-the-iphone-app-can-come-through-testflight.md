# The iPhone app can come through TestFlight

> **Amended by [ADR 0099](0099-an-app-store-connect-key-may-upload-when-vakhter-holds-it.md):** an upload may use an API key when the gateway holds it.

The app came to an iPhone or iPad only from Xcode, on a Mac that is paired with the device. For more than one device this is slow, and it fails when the device is not near.

## What is decided

**`make testflight` uploads the app.** Its script, `scripts/ios-testflight`, is a copy. The original is in muxify-dev/muxify-mobile, and more apps use it. `scripts/shared-scripts check ios-testflight` says when a copy is old. The build number is the commit count, so it names one commit.

**`vakhter upgrade` runs it when the code of the iPhone app changed** since the oldest version that a computer has. The Mac app on that Mac gives the team and the app ID. `--no-testflight` leaves the upload out.

**The build knows the day when it ends.** Apple stops a TestFlight build after 90 days, and the app has no profile there to read. So the script writes the day into the build. The app and `vakhter doctor` warn 30 days before, as they do for a profile.

**The owner turns automatic updates off.** An agent on a Mac with the Apple account could upload a false app. With automatic updates it would come to the iPhone with no question.

**The upload uses the account in Xcode, and no API key.** An API key is a file, and a program that reads it can upload from anywhere.

## Consequences

- The owner uploads a new build at least each 90 days, also when nothing changed. With no new commit, a new `VERSION` is enough.
- A TestFlight build gets its notices from the production server of Apple, so the push key must be for Production. The gateway picks the server for each app.
- The Mac app stays with `make mac-app`: TestFlight takes only a Mac app in the sandbox of Apple.

## Considered Options

- **fastlane.** It adds Ruby and a second configuration for two calls of `xcodebuild`.
- **A script of vakhter's own.** VCDR has one already, and the two would drift apart.
- **The App Store.** Each owner builds the app with a team of their own, and a review by Apple gives this app nothing.

# An App Store Connect key may upload when vakhter holds it

> Amends [ADR 0086](0086-the-iphone-app-can-come-through-testflight.md), which lets only the account in Xcode upload.

ADR 0086 refuses an App Store Connect API key, because it is a file, and a program that reads it can upload from anywhere. The account in Xcode has two problems of its own. Its sign-in ends without a warning, and then an upload needs a person at the Mac. And while it is good, an agent on that Mac can upload, and nothing asks the owner.

## What is decided

**An upload may use an API key that the gateway holds.** Apple takes a JWT that the key signed, and not the key. An adapter ([ADR 0054](0054-a-tool-names-its-token-place-or-an-adapter-script.md)) signs one for each call, good for 2 minutes. So no file has the key, and the program that uploads never sees it or the JWT.

**The adapter is an example.** `examples/adapters/app-store-connect.star` goes with the others. vakhter's own code does not change.

**The adapter finds the gateway token also in a JWT that nobody signed.** The `asc` command refuses a token that does not look like a JWT, so its caller puts the gateway token in the claim `gateway_token` of one. The claim and not the key ID holds it, because `asc auth status` prints the key ID.

**The advice is the role Developer and the mark `command`.** The role is a limit that Apple keeps, also when a rule of the policy has a gap. With the mark, each upload asks the owner.

## Consequences

- The app needs its App Store signature from a distribution certificate on the Mac. `xcodebuild` can sign with an API key only when it gets the key file, and the gateway gives no key away.
- The approval shows the command, the reason and the call. It does not show what is in the app. The owner still turns automatic updates off, and compares the build number.
- While Xcode has the account, an agent can still upload with it. The owner signs out of Xcode.
- The account in Xcode stays the way to upload for each owner who has no API key.

## Considered Options

- **Give the key file to `xcodebuild` for the time of the build.** It needs no certificate on the Mac. But an agent that starts the build can copy the file, and by reports only an Admin key can sign this way.
- **A key with the role Admin and deny rules in the policy.** Such a key can also add and remove users. A deny list is only as good as its last update.
- **A tool kind for App Store Connect in vakhter.** The adapter does the same with no code in the gateway.

# The vakhter app

With the app on an iPhone or iPad, you approve the requests of your agents
with one look or touch. No passkey is needed for this. A notice still comes
from the approval page, and you still approve a policy there.

## Install the app

You build the app yourself, so you need a Mac with Xcode 27 and a paid Apple
developer account. The device needs Tailscale, a passcode, and Face ID or
Touch ID.

Put your team and an app ID of your own in `apple/Local.xcconfig`. Git ignores
this file:

```
DEVELOPMENT_TEAM = ABCDE12345
PRODUCT_BUNDLE_IDENTIFIER = com.example.vakhter
```

Then open the project, choose your device and press Run:

```sh
open apple/Vakhter.xcodeproj
```

The app stops when its Apple profile ends, after one year or less. The app and
`vakhter doctor` warn 30 days before. Install it again before that day: the
new version keeps its keys.

## Pair a computer

Run this on each gateway, over SSH for a server:

```sh
sudo vakhter pair
```

1. In the app, choose **Pair a computer** and scan the code. With no camera,
   type the name of the computer and the code of 26 letters and digits.
2. Read what the app adds, and approve it.
3. Type the 6 digits that the app shows at the terminal. If the app shows no
   digits, press Return: somebody else answered the code, and nothing is kept.

Do it from a computer that you trust. Type the digits only where you run the
command.

The list of your computers and devices is the roster. This shows its version,
and it must be the same on each gateway:

```sh
vakhter status
```

## Add an iPhone or iPad

1. On the new device, choose **Join your other device**. It shows a code.
2. On the old one, choose **Add an iPhone or iPad**, scan that code and
   approve. It shows a code back.
3. Scan that code with the new device.

## Take something off

Swipe a computer or a device to the left in the app. A computer that you take
off still has its secrets, so change those secrets too.

## You lost a device

With another iPhone or iPad on the list, take the lost one off there. If you
lost all of them, run this on each gateway, and pair the new one:

```sh
sudo vakhter pair --replace
```

A new face or finger on the device ends its approve key, so nobody can add
their own and approve. Then the app says that this device cannot approve. It
is the same as a lost device.

## Test the app

```sh
make app-test
```

To use the app by hand in a simulator, start [the sandbox](sandbox.md).

This runs the tests of the shared Swift package. They read the same examples
as the Go tests, in `testdata/approval/`. A simulator can run the app, but it
has no key that asks for a face. There the app itself asks, and that protects
nothing.

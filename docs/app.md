# The vakhter app

With the app on an iPhone or iPad, you approve the requests of your agents
with one look or touch. No passkey is needed for this. You still approve a
policy on the approval page.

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

## Notices

One gateway that is always on sends the notices of all of them, through Apple.
It is the notice hub. Without it, the app shows a request only while it is
open.

1. On [the Keys page of your Apple account](https://developer.apple.com/account/resources/authkeys/list),
   make a key for the Apple Push Notifications service. Choose the environment
   **Sandbox** for an app that Xcode installs, and **Production** for
   TestFlight. Apple gives you the `.p8` file once, so keep it in 1Password.
2. Give the key to the hub. The team ID and the key ID are on the same page:

   ```sh
   op read 'op://VAULT/ITEM/AuthKey.p8' | ssh SERVER sudo vakhter notices key --team TEAM-ID --key-id KEY-ID
   ```

   This needs a `sudo` that asks for no password. Else copy the file to the
   server, run the command there with `< AuthKey.p8`, and delete the file.
3. Name the hub in the policy, and approve that policy:

   ```yaml
   gateway:
     notices_to: SERVER
   ```

   Take out each `notices_to` in the `gateways:` block. A policy cannot have
   both.

4. Open the app while it reaches the hub, and allow notices.

`vakhter status` and `vakhter doctor` on the hub show who gets notices and what
Apple said last.

| Notice | What it says |
| --- | --- |
| A request waits | the name of the gateway |
| The request is closed | takes the place of the one above |
| A policy version runs | the version, and where you approved it |
| Secrets are not loaded | how many |
| A secret source does not answer | its name |

Apple can read a notice, so it holds only this and a random number. It never
holds the text of a request or the name of a secret.

When the hub is off, a gateway sends its own notices to the web page, if you
turned them on there. The app still shows each request while it is open.

If you also have the approval page on your Home Screen, you get each request
twice. Turn off its notices only when you do not need them for a policy: a
policy that waits for your approval sends its notice only there.

Before you install a vakhter from before this version, take `notices_to` out
of `gateway:` and approve that policy. The old version does not know the line,
and does not start with it.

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

This runs the tests of the shared Swift package. They read the same examples
as the Go tests, in `testdata/approval/`. A simulator can run the app, but it
has no key that asks for a face. There the app itself asks, and that protects
nothing.

To use the app by hand in a simulator, start [the sandbox](sandbox.md).

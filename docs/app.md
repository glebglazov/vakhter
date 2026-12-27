# The vakhter app

With the app on an iPhone, iPad or Mac, you approve the requests of your agents
and each change of the policy with one look or touch. No passkey is needed for
this.

The first device is an iPhone or iPad. Only these can change the list of your
computers and devices, so a program that takes over a Mac cannot add itself.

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

1. In the app, choose **Pair a computer**, or **+** when it has a list already,
   and scan the code. With no camera, type the name of the computer and the
   code of 26 letters and digits.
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

The **+** button adds everything: a computer, an iPhone or iPad, and the app of
a Mac. The code says which one it is.

## Add an iPhone or iPad

1. On the new device, choose **Join your other device**. It shows a code.
2. On the old one, press **+**, scan that code and approve. It shows a code
   back.
3. Scan that code with the new device.

## Add the app of a Mac

The Mac needs vakhter, macOS 15 and Touch ID. Pair that Mac first, as above,
and use the same `apple/Local.xcconfig`. Then run this in the vakhter
repository on that Mac:

```sh
make mac-app
```

It builds the app, puts it in `/Applications` and opens it.

1. The window shows a code. In the app on your iPhone, press **+**,
   scan the code and approve.
2. The window shows your computers, and a key stands in the menu bar. The app
   opens at each login. You can turn this off in its window.

Scan the code on the screen of the Mac itself, and not on a shared screen.

When a request waits, on any of your computers, a panel opens at the top right.
It does not take the keyboard. Read it and touch the sensor. When more than one
request waits, or the text is too long for the panel, press **Approve with Touch
ID** first. To refuse, close the panel. The sensor then stops, and the request
ends by itself. When you approve on another device, the panel closes. When you
close it, it stays closed until the next request, and the menu bar shows
how many wait.

The app reaches the vakhter of its own Mac without Tailscale. It needs
Tailscale for the other computers.

### Who can use its key

The key is in the chip of the Mac. Each approval needs a finger, and macOS lets
only a program with your Apple signature use the key. But a program can sign
itself with the Apple certificate in your keychain, and then ask for your finger
with words of its own. A touch on a Mac counts for every gateway, so this can
change the policy of all of them. Touch the sensor only when you expect a
question, and when the panel of vakhter shows it.

If you do not accept this, choose one:

- **Let macOS ask before each use of the certificate.** Open **Keychain
  Access** and find the private key of your "Apple Development" certificate.
  On **Access Control**, choose **Confirm before allowing access** and **Ask
  for Keychain password**. An exception for one app is not enough, because any
  program can start `codesign`. Sign out of your Apple account in Xcode too, or
  a program could make a new certificate. Then test it. This must ask for your
  password, and it must fail when you press **Deny**:

  ```sh
  cp /bin/echo /tmp/sign-test && codesign --force --sign "Apple Development" /tmp/sign-test; rm /tmp/sign-test
  ```

- **Do not install the app on that Mac.** Approve on the iPhone.

## Approve a policy

Stage the files on any gateway and ask for the approval there:

```sh
vakhter policy stage && vakhter policy approve
```

The app shows what changes in the files. It writes this text by itself, from the
files and the last version that it knows. Below it comes what the gateway says:
which secrets it loads, and if it makes a new CA. One approval changes the policy
on every gateway of the list. A gateway that is off gets it when it is back.

With no earlier version, the app shows all files. This is so for the first
policy that you approve in an app. A policy change waits for 10 minutes, so that
you have the time to read it. Each other request waits for 60 seconds.

A computer with a new name and the same key shows as one line, and not as a
removal and an addition of all its lines.

| The app says | What to do |
| --- | --- |
| It runs policy version N, and not the newest one yet | Wait. The app and the other gateways bring it the new one. If it stays, its log says why |
| It runs policy version N, which does not fit | Two devices approved at the same time. Press **Repair the policy**, or approve the next change. Both give every gateway the same files again |
| It shows policy version N, which no device on your list signed | Somebody may have taken over that computer. Take it off the list and change its secrets. After `pair --replace` it can also be an old policy: then press **Repair the policy** |
| It runs policy version N of an app that is not on your list | You used `pair --replace`. The old policy runs on. Press **Read the policy** and approve it |
| Runs only here | Somebody approved it on the web page of that gateway, or used `--removals-now`. The next version from an app replaces it |

### With no app

The link of `vakhter policy approve` opens the approval page. A tap there with a
passkey changes the policy of that gateway only.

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
| A policy version is approved | the version. The hub sends it when it first gets a version with the signature of your device. If you did not approve it, see "You lost a device" |
| Secrets are not loaded | how many |
| A secret source does not answer | its name |

Apple can read a notice, so it holds only this and a random number. It never
holds the text of a request or the name of a secret.

When the hub is off, a gateway sends its own notices to the web page, if you
turned them on there. The app still shows each request while it is open.

If you also have the approval page on your Home Screen, you get each request
twice. You can turn off its notices there.

## Take something off

Swipe a computer or a device to the left in the app. A computer that you take
off still has its secrets, so change those secrets too.

## You lost a device

With another iPhone or iPad on the list, take the lost one off there. If you
lost all of them, run this on each gateway, and pair the new one:

```sh
sudo vakhter pair --replace
```

The policy runs on. The new app shows all of its files, and you approve them
once.

A new face or finger on the device ends its approve key, so nobody can add
their own and approve. Then the app says that this device cannot approve. It
is the same as a lost device. On a Mac, choose **Start again** and scan the new
code with your iPhone. It takes the place of the old one on the list.

## Update vakhter

Update every gateway and every app before the next policy change. An old and a
new version do not read each other's signed policy. Until then, the old policy
runs on.

To go back to a version that has no policy in the app:

1. Take `notices_to` out of `gateway:`, and put back each line that you took out
   for the new version, such as `key`. Approve this on the web page of each
   gateway: the old version reads the files of its own gateway.
2. If `vakhter status` says that a new CA waits, run `vakhter ca trust`. With a CA
   that does not cover the policy, the old version does not start.
3. Install the old version.
4. For Touch ID on the Mac, run `vakhter proof enroll --touch-id` again.

## Test the app

```sh
make app-test
```

This runs the tests of the shared Swift package. They read the same examples
as the Go tests, in `testdata/approval/`. A simulator can run the app, but it
has no key that asks for a face. There the app itself asks, and that protects
nothing.

To use the app by hand in a simulator, start [the sandbox](sandbox.md).

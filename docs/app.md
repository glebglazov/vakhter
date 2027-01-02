# The vakhter app

With the app on an iPhone, iPad or Mac, you approve the requests of your agents
and each change of the policy with one look or touch. A gateway that you pair
with the app takes no passkey.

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

Pair the device with your Mac once: connect it with a cable and trust the Mac.
Then run:

```sh
make install-ios
```

It lists the paired devices, asks which one, builds the app, installs it and
opens it. `make install-ios DEVICE=<id, name or all>` does not ask.

**On a device that has the app from TestFlight, this build takes its place.** Its
notices then need an Apple key for **Sandbox**. The TestFlight app needs one for
**Production**. [Notices](#notices) says how to make the key.

The app stops when its Apple profile ends, after one year or less. The app and
`vakhter doctor` warn 30 days before. Install it again before that day: the
new version keeps its keys.

### With TestFlight, and no cable

TestFlight brings a new version to all your iPhones and iPads over the internet.
But each build works for 90 days only, so upload a new one before that day.
With no app that works, you cannot approve.

Do this once:

1. In [App Store Connect](https://appstoreconnect.apple.com/apps), make an iOS
   app with the app ID of your `apple/Local.xcconfig`.
2. In its TestFlight tab, make an internal group and add yourself. A build for an
   internal group needs no review by Apple.
3. Sign in to your Apple account in Xcode, in **Settings**, **Accounts**.
   To upload with no account there, see
   [below](#with-a-key-that-vakhter-holds-and-no-account-in-xcode).

Then, for each upload, commit your changes and run:

```sh
make testflight
```

`vakhter upgrade` does this upload by itself when the app changed. Run it by hand
before the 90 days end with no change.

The build number is the number of commits, and the version stays the same until
you close it. Add `UPLOAD=0` to build the file and upload nothing.

When a version is done, close it:

```sh
make testflight-cut
```

This puts a tag such as `ios/0.0.2` on GitHub, and the next upload is then
0.0.3. Add `NEXT=0.1.0` to choose another next version.

On each device, install the TestFlight app and open vakhter in it. **Turn off
Automatic Updates** for vakhter there, and install only a build that you
uploaded. [Security](../SECURITY.md#the-iphone-app-and-your-apple-account) says why.

If the device has the app from `make install-ios`, TestFlight takes its place. Do one device at
a time, and check that it can still approve before you do the next one.

The Mac app does not come through TestFlight, because Apple takes only apps in
its sandbox there.

#### With a key that vakhter holds, and no account in Xcode

The account in Xcode can sign out without a warning, and while it is good, an
agent on that Mac can upload. With this way, each upload asks you.

1. In App Store Connect, open **Users and Access**, **Integrations**, and make a
   **team key** with the role **Developer**. Apple gives you the `.p8` file once:
   put it in your secret source, then delete the downloaded file. Your Apple
   account needs access to Certificates, Identifiers & Profiles.
2. Give the key to vakhter with the
   [example adapter](../examples/adapters/app-store-connect.star), which shows
   the policy. Give its grant the mark `command`.
3. On [developer.apple.com](https://developer.apple.com/account/resources/certificates),
   make an **Apple Distribution** certificate and open it on this Mac. Then make
   two **App Store Connect** profiles: one for your app ID, and one for the same
   app ID with `.NoticeWords` at the end. Open both on this Mac.
4. Install the `asc` command. It takes only a token that looks like a JWT, so
   save this program as `asc-gateway-token` in a folder of your `PATH`, and make
   it executable. It puts the gateway token in the form that the adapter reads:

   ```python
   #!/usr/bin/env python3
   import base64, json, os, time

   def part(value):
       return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()

   print(part({"alg": "ES256", "typ": "JWT", "kid": "vakhter"}),
         part({"exp": int(time.time()) + 43200, "gateway_token": os.environ["ASC_GATEWAY_TOKEN"]}),
         "AA", sep=".")
   ```

   Then set this in the environment of the Mac:

   ```sh
   export IOS_TESTFLIGHT_UPLOAD=asc
   export IOS_TESTFLIGHT_RUN='vakhter run --'
   export ASC_GATEWAY_TOKEN='vakhter://app-store-connect#team'
   export ASC_BEARER_TOKEN_COMMAND=asc-gateway-token
   export ASC_TIMEOUT=60s
   ```

   `vakhter run` fills the token reference. The time limit of `asc` must be longer
   than the 30 seconds for which vakhter holds a call.
5. Sign out of the account in Xcode. While it is there, an agent can still upload
   with it. `make install-ios` and the build of the Mac app can need the account
   again when a profile ends.

Then, for each upload, give the reason with the command:

```sh
VAKHTER_REASON='TestFlight upload of vakhter' make testflight
```

The reason joins all calls of the upload, so you approve once. With no reason,
vakhter asks you for each call, and refuses an agent.

The request comes after the build, when `asc` makes its first call. With no
approval in 30 seconds the upload fails, and you run the command again. To
approve before the build, name a program of your own in `IOS_TESTFLIGHT_RUN`. It
makes one small call to App Store Connect under `vakhter run`, with the reason,
repeats it until you approve, and then starts its arguments.

One approval covers one command, so a command that uploads two builds asks once.
Read the command in the request, and compare the build number in TestFlight.
The certificate and the profiles end after one year.

## Pair a computer

Run this on each gateway, over SSH for a server. When it asks how you want to
approve, type `1` for the app:

```sh
sudo vakhter setup
```

If the gateway has passkeys, run `sudo vakhter reset` in place of it. It removes
them and then pairs.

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
make install-mac
```

It builds the app, puts it in `/Applications` and opens it. Later,
[`vakhter upgrade`](using.md#upgrade-vakhter-you-iphone-or-ipad) on one Mac brings
the new app to each Mac. This works only while all of them have the same team and
app ID in `apple/Local.xcconfig`.

1. The window shows a code. In the app on your iPhone, press **+**,
   scan the code and approve.
2. The window shows your computers, and a key stands in the menu bar. The app
   opens at each login. You can turn this off in its window.

Scan the code on the screen of the Mac itself, and not on a shared screen.

When a request waits, on any of your computers, a panel opens at the top
right. It takes the keyboard, because macOS turns the sensor off in a window
without it. What you type then goes nowhere until the panel closes. Read it
and touch the sensor. If you click another window, click the panel again
before you touch. This is the one way to approve on a Mac, so there is no
button to press first. The panel shows one request at a time, and the arrows
go to the others. A long text must be scrolled to its end before the sensor
listens. After a wrong finger or an error, press **Listen again**. To refuse,
close the panel. The sensor then stops, and the request ends by itself. When
you approve on another device, the panel closes. When you close it, it stays
closed until the next request, and the menu bar shows how many wait.

To try the panel or a phone, ask for an approval that changes nothing:

```sh
vakhter approval test
```

The app reaches the vakhter of its own Mac without Tailscale. It needs
Tailscale for the other computers.

### Who can use its key

The key is in the chip of the Mac. Each approval needs a finger, and macOS lets
only a program with your Apple signature use the key. But a program can sign
itself with the Apple certificate in your keychain, and then ask for your finger
with words of its own. A touch on a Mac counts for every gateway, so this can
change the policy of all of them. Touch the sensor only when you expect a
question, and when the panel of vakhter shows it.

[Security](../SECURITY.md#the-apple-certificate-on-a-mac-with-agents) has two ways
to close this gap: let macOS ask before each use of the certificate, or do not
install the app on that Mac.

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
you have the time to read it. An approval on use waits for 10 minutes too, but
with the mark `command` only until its command ends. Each other request waits
for 60 seconds.

A computer with a new name and the same key shows as one line, and not as a
removal and an addition of all its lines.

| The app says | What to do |
| --- | --- |
| It runs policy version N, and not the newest one yet | Wait. The app and the other gateways bring it the new one. If it stays, its log says why |
| It runs policy version N, which does not fit | Two devices approved at the same time. Press **Repair the policy**, or approve the next change. Both give every gateway the same files again |
| It shows policy version N, which no device on your list signed | Somebody may have taken over that computer. Take it off the list and change its secrets. After `sudo vakhter reset` it can also be an old policy: then press **Repair the policy** |
| It runs policy version N of an app that is not on your list | You used `sudo vakhter reset`. The old policy runs on. Press **Read the policy** and approve it |
| Runs only here | Somebody approved it with a passkey before the pairing, or used `--removals-now`. The next version from an app replaces it |

### With no app

A gateway with passkeys has an approval page, and `vakhter policy approve` prints
its link. A tap there changes the policy of that gateway only.

## Read a request

A request is a card, with the most important fact first:

1. The program that asks and the computer, and the time that is left.
2. For an approval on use: if a command waits for you now. When none waits, your
   tap lets the next try in, and the card shows the time of the last try.
3. The name of the work, from `VAKHTER_LABEL` or `VAKHTER_LABEL_COMMAND`.
4. The access: the title of the secret, and below it the exact name and the call.
5. The reason, in quotation marks.
6. The whole command, with its lines, and its folder. When it is longer than 4,000
   characters, a line says how many are missing.
7. A line that says which of these facts nobody checked.
8. **Details**: the caller in the policy, the session and the ask rule.
9. What an approval gives, and for how long.

A request of [`vakhter up`](using.md#update-every-computer-you-iphone-or-ipad) has
one code at the top, then each part below it: the new vakhter, the policy change,
and the secrets with the gateways that get them. Scroll to the end before you
approve, for one touch approves all of it.

The app writes the card from the facts that it gets, and your approval signs the
same facts. It does not sign if a command waits, because this changes while you
read. The card goes away when its time ends.

## Close an open access

An approval can hold for a duration, a reason or a session, and a command can run
for hours. While one lets calls through, the app shows it under **Open accesses**:
the access, the work, the reason, how long it stays open and how many calls used
it. Tap it to see the whole request.

**Close** ends it at once, with no Face ID or Touch ID. The next call asks you
again. AWS keys and an SSH login that a command has already stay good until they
end by themselves.

A computer that does not answer is not in the list. What is open there stays open
until its time.

## See what was approved

Open **History** in the app on an iPhone, an iPad or a Mac. It shows each request
of every computer on the list: what was asked, when, how it ended, and which device
approved. It also has the changes of the policy and of the list. The search finds the
words of the work, the access, the command and the reason, in any order.

| It says | What it means |
| --- | --- |
| Approved by a device | Somebody approved it there. If the command then failed, the history does not say so |
| Nobody approved in time | The request ended with no answer |
| Cancelled | The command stopped before an approval, or the gateway stopped |

Each gateway keeps its last 500 entries, or fewer when many commands were long, from the first start of a vakhter that has
this. The app keeps none, so a computer that is off is missing, and the app names
it. `sudo vakhter audit` on that computer has more.

## Notices

One gateway that is always on sends the notices of all of them, through Apple.
It is the notice hub. Without it, the app shows a request only while it is
open.

1. On [the Keys page of your Apple account](https://developer.apple.com/account/resources/authkeys/list),
   make a key for the Apple Push Notifications service. Choose the environment
   **Sandbox** for an app from `make install-ios` or Xcode, and **Production** for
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
| A request waits | whose work asks, for which access, and on which gateway. For a new policy or a send of secrets, only the gateway |
| The request is closed | takes the place of the one above |
| A policy version is approved | the version. The hub sends it when it first gets a version with the signature of your device. If you did not approve it, see "You lost a device" |
| Secrets are not loaded | how many |
| A secret source does not answer | its name |
| A gateway sent many wrong codes of its secrets | its name. See [Many wrong codes](secrets.md#many-wrong-codes) |

Apple can read a notice, except whose work asks and for which access. The
gateway that asks encrypts those words for each device, so neither Apple nor the
hub can read them. The command and the reason are never in a notice.

When a request ends, iOS wakes the app in most cases, and the app takes the
notice "The request is closed" away. When iOS does not wake the app, the notice
stays. The next notice about a request takes it away, so you see one of them at
most, not one for each request. When you open the app, it takes away the last one.

The words can show on the lock screen. To hide them there, choose **Settings**,
**Notifications**, **Show Previews**, **When Unlocked** on the device.

When a notice about a use of a secret says only "A request waits for you", the
device had no words that it could open. This happens after a restart of the
device, until you unlock it once. It also happens until the app reaches that
gateway, and after you set up a gateway again, until you start the app again.

When the hub is off, a gateway sends its own notices to the web page, if you
turned them on there. The app still shows each request while it is open.

If you also have the approval page on your Home Screen, you get each request
twice. You can turn off its notices there.

## Rename a device

Swipe an iPhone or iPad to the left in the list of devices and press
**Rename**. It keeps its keys, so you pair nothing again. The new name
[goes to your other devices](how-it-works.md) through the gateways. A Mac app
has the name of its computer, so you cannot rename it.

## Take something off

Swipe a computer or a device to the left in the app. A computer that you take
off still has its secrets, so change those secrets too.

## You lost a device

With another iPhone or iPad on the list, take the lost one off there. If you
lost all of them, run this on each gateway, and pair the new one:

```sh
sudo vakhter reset
```

The policy runs on. The new app shows all of its files, and you approve them
once.

[Cut a gateway off, or start again](../SECURITY.md#cut-a-gateway-off-or-start-again)
tells what the reset removes, and what it leaves.

A new face or finger on the device ends its approve key, so nobody can add
their own and approve. Then the app says that this device cannot approve. It
is the same as a lost device. On a Mac, choose **Start again** and scan the new
code with your iPhone. It takes the place of the old one on the list.

## Update vakhter

Update every gateway and every app before the next policy change. An old and a
new version do not read each other's signed policy. Until then, the old policy
runs on. [`vakhter up`](using.md#update-every-computer-you-iphone-or-ipad) does
this together with all else that waits. [`vakhter upgrade`](using.md#upgrade-vakhter-you-iphone-or-ipad)
updates every gateway and every Mac app with one approval on your iPhone or
iPad. It also uploads a changed iPhone app to TestFlight, and you install that
one in the TestFlight app. With no TestFlight, run
`make install-ios`.

To see which gateway you forgot, run this on any one of them:

```sh
vakhter status
```

It asks each gateway on the list what it runs:

```text
gateways:
  mac     up to date (commit 1a2b3c4 of 2026-12-27 16:00:00, policy version 5, no gateway CA waits)
  book    secrets differ from mac: run vakhter secrets load --refresh and vakhter secrets sync on mac; the rest is up to date (commit 1a2b3c4 of 2026-12-27 16:00:00, policy version 5, no gateway CA waits)
  mini    a new gateway CA waits, and calls to its new hosts fail: run vakhter ca trust there; the rest is up to date (commit 1a2b3c4 of 2026-12-27 16:00:00, policy version 5)
  studio  3 secrets are not loaded: run vakhter doctor there; the approval certificate ends in 9 days: run sudo vakhter doctor --fix there; the rest is up to date (commit 1a2b3c4 of 2026-12-27 16:00:00, policy version 5, no gateway CA waits)
  laptop  unknown: no answer in 5s
  server  old program (commit 9f8e7d6 of 2026-12-20 10:00:00, the newest is commit 1a2b3c4 of 2026-12-27 16:00:00); old policy (version 4, the newest is 5); the rest is up to date (no gateway CA waits)
```

A line starts with each problem of that computer, and ends with what is fine there.

A line also says when a staged policy waits for approval on that computer. For
secrets it gives only their number: `vakhter status` on that computer names them.
An approval certificate shows when it has less than 14 days left.
"Somebody may guess secrets there" comes after
[many wrong codes](secrets.md#many-wrong-codes).

For a computer that gets secrets from another one, the line also says if it holds
the same secrets as the computer that sends them: "secrets in sync with mac", or
"secrets differ from mac" after you rotated a secret. It says nothing when one of
the two is off, reads its secrets now, lacks one of them or has an older vakhter.
Two [lead gateways](secrets.md#lead-gateways) compare with each other. When they
differ, run the two commands on one of them.
vakhter does not read 1Password for this: it does not find a secret that you
rotated there and loaded on no computer
([ADR 0101](adr/0101-a-receiving-gateway-asks-its-source-if-both-hold-the-same-secrets.md)).

"The newest" is the newest program among your gateways and the command that you
type. vakhter does not look for a newer one on the internet. The list does not
show the versions of the apps. It also does not check that macOS trusts the
gateway CA that runs: run `vakhter doctor` on that Mac for this.

The iPhone and iPad app shows the same under **Computers**:

| The app says | What it means |
| --- | --- |
| Up to date | The line of that computer in `vakhter status` has no problem |
| Needs you | Something waits for you there. The row says what. With more than one thing, it gives their number |
| Updating | Something is on its way there, such as a policy version. It normally ends by itself, and the row says what to run when it stays |
| No answer | The computer is off, or its vakhter is too old to say |
| Not paired, Split | The list there is not the one of this device. The row says how to repair it |

Tap a computer to read each thing that it needs, and to copy the command for it.
The details also mark its program, list, policy, secrets and certificates, each fine or not,
and have the buttons that repair its list or policy.
For a computer that is off, they show its last answer with the time, if it gave one since
you started the app.

The app names the secrets that are not loaded, and never shows a value. It checks when
you open the list, and then each minute. It compares the secrets of two computers
only when you open the list or pull it down. So pull the list down after you
repaired secrets that differ
([ADR 0106](adr/0106-the-app-shows-if-each-computer-is-up-to-date.md)).

Each app also shows the version of each computer there. The Mac app says when the
last release did not start.

To go back to a version before your iPhone signed the gateway CAs, install that
version. It uses the CA that the computer made itself, which your Mac still
trusts. Then run `vakhter ca trust` on a Mac when `vakhter status` there says that a
new CA waits, and restart the programs that `vakhter run` started.

To go back to a version that has no policy in the app:

1. Run `sudo vakhter reset` on each gateway and choose a passkey, because the old
   version cannot approve a policy in the app.
2. Take `notices_to` out of `gateway:`, and put back each line that you took out
   for the new version, such as `key`. Approve this on the web page of each
   gateway: the old version reads the files of its own gateway.
3. If `vakhter status` says that a new CA waits, run `vakhter ca trust`. With a CA
   that does not cover the policy, the old version does not start.
4. Install the old version.
5. For Touch ID on the Mac, run `vakhter proof enroll --touch-id` again.

## Sign the gateway CAs with your iPhone or iPad

Programs trust the gateway CA. Before a device signs it, each new host in the
policy needs `vakhter ca trust` on each Mac. After these steps, your approval
on the device is enough ([ADR 0102](adr/0102-an-iphone-or-ipad-signs-the-ca-of-each-gateway.md)).

1. Update each computer, and then the app on each iPhone and iPad.
2. In the app on the iPhone, press **Sign the certificates** and approve. Do the
   same on the iPad. Then you can lose one of them and go on with the other.
3. On each Mac, run:

   ```sh
   vakhter ca trust
   ```

   It shows a code for each device. Compare it with the code under **Devices
   that approve** in the app on that device. Type `y` only if they are the same.
   `n` skips that device and goes on to the next one.
   macOS then asks you to trust it.
4. Restart the programs that `vakhter run` started, such as each agent session, on
   each computer. This is the last restart for a new host.

A Linux computer needs no `vakhter ca trust`. It uses the new CA at once, so do step 4
there after step 2.

Approve a policy with a new host on the iPhone or iPad. The Mac app shows it and
cannot approve it. When a computer needs a new CA for another reason, the app shows
**Certificates** on its first page.

If you lose the iPhone:

1. On the iPad, take the iPhone off the list.
2. On the iPad, press **Sign the certificates** and approve.
3. On each Mac, run `vakhter ca trust`. It removes the root of the iPhone.
   `vakhter status` and `vakhter doctor` tell you until you do this.

A new face or finger on a device ends its keys. Add the device to the list again, and do the
first steps again for it.

## Test the app

```sh
make app-test
```

This runs the tests of the shared Swift package. They read the same examples
as the Go tests, in `testdata/approval/`. A simulator can run the app, but it
has no key that asks for a face. There the app itself asks, and that protects
nothing.

To use the app by hand in a simulator, start [the sandbox](sandbox.md).

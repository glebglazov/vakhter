# Security of vakhter

This page helps you choose how to set up vakhter. It tells what vakhter
protects, what it does not protect, and what to do when a machine or a key is
lost. The first part, "Who can approve what", tells how each approval works.
[Secrets](docs/secrets.md) has the details of how a secret value gets to
a gateway, and the [glossary](GLOSSARY.md) has the words.

## In short

- **An agent can use a secret, but it cannot read it.** It holds a gateway
  token, and the gateway adds the secret to the call.
- **An agent cannot give itself more rights.** Each addition to the policy
  waits for your face or finger in a [vakhter app](docs/app.md), or for your
  passkey.
- **You approve, and gateways only check.** No gateway approves for you.
- **Root on a machine gets every secret that its gateway has loaded.** No
  approval stops this. With `read_by: gateway`, root also gets the secret zero,
  and so everything that this token can read in the source. The most useful
  thing that you can do is to give each gateway only the secrets that it needs.

## Who can approve what

An approval always has the same steps:

1. A program asks its gateway for something that needs an approval.
2. The gateway shows the request in the vakhter app on your devices, and on its
   approval page.
3. You read it, and approve with a face, a finger or a passkey.
4. The gateway checks the approval, and then does the work. For an app, the
   signer must be on its [roster](GLOSSARY.md), the signed list of your devices
   and gateways.

| Operation | iPhone or iPad app | Mac app | Passkey on the approval page |
|---|---|---|---|
| A call that a grant asks about | yes | yes | yes |
| Load the secrets that you read yourself (`read_by: owner`), or send them to another gateway | yes | yes | yes |
| A gateway token for you | yes | yes | yes |
| A new gateway CA with `vakhter ca renew` | yes | yes | yes |
| Add or remove a passkey or an approver device | **no** | **no** | on that gateway only |
| Change the policy | on every gateway | on every gateway | on that gateway only |
| Add or remove a gateway, or a device with the app | yes | **no** | **no** |

- **Most requests belong to one gateway.** The app signs the key of that gateway,
  a random number and the exact words that you saw. The approval does not work
  on another gateway, and it works once.
- **A change of the policy or the roster is for every gateway.** The app signs it
  as a new version, with its number and the versions before it. For the policy,
  it signs the hash of the files too.
- **One approval of a call can cover later calls of the same token:** those of the
  same command, those with the same reason, or all. Your policy sets which, and
  for how long. With no time, it holds until the token ends.
- **A gateway approves with the vakhter app or with passkeys, never with both.**
  Pairing removes the passkeys of that gateway, and a paired gateway takes no new
  one. So there is one list of who can approve, and it is in the app.
- **A Mac cannot change the roster, because agents run on Macs.** An agent that
  gets a touch from you by a trick can still not add a device.
- **A passkey changes the policy of one gateway only,** because that gateway
  writes the words on the page. A bad gateway could show you false words, and
  they must not count on the others. The passkey signs a random number of that
  gateway, and not the words. The change lasts until the next version from an
  app. A passkey cannot approve files that run on that gateway already.
- **A passkey works only from an approver device,** which is a tailnet address
  that you added.

### What needs sudo

`sudo` is for what starts the trust, or starts it again: `vakhter setup`,
`vakhter reset`, `vakhter source set` and `vakhter notices key`. To pair, you
also approve on the iPhone or iPad and type the 6 digits that it shows.

When `setup` restarts the gateway, root gives the loaded secrets to the new
process with no approval, so that you do not load them again.

### The upgrader runs as root

`setup` also installs the **upgrader**, a small job of root on each computer. It
puts a new vakhter there when an iPhone or iPad on the roster signed the
[release](GLOSSARY.md). A Mac app and a passkey cannot sign one.

- It does not trust the gateway. It has its own copy of the roster, in a folder
  that only root can write, and it checks the signature and the hash of the
  program itself.
- Only `sudo vakhter setup` and `sudo vakhter reset` start that copy. They show
  the names, the list version and the first 12 characters of its hash, and you
  say if your iPhone or iPad shows the same. Without your yes, the upgrader
  trusts nobody. Each later roster must follow the copy by signature.
- When the gateway has another roster than the copy, `setup` says so and keeps
  the copy. Only `sudo vakhter reset` removes it.
- It installs no release that is older than the program that is there.
- When the new gateway does not answer, it puts the old program and the old state
  back.
- Root checks the Mac app of a release, and a program that runs as you puts it in
  `/Applications`. It replaces only an app with the same Apple team and app ID.
- `vakhter upgrade` builds the release on your computer. An agent there that
  changes the build before you approve gets its program signed, for the code in
  the terminal and in the app is then the same.
- `vakhter up` puts the release, the policy and the send of secrets in one
  approval. The app signs each of them on its own, and the gateway does nothing
  when one signature is bad. Read each part: one touch gives all of it.
- To use only passkeys, or to pair with no app, means no upgrades of this kind:
  the job then installs nothing.

### What needs no approval

| Operation | Why |
|---|---|
| `vakhter policy stage` | The files only wait |
| Take rights away: `vakhter token revoke`, `vakhter policy stage --removals-now` | Nobody gets a new right. An agent can do this too, so it can stop your work. |
| A gateway token for an agent | It has only the grants that you approved in the policy. But each program that runs as you can take a token of **any** agent caller. |
| Load the secrets with `read_by: gateway` | You approved the policy that names them, and the gateway has its own secret zero |
| Read the status, the policy, the lists and the audit log | They show no secret and no token |
| `vakhter secrets sync` | It only starts the request for a send, and you approve it. The command refuses an agent. A program that speaks to the socket directly can still make a request appear in the app. |
| `vakhter ca trust` | It starts only a CA for the hosts of policies that you approved. For the root of an iPhone or iPad, you compare a code with the one in the app on that device. macOS asks you too. |

### What gateways do with each other

A gateway never approves for you, because it cannot know what you want, and root
on it could use such a right. Gateways only bring things to each other:

| What a gateway does | Why it needs no approval |
|---|---|
| It sends the signed policy and the signed roster to the others | Each one checks your signature, so the sender cannot change them |
| It asks another gateway for its secrets | It signs the ask with its gateway key, and the secrets go only after you approve. Before a loaded secret gets a new value, the gateway that asks checks the signature of your app itself. From a lead gateway, it takes no secret at all without that signature. |
| A lead gateway sends secrets that you approved, also later to a gateway that was off | Your app signed the names of the secrets, the gateway that gets each of them, and an end time at most 24 hours away. Each receiver checks this itself, and takes the send once. |
| It tells another gateway to ask now (`vakhter secrets sync`) | It signs the message, only a lead gateway or the gateway in `secrets_from` can send it, and it carries no secret |
| It sends notices | A notice approves nothing |

## What vakhter does not do

- **It does not stop the misuse of a right that you gave.** An agent with a
  grant to write in GitHub can write bad code in GitHub. Use narrow secrets,
  deny rules and approvals on use.
- **It does not separate the programs that run as you.** Each of them can read
  your token file, and so it can use the grants of your human caller, also
  when it is an agent. It can also take the token of an agent caller that has
  more grants. Put an approval on use on every strong grant, or run agents in a
  sandbox or as another user.
- **It does not protect what is outside it.** A token in an env file, an SSH
  key in `~/.ssh` or an open 1Password is not behind the gateway.
- **An AWS tool gives keys to the caller.** They are STS keys that end after
  the `duration` of the secret. They work from any machine, and
  `vakhter token revoke` does not stop them. Keep the duration short for
  agents, and give the secret a session policy.

## What you trust

| You trust | Because | Make it stronger |
|---|---|---|
| Root on each gateway | It can read the memory of the gateway, and change its program. | Keep `gateways:` lists short. Do not give agents `sudo`. |
| Each iPhone and iPad on the roster | It approves requests and the policy on every gateway, it changes the roster, and it can sign a program that runs as root on every computer. Each Mac also trusts its root certificate, which has no limit of hosts. The app signs only a CA for the hosts of your policy. | Have two, so that you can remove a lost one. |
| Each Mac app on the roster | It approves requests and the policy on every gateway. It cannot change the roster. | Read [the Apple certificate](#the-apple-certificate-on-a-mac-with-agents). |
| Your Apple signing certificate | A program with your signature can pass for the vakhter app. | See the same section. |
| The place of your passkey | Who has it, and one of your approver devices, can approve on each gateway where it is enrolled, one by one. | Use a hardware security key, or a store that is not open on your gateways. |
| Your tailnet | It gives each gateway its name and its address. | Use strong sign-in. Limit with access rules what a server can reach. |
| Your secret source | It has all the secret values. | Use one vault for vakhter, apart from your private one. |

## Choose your setup

### One Mac

This is the simplest setup, and the safest one.

- Pair it with your iPhone, and add the Mac app if you want to use Touch ID.
- Use `read_by: owner`, so that nothing stays on the disk.

### Two or more Macs of your own

- Run `sudo vakhter setup` on each Mac, in a terminal that no agent controls.
  An agent that can type there could pair a phone of its own.
- Read the six digits on the iPhone and type them yourself.
- Remember what one approval does: it changes the policy on every gateway.
- Give `role: lead` only to Macs that you protect well. A lead gateway holds
  the secrets of all the others in its memory. Your signature names each secret
  and who gets it, but not its value, so root on a lead gateway can put another
  value into a send that you approve. With two lead gateways, this is so for both.
- With `secrets_from` in place of lead gateways, one Mac sends the secrets. The
  same is true for it. It can also fill a secret that is missing with no approval.

### Macs and a server

A server is always on, other people or programs can often reach it, and nobody
looks at its screen. So give it less:

- **It has no app, so it approves nothing for the others.**
- **Give it only the secrets that its agents need.** With more than one gateway
  in the `gateways:` key of your policy, each secret must say which of them load
  it, and `vakhter policy stage` refuses one that does not. Without that key, a
  secret with no list loads on every gateway:

  ```yaml
  gateways: [mac-1, mac-2]
  ```

- **Use narrow secrets there,** for example a GitHub token for some
  repositories. An approval on use does not protect a secret from root.
- **Let it get its secrets from a lead gateway,** and do not make it one. Then
  nobody types the 1Password password on it. With `secrets_from` in place of lead
  gateways, also set `owner_load: refused`.
- **Limit it on the tailnet.** It needs TCP 7843 on the other gateways, and
  nothing else of your devices.
- **It can be the notice hub.** For the notices of the approval page, it sees
  the first line of each request. It cannot read what a notice for an app says
  about a request. It can hide or fake a notice. It cannot approve.

### Secrets that must never mix

When the loss of one group of secrets must not open the other, for example
work and personal, use a gateway for each group on its own machine or VM. One
gateway is one trust domain.

## The Apple certificate on a Mac with agents

The approval key of a Mac app is in the Secure Enclave. macOS lets only a
program with your Apple signature and the app ID use it. But the certificate
that makes this signature is in your login keychain, and by default
`codesign` can use it **with no question**. Any program that runs as you can
start `codesign`.

So an agent on that Mac can sign a program of its own, and ask for your finger
with false words. One touch can then sign many approvals, because the limit
"one touch, one approval" is in the vakhter app and not in the chip. A program
that has the read key can also read the requests that wait, with no touch.

Choose one:

| Option | What you do | What it costs, and what stays open |
|---|---|---|
| **a. Protect the certificate.** Best when agents run on the Mac. | In Keychain Access, open the private key of your certificate. On **Access Control**, choose **Confirm before allowing access** and **Ask for Keychain password**. Sign out of your Apple account in Xcode and in the browser, or an agent could make a new certificate. | You type the password for each build that you sign, and a build with nobody at the Mac waits. **Always Allow** opens the gap again. |
| **b. Approve on the phone only.** No setting to keep. | Do not pair the Mac app. Remove it on the iPhone if it is on the roster. | No Touch ID. A false iPhone app, signed with the same certificate and installed on your phone, is still possible. |
| **c. Accept the risk.** | Nothing. [Turn on notices](docs/app.md#notices), so that your other devices show each new policy version. | One touch in a false program can change the policy on every gateway. A notice tells you of a new policy after it happened. |

Test option a, because a setting that was not saved looks the same. This must
ask for your password. Press **Deny**, and it must fail:

```sh
cp /bin/echo /tmp/sign-test && codesign --force --sign "Apple Development" /tmp/sign-test; rm /tmp/sign-test
```

An exception for one app on **Access Control** is not enough. macOS checks
that `codesign` asks for the key, and not who started `codesign`.

## The iPhone app and your Apple account

Whoever can sign with your Apple team can make a false vakhter app. If it takes
the place of the real one on your iPhone, it can ask for your face with false
words. An iPhone can also change the roster, so this is worse than a false app on a
Mac. There are two ways to your phone:

| Way | What it needs | What to do |
|---|---|---|
| From Xcode | The certificate, and your iPhone paired with that Mac, near and unlocked | Protect the certificate, as in option a above. Remove the pairing in Xcode if you do not use it. |
| TestFlight | Your Apple account in Xcode, or an App Store Connect API key. Your phone can be anywhere. | Turn off **Automatic Updates** for vakhter in the TestFlight app. Install a build only when you uploaded it, and compare its build number with `git rev-list --count HEAD`. Keep no API key in a file on a machine with agents (see below). |

With automatic updates off, a false build waits until you press **Update**. So an
update that you did not expect is a warning. Do not install it, sign out of Xcode
and look in App Store Connect who uploaded it.

An App Store Connect API key is a file, and a program that reads it can upload
from anywhere. If you upload with one, keep it in vakhter:

- Give the key the role **Developer**. By Apple's table, that role can upload
  builds, and it cannot make users, keys or distribution certificates.
- Copy the [example adapter](examples/adapters/app-store-connect.star), which
  signs a token for each call. The key stays in the gateway.
- Put the mark `command` on the grant of each caller, also of your human
  caller. Then no upload with the key starts without your approval.
- Sign out of Xcode. While Xcode has your account, an agent can upload with it,
  and nothing asks you.

The approval is for the upload, and not for what is in the app. vakhter cannot
see if the build is honest, so the advice on automatic updates and the build
number stays.

## When two approvals meet (a split)

You can approve two different changes at almost the same time, on two devices
that did not hear of each other. Both then have the same number, for example
version 42. This is a split. It has no leader and no vote: each gateway keeps
the version that it took first, and refuses the other.

- **A split gives nobody a right that you did not approve.** Both sides have
  the signature of an approver on the roster.
- **The danger is a removal that is not everywhere.** If you took a right away
  in one version 42, the gateways with the other version 42 still give it.
  The same is true for a device that you took off the roster.
- **Your next approval of a policy in an app that sees both sides repairs it.**
  The app shows the split and proposes one version that names both sides, so
  every gateway takes it. Read its text as you read any other change. A passkey
  repairs nothing.
- **For the roster, removals win.** The proposed version has what either side
  added, and not what either side took off. This is an approval of its own, and
  only an iPhone or iPad can sign it.
- **For the policy, you choose the files.** vakhter does not mix two policies.
  The files that you approve next replace both.

If you removed a lost or stolen device, open the app after that and check that
every gateway has the new version. If a gateway is off, it keeps the old one
until it is on again. `vakhter doctor` shows the versions of a gateway.

A thief who can still unlock a removed iPhone can use this on purpose. A
gateway that has not heard of the removal still accepts that iPhone, also for
a new version of the roster. So make sure that each gateway hears of the
removal, or run `sudo vakhter reset` on the one that did not. Each Mac also trusts
the root certificate of that iPhone until you run `vakhter ca trust` there.

## Checklist

The first items help most.

1. Each strong secret has a `gateways:` list. No admin token is on a server.
2. Agents have their own caller, with narrow secrets. Strong grants have an
   approval on use, also for the human caller.
3. Dangerous calls have a deny rule, for example the transfer of a repository.
4. Your passkey is not in a store that is open on a gateway.
5. You chose an option for the Apple certificate on each Mac with agents.
6. Servers use the relay with `owner_load: refused`.
7. Your tailnet and your secret source use strong sign-in.
8. The disks of the gateways are encrypted. This matters most with
   `read_by: gateway`, which keeps a secret zero on the disk.

## Before you approve

The text on the page comes from the gateway that asks. If that machine was
taken over, the text can be false.

- Approve only what you started, or what you can explain. If you do not know
  why a request came, refuse it and read `vakhter audit`.
- Read each new host and each changed reference in a policy diff. They decide
  where a secret goes.
- The reason of an agent is a claim. Read the call and not only the reason.
- For a change of the policy or the roster, the app writes the text itself, so
  a bad gateway cannot choose the words.
- Never touch the sensor for a panel that you did not expect.

## If something is broken into

| What | The attacker can | The attacker cannot |
|---|---|---|
| An agent, or a program that runs as you | Use your grants on that machine. Stage a policy. With an Apple certificate that has no protection, ask for your finger with false words. With such a touch, approve what it asked for. | Read a secret from the gateway. Approve before you gave a touch. |
| A gateway token | Use the grants of its caller on that machine, until you revoke the token or it ends. The token of an agent session does not end while it is in use. | Use it from another machine, because the proxy listens on loopback only. AWS keys that it got do work there, until their `duration` ends. |
| Root on a server | Read its loaded secrets, those that it holds for another gateway, and its secret zero. Change what its own gateway does. Show you false words for a request. With its gateway CA, open the calls of your other computers to the hosts of its tools, if it also controls the network between them. | Change the roster, or the policy of another gateway |
| Root on a gateway that sends secrets to others | All that root on that machine can. Put false values into a send that you approve. Fill a secret that another gateway misses, with no approval. | Replace a loaded secret on another gateway with no approval. Send a secret that the policy does not grant there. |
| Root on a Mac with the Mac app | The same. With one touch that it tricks from you, change the policy of **every** gateway. | Do that with no touch. Change the roster. |
| Your iPhone or iPad, locked | Nothing more than any lost phone | Approve: the key needs your face or finger |
| **Your iPhone or iPad, with your face or finger** | **Everything, on every gateway** | |
| Your passkey | With one of your approver devices, approve on each gateway where it is enrolled | Approve from another device. Change the roster. |
| One of your approver devices, without your passkey | Read what waits on the approval page | Approve |
| Another device on your tailnet | While an invite is open, ask for the public key of that gateway | Join, approve, or read what waits |

## What to do then

**First change the secrets at their source.** Each removal in vakhter stops
new use, but a secret that somebody copied works until you replace it at the
API.

- **A gateway token leaked:** `vakhter token revoke`, then issue a new one. If
  its caller had an AWS grant, end the AWS sessions in AWS too.
- **An iPhone or iPad is lost:** take it off the tailnet. Remove it in the app on
  your other iPhone or iPad. If it was the only one, run `sudo vakhter reset` on
  each gateway, and pair a new one. The reset also takes the lost one from the
  upgrader, so that it cannot sign a release.
- **A server was taken over:** take it off the tailnet. Remove it in the iPhone
  app and from the policy. Replace each secret that it could load, that it held
  for another gateway, or that its secret zero could read, and the secret zero.
  Do not trust its audit log, or its part of the history in the app.
- **A Mac with the Mac app was taken over:** do the same, and remove its Mac app
  too. Revoke your Apple certificate in your Apple account. Then read the
  whole policy before you approve the next version.
- **Your passkey was copied:** run `sudo vakhter reset` on each gateway that uses
  it, and make a new passkey or pair with the app.

### Cut a gateway off, or start again

Each command works only on the gateway where you run it.

| You want to | Do this | What stays |
|---|---|---|
| Start again with who can approve on a gateway | `sudo vakhter reset`. It removes every app and passkey there, and then pairs with an iPhone or iPad, or makes a passkey. | The policy, the loaded secrets and the gateway tokens |
| Stop the other gateways from trusting a gateway | Remove it in the app on an iPhone or iPad. Then take it out of the `gateways:` key and lists in the policy, and approve the policy. | The gateway itself: it keeps what it has |
| End vakhter on a machine | `sudo vakhter uninstall --purge` | The other gateways still list it, so remove it there too |

- **You lost every iPhone and iPad:** run `reset` on each gateway, with a new iPhone
  or iPad. Then approve the policy once in the new app, and scan each Mac app
  again, because the new list does not have it. Until the reset, a Mac app that
  you still have can approve requests.
- **Between the reset and the pairing, nobody can approve on that gateway.** The
  old policy runs on. If you stop there, run `reset` or `setup` again.
- **A reset does not cut a gateway off.** When you pair it with an iPhone that is
  on the list already, it gets the same list back.
- **You think that somebody controls a gateway:** no command on that machine
  helps, because root there can undo it. Take it off the tailnet, remove it on
  the others, and change its secrets at their source.
- **Keep a way back that needs none of your devices:** the recovery codes of
  your secret source, your Apple account and your tailnet, and a login to each
  server, for example the console of the hosting provider.

## Known limits

- **A gateway that is off keeps old rights.** It learns about a removed device
  or gateway when it is on again and another gateway or an app reaches it.
- **A gateway that you removed may never hear of it.** It keeps its policy, its
  loaded secrets and its tokens. The removal protects the other gateways. To
  end it there, run `sudo vakhter uninstall --purge` on it, and replace its
  secrets.
- **A removed device can sign a release for a computer that did not hear of the
  removal yet,** as with the other old rights. `vakhter status` says when the
  upgrader of a gateway has an old roster.
- **A split keeps old rights on one side** until you repair it.
- **A device that can sign many times can fill the store of policy versions**
  over time. After that, the gateways take no new version.
- **An attacker who controls the network of a gateway can keep it on an old
  policy.** A gateway that has a version never goes back to an older one, but
  nothing stops a delay.
- **`vakhter status` finds a gateway that you forgot to update, and not one that
  somebody took over.** Each gateway says itself what it runs, and signs that. A
  gateway in the hands of somebody else can say that it is up to date.
- **You approve a send of secrets by its count, not by its values.** The gateway
  that asks checks who approved, for which ask, and how many secrets of each
  source came. It cannot know if a value is the right one.
- **With passkeys, the gateway that asks cannot check your approval.** It then
  only fills the secrets that it misses, and replaces none
  ([ADR 0090](docs/adr/0090-the-source-can-start-a-relay-and-the-asker-checks-the-approval-itself.md)).
- **The audit log and the history of approvals are on the same machine.** Root there
  can change them.
- **Root on a Mac can show you false words.** The key does not leave the Secure
  Enclave, but another program can draw over the panel or take its place.

## Report a problem

Do not open a public issue for a security problem. Use **Report a
vulnerability** on the Security tab of the repository.

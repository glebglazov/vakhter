# The notice hub sends notices to the apps through Apple

> **Changed by [ADR 0078](0078-the-apps-sign-the-policy-and-its-files-travel-with-the-signature.md):** the hub tells of each policy version, and not the gateway where the owner approved it.

> **Changed by [ADR 0093](0093-a-notice-carries-words-that-only-the-app-can-read.md):** a notice also carries what a request is about, encrypted for the app, and an extension of the app opens it.

> **Changed by [ADR 0098](0098-the-next-notice-takes-the-closed-ones-away.md):** a notice that a request is closed also starts the extension, which takes away the older ones.

ADR 0034 sends notices as Web Push messages from the approval page, and ADR 0049 makes one gateway the notice hub. The iPhone app (ADR 0074) got no notice, because an app gets its notices only from Apple.

## What is decided

**The hub sends to the apps with a push key of the owner's Apple team.** It has the key in its state folder, in a file with mode 0600. `sudo vakhter notices key` reads it from standard input, so it is in no command line and no policy file. The Macs do not get the key: they send their notices to the hub, as before.

**`notices_to` under `gateway:` names the hub for all gateways.** The line in the `gateways:` block stays for a hub of one gateway. A policy has one of the two forms, so nobody must know which wins.

**There are five kinds of notice for an app.** A request waits, a request is closed, a policy version is approved, secrets are not loaded, and a secret source does not answer.

**A notice for an app holds its kind, names of gateways, numbers and the nonce.** Apple can read it, while a Web Push message is encrypted for the phone. The hub refuses an unknown kind and a name that has not the form of a gateway name. The app gets the text of a request only from the gateway itself.

**A closed request takes the place of the notice that asks.** Both have the nonce as their collapse ID at Apple. The hub sends the notices of one nonce in order.

**The app asks each gateway for its requests after a tap.** The notice proves nothing and carries no action, so a false notice can only open the app.

**The gateway asks for the push address.** Each answer to a pull says if this gateway has a push key. The app gives its address only then, with a call that its read key signs. The gateway deletes the address when Apple says that the app is gone, and sends nothing to an app that is off the roster.

**The gateway where the owner approved a policy version tells it, once.** The others take the same version and stay quiet. So a policy that somebody else approved with a stolen passkey shows on the phone.

**When the hub is off, the web page is the fallback.** Then the app gets no notice, and shows the requests while it is open.

## Consequences

- Apple learns when an operation waits, on which gateway, and how often.
- Who has the push key can send false notices to the app, and can approve nothing.
- The owner needs a paid Apple account, and a key for the environment of the app: Sandbox for an app from Xcode, Production for TestFlight.
- A policy still waits for the approval page (ADR 0074), so its notice goes only there.
- A vakhter from before this version does not start with `notices_to` under `gateway:`.

## Considered Options

- **Encrypt the notice and let an extension of the app open it.** The notice could then have the text. It adds a second program that holds a key, and the app shows the text one tap later anyway.
- **Give each gateway the push key.** A Mac could then send without the hub. But each copy of the key is one more to lose, and a Mac that sleeps sends nothing.
- **A push server for all users of vakhter.** Nobody would need a key of their own. But that server would see when each owner works, and all would depend on it.

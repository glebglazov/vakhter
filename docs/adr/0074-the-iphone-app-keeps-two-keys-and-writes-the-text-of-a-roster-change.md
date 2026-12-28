# The iPhone app keeps two keys and writes the text of a roster change

ADR 0072 defines the roster and ADR 0073 the pairing. This ADR says what the app on an iPhone or iPad does with them.

## What is decided

**The app makes both of its keys in the Secure Enclave.** The approve key asks for a face or a finger for each signature. A new face or finger on the device ends it, so a person who knows the passcode cannot add their own and approve. The read key asks for nothing.

**The app writes the text of a roster change from the data.** No gateway chooses these words. The words of a request come from the gateway, so the app puts the name of the gateway and “says:” above them.

**The app reads signed data strictly.** It refuses a part that it does not know, because it cannot show it. Go and Swift read the same examples in `testdata/approval/`, so the two sides agree on each byte.

**The QR codes are plain text, and no links.** The camera app of the phone then offers no other app for them. `vakhter://` stays the form of a token reference.

**With no camera, the owner types the address and the secret.** The gateway key is only in the QR code, so `POST /app/invite` gives it while an invite is open. It comes with a check that is made with the secret and covers the address. A false computer that does not have the secret cannot make it.

**A new device gets the roster with a second scan.** The first phone scans the public keys of the new device and signs the next version. Then it shows the address and the key of one gateway, and the hash of the roster. The new device takes only a roster that has this version and its own keys.

**A change counts when one gateway took it.** Else the app throws it away. The app then sends it to each gateway that it reaches, and the gateways send it to each other.

**After a split, the app proposes one version that names both.** It has what either side added, and not what either side took off. A key says what is the same device or computer, so a new name on one side does not bring back what the other side took off. The owner reads the difference and signs.

**The app refuses a code with the name of a listed gateway and another key.** A false computer can draw such a code. The owner must take the old one off first.

**The app says when it ends.** Apple stops the app when its profile ends. The app sends that day with each pull, so `vakhter doctor` can warn. The gateway keeps it in memory only.

**The Swift package has no code of other people.** A bad part in the app could sign what it wants when the owner touches the device.

## Consequences

- The app gets no notice yet. It shows requests only while it is open.
- Code with the signature of the same Apple team can replace the app on a paired device, and then ask for a signature. So who can use the signing certificate on a Mac matters as much as the app.
- A simulator cannot hold a key that asks for a face. There the app asks for the face itself, which protects nothing. Only a real device tests the approve key.

## Considered Options

- **Let a new face or finger keep the key.** It needs no new pairing after a change of the face. But a person with the passcode could then approve.
- **Take the name of the computer in the roster from the owner.** The other gateways call each other by this name, so a free name would break the relay. The app takes it from the address.

---
status: superseded by ADR-0082
---
# The Mac prompt program gives a Touch ID proof, asked at the same time as the phone passkey

> **Superseded by [ADR 0082](0082-the-touch-id-program-goes-away.md):** the Mac app approves, and the prompt program is gone.

This builds [ADR 0028](0028-a-root-owned-prompt-program-shows-the-gateways-text.md). It changes [ADR 0032](0032-a-passkey-on-the-phone-is-the-proof-on-every-machine.md): the passkey on the phone stays a proof on every machine, and `touch_id` is a second proof where a Mac has a sensor.

The policy lists the proofs: `gateway: {proofs: [passkey, touch_id]}`. For one operation the gateway asks for both at once. It sends a notice to the phone, and it sends the text and the nonce to the prompt program on the Mac. The first valid proof runs the operation. Then each side closes: the phone gets a `close` push that removes the notice, and the program closes its dialog. The gateway does not look for an SSH session. At the Mac the owner touches the sensor. Away from the Mac the phone answers, and a dialog on a locked screen waits and shows when the screen unlocks, if the proof wait has not ended.

## What a Touch ID proof is

A signature, by the key of the Mac, over the one-time nonce and the gateway's text of the operation (`vakhter touch_id v1`, the nonce, the text). The gateway checks it with the public key that it holds. A signature for another nonce or other text fails, so a real challenge that is shown under false text gives no proof. The key is a Secure Enclave P-256 key with `biometryCurrentSet`: a fingerprint only, never the login password, which is the sudo password. When the set of fingerprints changes, the key stops working, and the owner enrolls a new one with `vakhter proof enroll --touch-id`. The program keeps the key's handle in a file with mode 0600 in the owner's folder, because a keychain item needs an entitlement that an ad-hoc program does not have. Enrollment needs a proof that is not Touch ID, so Touch ID cannot enroll its own key.

## How the gateway trusts the program

The program runs as the owner, as the agents do. So the gateway checks its code and not its user. It accepts a program on the socket only when all of these are true:

- The peer's code hash (cdhash), read through the peer's audit token and the Security framework, equals the hash that `sudo vakhter setup` pinned. The kernel checks the signature of a running process, so a file that is changed after the start is not accepted.
- The code has the hardened runtime, which refuses injected libraries and a debugger.
- The peer's executable path is the installed path, and root owns the binary, the plist and the binary's folder, and others cannot write them.
- The peer is the owner's user.

The program takes no text, no nonce and no socket path from anywhere but the gateway. The production build reads no argument and no environment, and the socket path is compiled in. The test build, which has a software key and no dialog, is never installed. Setup builds the program with `swiftc`, signs it ad hoc with `codesign --options runtime`, copies it to `/usr/local/libexec/vakhter/vakhter-prompt`, writes `/Library/LaunchAgents/dev.glebglazov.vakhter.prompt.plist`, and pins the hash in the state folder. A second run with the same source gives the same hash, and changes nothing.

An agent that runs as the owner cannot make the dialog show other text, and cannot get another challenge signed. A copy of the program at another path is refused. A changed program has another hash and is refused. The key signs only inside the program, and the gateway gives the program only its own text.

## Limits

- An ad-hoc signature has no identity but the cdhash. The pin is the whole trust. Anyone who can write the pin file, which is in the state folder of `_vakhter`, or who is root, can pin another program. Root is not in the threat model.
- A new build of the source gives a new hash. It needs `sudo vakhter setup` to pin it. Until then Touch ID is off and the passkey works.
- A change of fingerprints makes the key unusable. `vakhter doctor` names it, and the owner enrolls again.
- An agent that runs as the owner can kill the program or stop its LaunchAgent. That is a denial, not a proof: the gateway then asks the phone only.
- A fingerprint proves that a person was there, and the dialog shows the gateway's text. It does not prove that the person read it.
- The quiet replacement notice for the `close` push has not been tried on a real iPhone. iOS drops a subscription that gets a push and shows nothing, so the service worker shows a quiet notice and removes it after a short time.
- The Go side reads the peer's code with cgo and the Security framework. The earlier spike used `csops` with no cgo, but that does not verify the signature.

## Considered Options

- The CLI holds the key and writes the prompt: fewer parts, but an agent could get a signature under false text. ADR 0028 already refused it.
- Touch ID or the phone, chosen by an SSH check: the check is easy to fool and it does not help the owner. Asking both and taking the first is simpler.
- A pin of the signing identity with a developer certificate: a better identity, but it needs a paid Apple account and a certificate in the build. The ad-hoc pin is enough while root owns the files.
- `userPresence` for the key: the dialog then takes the login password too, which is the sudo password.

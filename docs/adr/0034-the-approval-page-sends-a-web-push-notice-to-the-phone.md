# The approval page sends a Web Push notice to the phone

When an operation waits for a passkey, the tool gateway sends a Web Push notice to the phone. The phone has the approval page on its Home Screen (iOS 16.4 or later) and allows its notices. A tap on the notice opens the page of that operation. The notice is encrypted for the phone, so Apple's push service carries it but cannot read the text. The notice proves nothing: the passkey signature is still the proof, and the challenge still lives 60 seconds.

This changes [ADR 0032](0032-a-passkey-on-the-phone-is-the-proof-on-every-machine.md), which wanted a notice channel on the tailnet. A Web Push notice goes over the internet, through Apple. The gateway keeps the phone's push subscription and its own VAPID key pair in its state folder.

## Considered Options

- A self-hosted ntfy server on the tailnet and the ntfy app: the text stays on our server, but the iOS app wakes through ntfy.sh, and it is one more server and one more app.
- No notice, only the link and a QR code in the terminal: nothing leaves the machine, but you must look at the terminal to know that the phone must approve.

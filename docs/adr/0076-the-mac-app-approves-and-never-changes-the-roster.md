# The Mac app approves, and never changes the roster

> **Changed by [ADR 0078](0078-the-apps-sign-the-policy-and-its-files-travel-with-the-signature.md) and [ADR 0082](0082-the-touch-id-program-goes-away.md):** the Mac app also signs the policy, and the Touch ID program is gone.

ADR 0072 lets a Mac app approve and keeps the roster to phones. This says how a Mac app joins, how it reaches the gateways, and what it guards against. An agent of the owner can run on the same Mac, as the same user.

## What is decided

**A phone adds a Mac app from one code, and scans nothing back.** The code has the two public keys of the app, the gateway key of its Mac, and a secret for one use. The name on the roster is the name of that gateway. A Mac app with this name that is on the list already gets replaced, so new keys need no removal first.

**The first roster comes through the gateway of the same Mac.** The phone makes a check over it with the secret, and the app takes no other roster. So the gateway, or a program that plays it, cannot give the app a false list. The phone keeps the new version only when that gateway took it.

**The app calls its own gateway through the control socket.** The calls and their signatures are the same as on the approval page, and the socket adds no right. So the app works on its own Mac with Tailscale off. It calls the other gateways over the tailnet. The operation writes no audit entry for a pull. An approval writes one, as before.

**The app keeps its roster in its keychain, not in a file.** An agent can write each file of the owner. With another roster, it could give a gateway a false name in the app.

**A request opens a panel that does not take the keyboard.** The owner types on in another window, and a Return there approves nothing. After a press, macOS asks for the finger. ADR 0077 takes the press away for one request.

**The Touch ID program stays quiet for a request while the Mac app listens.** Else one request asks for a finger twice. The program still asks for a policy, which no app approves yet. When the app quits or hangs, the program asks again.

**The app cannot repair a split of the roster.** It says so, and names the iPhone.

## Consequences

- The app has the hardened runtime and no debug entitlement, so another program of the owner cannot read its memory.
- The app does not use the App Sandbox. That would close the control socket to it.
- macOS binds the keys to the Apple team and the app ID. A program that signs with the certificate of the owner can use the keys, after a finger of the owner. `docs/app.md` says how to make macOS ask before each use of the certificate.
- The app is signed for development, so its profile ends. The app and `vakhter doctor` warn before that day.

## Considered Options

- **A scan back, as for a new iPhone.** Many Macs have no good place for a phone in front of the camera, and the gateway on the Mac is there to carry the roster.
- **Let the owner compare digits on both screens.** The secret in the code does the same check with no step for the owner.
- **Take the roster from the gateway with no check.** A program that answers on the socket could then give the app a roster of its own.

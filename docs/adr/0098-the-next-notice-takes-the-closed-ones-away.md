# The next notice takes the closed ones away

When a request ends, the notice "The request is closed" takes the place of the notice that asked ([ADR 0075](0075-the-notice-hub-sends-notices-to-the-apps-through-apple.md)). The app takes it away, but only when iOS wakes the app. When iOS did not, one such notice stayed for each request that ended, until the owner opened the app.

## What is decided

**The extension of the app takes the closed notices away.** iOS starts it for a notice also when the app does not run ([ADR 0093](0093-a-notice-carries-words-that-only-the-app-can-read.md)). It removes each notice on the device that only says that a request is closed, and then shows the new one.

**The notice that a request is closed also starts the extension.** The gateway puts `mutable-content` in it. A notice with encrypted words did this already.

**A request that still waits stays.** The extension reads the kind of each notice, and removes only the kind `closed`.

## Consequences

- One closed notice can stay, the last one. It goes with the next notice that starts the extension, or when the owner opens the app.
- Closes that arrive at the same moment can leave more than one, until the next notice.
- An app from before this version shows the notice as it came. With a gateway from before this version, only a request with encrypted words takes the closed notices away.

## Considered Options

- **A push with no text, which only wakes the app.** Nothing would stay, but iOS does not always deliver such a push, and the notice that asked would then stay.
- **The permission of Apple to hide a notice from the extension.** Apple gives it only on request, and each owner has an Apple team of their own.

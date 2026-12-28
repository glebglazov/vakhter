# A notice carries words that only the app can read

A notice for an app said only "A request waits for you" and the name of the gateway, because Apple and the notice hub can read it ([ADR 0075](0075-the-notice-hub-sends-notices-to-the-apps-through-apple.md)). With many agents at work, the owner had to open the app to see which work asks, and for what.

## What is decided

**The gateway that asks encrypts the words for each iPhone and iPad.** They say whose work asks and for which access. The hub and Apple carry them and cannot read them. iOS starts an extension of the app, which opens the words and shows them in place of "A request waits for you".

**Each app has a notice key, and it does nothing else.** It opens words and signs nothing. The private half is in the Secure Enclave of the device. The app and its extension share it, and the extension gets no other key. It works after the first unlock since a start of the device, because a notice comes to a locked device too.

**A gateway asks for the key only when its notices reach the apps**, through a hub or by itself. The app gives the public half with a call that its read key signs. The gateway encrypts nothing for an app that is off the roster, and deletes its key when it next takes a new one.

**The words are HPKE** (RFC 9180, with P-256, HKDF-SHA256 and AES-256-GCM), from the standard library of Go and from CryptoKit. They open only for the gateway and the request that they were written for, so nobody can move them to another notice.

**The words have no command and no reason.** The lock screen shows them to everybody who sees the device. The command and the reason can also hold more than the owner wants there.

**The size tells little.** The words are filled up to 1024 bytes, or to 2048 bytes when they are longer.

**The clear words stay as the fallback.** An app that gave no key gets the notice from before. When the extension cannot open the words, or takes too long, iOS shows the clear words.

**The hub gets the first line of a request only for the approval page.** When only the apps can approve, the gateway leaves it out. Before, it sent the line and the hub did not use it.

## Consequences

- Apple still learns when an operation waits, on which gateway, and how often.
- Whoever has the public half of a notice key can write false words. A notice proves nothing, as before, and the app shows the request from the gateway itself.
- The words are on the lock screen, unless the owner hides previews in the settings of iOS.
- The app has a second program with an app ID of its own, which Apple must know before a signed build.
- A gateway that is not paired with the app uses the approval page, so it still sends the first line of each request to the hub.
- Only a request to use a secret has such words. A policy version or a send of secrets that waits shows the clear words.

## Considered Options

- **Let the notice hub read the words.** It would need no second program. But the hub is the computer that is always on, and root there would then read what each request is about.
- **Let Apple read them too.** ADR 0075 refused this, and nothing changed.
- **Our own mix of a key agreement and a cipher**, with Go 1.24. Encryption that we put together ourselves is easy to get wrong.
- **Stay with no words.** ADR 0075 chose this, because the app shows the text one tap later. With many agents, the owner needs to know before the tap if a request can wait.

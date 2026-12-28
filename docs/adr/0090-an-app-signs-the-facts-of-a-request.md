# An app signs the facts of a request

An app showed the words that the gateway wrote for an approval on use, and signed those words. So the app could only show one block of text. It could not put the command, the secret and the name of the work each in its place, because it would then sign something else than it showed. The words also cut the command after 200 characters, so the end of a long command was missing.

## What is decided

**The gateway sends the facts, and the app signs them.** A request for an approval on use has an ask: who asks, for which secret, the command, the folder, the call, the reason, and what an approval gives. The app writes its own words from the ask. The gateway takes the signature only when every fact is the same as in its own ask.

**The words go with it.** A gateway sends both, and takes a signature on either, but not on both at once. An app that is older, or that does not know a field of the ask, shows the words and signs them. So an app never signs a fact that it did not show.

**Each field is always there**, also when it is empty. Go and Swift then write the same fields, and the check that both read one signed body in the same way still works.

**The command is whole.** It has the quotes that a shell needs, so that two different commands never show as the same one, and it keeps its line breaks. After 4,000 characters the request says how many are missing. In the words, a mark starts each further line of the command, so that no line of it passes for a line of the gateway.

**The history keeps the ask**, and writes the words again when an app reads it.

## Consequences

- The audit log has the command of up to 4,000 characters too. A command with a secret in its arguments shows more of itself there than before.
- The history stays below about 2 MB. With many long commands it has fewer than 500 entries.
- A change of the fields of an ask makes older apps show the words until they are updated.

## Considered Options

- **The app takes the facts out of the words.** A command or a reason could then look like another fact.
- **The app shows a card, and signs the words.** The owner would sign something that they did not see.
- **The app hides the middle of a long command.** The owner could then approve a part that they did not read.

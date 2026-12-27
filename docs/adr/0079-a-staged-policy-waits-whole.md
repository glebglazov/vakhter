# A staged policy waits whole

> **Changes [ADR 0031](0031-chezmoi-stages-the-policy-and-only-additions-wait-for-a-proof.md):** a removal no longer applies at the stage.

A removal applied at once, and the addition next to it waited. So a rename of a gateway took its secrets away until the approval, and each gateway ran a policy that no file held.

## What is decided

**`vakhter policy stage` applies nothing.** It keeps the files and shows the whole change. One approval applies all of it.

**`vakhter policy stage --removals-now` applies the removals on this gateway.** It needs no proof, as before, because it only takes rights away. The files still wait for the approval. The other gateways do not change.

**The app shows what runs on one gateway only.** The next shared version replaces it, so a right that `--removals-now` took away comes back when the files still have it. The app says this before the owner signs.

**A stage of older files says so.** When the files are those of an earlier shared version, the command prints which one, and which version runs.

## Considered Options

- **Apply the removals and keep a list of them.** The list would be a second policy that no file shows.

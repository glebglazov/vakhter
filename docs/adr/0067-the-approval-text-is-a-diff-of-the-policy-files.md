# The approval text is a diff of the policy files

> **Changed by [ADR 0078](0078-the-apps-sign-the-policy-and-its-files-travel-with-the-signature.md) and [ADR 0079](0079-a-staged-policy-waits-whole.md):** an app writes its own diff of the files as they are, and a stage applies nothing. The diff of this ADR is what the CLI and the approval page show.

> **Changes [ADR 0031](0031-chezmoi-stages-the-policy-and-only-additions-wait-for-a-proof.md)** and **[ADR 0063](0063-policy-approve-makes-the-new-gateway-ca-under-the-same-proof.md)**: the prompt no longer lists each change in the gateway's own words, and the new CA is a file in the diff, not a sentence.

Before this ADR, the text of `vakhter policy approve` was a list of lines in the gateway's own words, such as `+caller gleb: grant github/you`, and sentences such as `and make a new gateway CA that covers …`. Each kind of change had its own code, `Compare`, that wrote its line. A new field of the policy had to get a line too. When the change had no line, its change waited for a proof but did not show in the text (a change of one gateway's `proofs:` was one). The owner reads the policy as files, so a second language for the same change only made the owner translate it.

## What is decided

**The text is a unified diff, as `git diff` prints it.** The text of `policy approve` is one header line, `policy approve: version N, files HASH`, and then a unified diff from the policy that runs to the staged policy. A trailer, `Asked-by: NAME (pid N, uid N)`, names the process that asked. The phone notice shows the header line.

**The diff is of the owner's own files.** `policy.Text` writes each policy as `policy.Files` writes it: each entity in the file that it came from, in one YAML form, with the hosts of a tool sorted. So a change shows in the file where the owner made it, and two forms of the same YAML give the same text. The only facts that the text adds are SSH fingerprints, as comments at the end of each key line (`# SHA256:…`), because the owner checks a key by its fingerprint.

**Two files are not in the policy folder.** After the policy files come:

- `loads`: each secret that the same proof loads from the values that the owner sends, as `tool/secret: source`. It has names only, never a value.
- `gateway-ca`: the SHA-1 of the gateway CA and the hosts that it covers. When the approve makes a new CA (ADR 0063), the new side reads `sha1: (made after the tap)`, because each gateway makes its own CA after the proof. The audit log keeps the same diff with the real SHA-1. The CLI prints the advice to trust the new CA after the tap, not in the text.

`vakhter ca renew` shows the same `gateway-ca` diff. `vakhter policy stage` prints the diff of what applied at once (the running policy before and after) and the diff of what waits. The audit log keeps the lines of the diff of each reload.

**What waits is what the diff shows.** The diff is empty exactly when the meet of the two policies equals the staged policy, so no change waits for a proof and stays out of the text. Tests check this on every pair of policies that the tests have. A second test fails when a field of the policy is not set in some pair. So a new field gets into the text with no new code, and a new field that no test changes fails the build.

**A diff hides nothing and moves nothing (ADR 0050).** The passkey signs the version and the hash of the files, not the text. So the text must show each change that the files make, in its place:

- Files go in sorted path order, and each hunk keeps the order of the lines in its file. A test applies the diff to the old text and gets the new text back.
- A control character, a bidi control and other characters that do not print are escaped as `\u{hex}`, in a policy line and in the name of the process that asked. A line cannot hide itself, rewrite a line before it, or show as two lines.
- A diff line starts with ` `, `-` or `+`, and a file starts with `---` and `+++`. A policy line that starts with `--- ` is a removed or kept line inside a hunk, which the counts of its hunk head show.

## Considered options

- **Keep the lines in words, and add a test that each field has a line.** Each new kind of change still needs its own words. The two languages stay.
- **A diff of a canonical form that vakhter makes.** A canonical form puts each entity in a place that the owner did not choose. A change then shows far from where the owner made it.
- **A grammar test of the text.** Only needed while the text has a hand-written part. With one renderer, the round-trip and the coverage tests check more.

## Consequences

- `policy.Compare` is gone. `policy.Changes` gives the diff, and `internal/textdiff` writes it, applies it and escapes it.
- `policy.Files` writes `connect:`, which it did not write before. So a stage that removes and adds, which writes the meet to disk, no longer drops the connect address of a tool that runs.
- A large change gives a long text, because the diff shows each line that changes.
- The texts of `secrets load`, device enrollment and passkey import stay as they are for now.

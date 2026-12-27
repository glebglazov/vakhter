# The apps sign the policy, and its files travel with the signature

> **Changes [ADR 0050](0050-one-passkey-tap-approves-a-policy-change-on-every-gateway.md):** a passkey no longer signs a policy for every gateway. An approver of the roster ([ADR 0072](0072-a-signed-roster-lists-the-approvers-and-the-gateways.md)) does.

A passkey signature covered the hash of the files, and each gateway waited until somebody staged the same files there. The gateway wrote the text that the owner read, and a gateway that missed a version could not see that it missed one.

## What is decided

**A shared version is a signed link in a chain.** An app signs `{version, prev, files}`: the number, the hash of the version before, and the hash of the files. A gateway takes a version only when `prev` names the version that it has. When it missed some, it needs them too, but only the files of the newest one. Every gateway keeps the whole chain and brings it to the others, and an app brings it to a gateway that is behind.

**The number is one more than the highest number of the versions that it names, and all of them must be there.** A first version has a number of at most a billion. So neither a gateway that was taken over nor a lost device can use up the numbers, which would end all later changes. The app repairs a version that no device of the list signed only after a press on a button that says so.

**A signed version has one form.** Go and Swift both refuse each body that an app would not write, but for the order of the fields. Else one device could sign a version that one side takes and the other cannot read, and no later version could follow it. For a roster, Go refuses a field twice, in another case or null.

**The files come with the signature.** No gateway needs a stage of the same files. When the files do not load on a gateway, it keeps its old policy and does not take the version, and the sender tries again.

**Only the newest version needs a signer that counts.** It names the ones before it by their hashes. It counts when an approver on the roster signed it, or when the roster names it.

**The roster names the newest policy that its signer knew.** So a gateway that was off still takes a version of a device that the owner took off since. A later version of that device is refused. The name never goes back to an older version.

**The app writes the text by itself, for every gateway.** It compares the files with those of the last version that it got from a gateway, and it shows each line. Go and Swift read the same examples in `testdata/approval/`. What the approval does on one gateway only, such as a load of secrets or a new CA, comes below, as the words of that gateway. An app with no earlier version shows all files.

**A gateway with a new name and the same key is a rename.** The app says so in one line in place of all its lines, but only when each old name in the files becomes the new one.

**Two devices can sign the same number.** That is a split, as for the roster. A gateway keeps the version that it took first. The next approval names both versions, and each gateway takes it. The app shows a split and can repair it at once.

**The notice hub tells the owner of each version.** It does so when it first gets a version with a good signature, from whom ever, and also when it then refuses the version, because another gateway may run it. It does not read `notices_to`, so a version that takes the hub away is told too. A version that a gateway got from a passkey is not shared, and gets no notice.

**A Mac app signs for every gateway.** The owner accepts that a program on the Mac can sign itself with the Apple certificate and ask for a finger with words of its own.

## Consequences

- A change that only takes rights away, and a change of only a comment, can be signed too, so the files are the same everywhere.
- After `pair --replace`, the policy that runs goes on. The new app shows it as one that does not fit, with all of its files. One approval makes it the policy of the new app.
- An app that shows a policy keeps its files. The files name secrets and never hold one.
- Old and new versions of vakhter do not read each other's signed policy. The old policy runs on until every gateway is updated.
- The chain is never cut. One version takes less than a kilobyte. A device that can sign many times could still fill the 8 MiB of a message over time.

## Considered Options

- **Send the hash only, as before.** Each gateway needs a stage, and the app cannot show what it signs.
- **Let the gateway write the text.** Then one gateway that is taken over can get a policy for all of them.
- **Refuse a version when some versions before it are missing, and ask the owner.** The owner has nothing to decide there: the chain proves which version is newer.

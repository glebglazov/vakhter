# One approval signs all that waits, as a batch

An update of every computer took four commands: `vakhter upgrade`, `vakhter policy approve`, `vakhter secrets load` and `vakhter secrets sync`. Each one asked for its own approval, and you had to know the order. `vakhter up` does all of them with one touch on the iPhone or iPad.

## What is decided

**A batch has the parts that wait, and each part keeps its own signature.** The parts are the release, the policy version, the send of secrets, and a load with no send. The app signs each part in the form that it has today, with one touch for all. So a gateway that gets one part later checks it as before, and needs to know nothing about batches.

**All parts or none.** The gateway checks each signature before it does the first part. With one bad signature, it does nothing. You cannot approve half of a batch in the app. To leave the release out, run `vakhter up --no-release`.

**One code covers all the parts.** It has 16 characters, from a hash of a random ID, the release, the policy files, the names and receivers of the send, and the words of the load. Because of the ID, a request that another program puts beside yours has another code. The gateway and the app compute it on their own, and the tests of both read the same examples. The app writes its words from the signed data, and a part that it cannot show refuses the batch.

**The slow and weak steps come before the approval.** The command builds the release and reads the new secrets from 1Password first. When the build fails, you approve nothing. It names a secret that 1Password does not give, and leaves it out. The gateway also tests each value before the approval, as far as the policy lets it, such as an SSH key against its `public_key`. The terminal names a value that fails, and no part of the batch loads or sends it. The app names it in a policy change and in a load, and not beside a send alone, for the app writes the words of a send itself. The approval also names a secret that stops with the new policy. A source that the gateway reads itself is read again after the approval, and the approval says that. This tells a caller with no proof nothing that the policy does not say already.

**The send follows the policy of the same batch.** The gateway computes it from the staged policy. So a secret that the new policy gives to another gateway goes there after the same touch. A gateway that gets the send before the policy refuses it, and the lead gateway tries again when the policy has arrived.

**The release comes last,** because the upgrader restarts the gateway.

**A second run asks only for what is left.** When nothing waits, it asks for no approval. It says so only after each gateway answered again and is up to date, and else it names what is open. For this, the state that a gateway tells the others has the number of requests that wait there. It also asks for none when a gateway lacks a secret that this one lacks too, for no approval can help there. Two equal numbers can hide a secret that only one of them lacks. The gateway that lacks it then asks the lead gateway, and a batch also covers a request that waits. When a part fails after others ran, the command tells what they did and what failed. It does not ask again for a send that is on its way.

## Consequences

- One touch gives more than before. The app shows each part in full, and a batch with a policy change can be long.
- Only an iPhone or iPad approves a batch with a release, as for a release alone. A Mac approves the others, except one with a new host.
- An old gateway refuses a policy field that it does not know. When your policy needs the new vakhter, it cannot be staged before the release. Run `vakhter up`, stage the policy, and run `vakhter up` again.
- The staged policy is that of the computer where you run the command. vakhter does not merge the policy files of two computers. Get your newest files first, for example with `chezmoi update`.
- Without the vakhter app, the command stops and names the commands to use. A passkey signs a challenge of one gateway, and another gateway cannot check it.
- An app from before this refuses to approve a batch. The gateway says to install the new version.

## Options not taken

- **One signature over the whole batch.** Each gateway then needs all the parts to check one of them, and the release, policy and send get a second signed form.
- **A tick for each part in the app.** A send can need the policy of the same batch, so some choices do not work. `--no-release` is the one choice that is needed.
- **The command merges policy files, or stops when another computer has newer ones.** Git does this already.
- **The gateways share the staged files.** It would only help when the computer that staged them is off.

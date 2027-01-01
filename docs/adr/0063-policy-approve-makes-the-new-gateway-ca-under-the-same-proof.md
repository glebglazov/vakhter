# policy approve makes the new gateway CA under the same proof

> **Changed by [ADR 0102](0102-an-iphone-or-ipad-signs-the-ca-of-each-gateway.md):** the touch on an iPhone or iPad signs the new CAs, and the gateway makes none.

> **Changed by [ADR 0080](0080-a-new-gateway-ca-waits-beside-the-old-one.md):** on a Mac, the new CA waits beside the old one until `vakhter ca trust`.

> **Changed by [ADR 0067](0067-the-approval-text-is-a-diff-of-the-policy-files.md)**: the text shows the new CA as the file `gateway-ca` in the diff.

> **Changes [ADR 0023](0023-vakhter-ca-renew-makes-and-trusts-a-new-ca-with-no-restart.md)**: a new host no longer needs `vakhter ca renew` first. That command stays for a renew on its own.

When the staged policy adds a host that the gateway CA does not cover, `policy approve` makes a new gateway CA in the same step. Its text says so: it names the hosts that the new CA covers, the hosts that the old CA does not cover, and that the owner must trust the new CA again. One proof approves the policy and the new CA. The CLI then trusts the new CA in the login keychain and removes the old one, with the same code as `vakhter ca renew`. Before, a new host cost three proofs: an approve that failed, a `ca renew`, and the approve again.

The proof covers what it does. A passkey signs the policy version and the hash of the staged files (ADR 0050), and the files decide the hosts, so the signature approves the hosts and with them the CA that they need. The text that the owner reads at the prompt names the new CA. No new CA comes without a proof: only `policy approve`, `ca renew` and a signed policy make one. When the CA that runs covers less at the proof than at the prepare step, the approve fails and asks to run it again, so a CA that the text did not name is never made.

The new CA covers the hosts of the new policy and of the policy that runs. It is made in memory and goes to disk only after the new gateway state builds, and before the policy files are written. So a failed build leaves the old CA and the old policy, and a stop between the two writes leaves a CA that covers both policies. A retry of the approve makes the change again.

On each other gateway, a signed policy whose hosts the CA there does not cover makes a new CA there, under the same signature. That gateway's owner trusts it with no new command: `vakhter doctor` on that machine fails while the user does not trust `ca.pem`, and its fix is the command that trusts it. On Linux, the next `vakhter run` puts the new CA in its bundle, so nothing is needed. On both, each program that `vakhter run` started must start again. The gateway writes the new CA in its audit log and its log, with that advice.

## Considered Options

- Keep `ca renew` as a separate step and only make the approve error clearer: three proofs stay for one new host.
- Put the CA's SHA-1 in the passkey challenge: the other gateways make their own CAs, so no one SHA-1 fits, and the files already decide the hosts.
- Trust the new CA on the other gateways from the daemon: a daemon cannot answer the keychain prompt of macOS, and it runs as another user.

# chezmoi stages the policy, removals apply at once, and additions wait for one proof

> **Changed by [ADR 0079](0079-a-staged-policy-waits-whole.md):** a removal waits with the rest. `--removals-now` applies the removals on one gateway.

> **Changed by [ADR 0067](0067-the-approval-text-is-a-diff-of-the-policy-files.md)**: the prompt shows a unified diff of the policy files, not each change in the gateway's own words.

`vakhter policy stage DIR` sends a new policy over the socket and never waits for a person. A `run_onchange_` script of chezmoi runs it, so `chezmoi apply` never blocks. The tool gateway compares the staged policy with the current one. A change that only takes rights away applies at once. A change that adds rights waits, and one proof approves all waiting changes together. The prompt lists each change in the gateway's own text.

An addition is a new grant or caller, a new host for a tool that has a secret, a changed reference or header of a secret, a wider operation rule, or a change to the accepted proofs. A new host sends a secret to a new place, and a changed reference can swap a narrow secret for a broad one, so both count as additions. Everything else, such as a removed grant or a narrower rule, is a removal.

An agent can stage a change too. That is safe: the change waits, and only your proof applies it. This changes [ADR 0024](0024-the-policy-changes-through-vakhter-policy-apply-with-a-proof.md), which asked for a proof at each `policy apply`, so each `chezmoi apply` waited for you, also for a change that only removes rights.

## Considered Options

- A proof at each apply, as ADR 0024 says: `chezmoi apply` waits for you, often for a change that is safe.
- Additions apply when chezmoi applies them: no prompt, but any process of yours can give itself a grant through the chezmoi source.

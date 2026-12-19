# An approval on use also lets an agent have wide AWS keys

This changes [ADR 0043](0043-a-session-policy-gives-an-agent-only-the-aws-rights-of-its-work.md). Its rule let a caller of kind agent have a grant to an aws secret only when the secret has a session policy. A session policy limits AWS calls, but it does not change the identity that EKS sees. With no role, a session policy makes vakhter call `GetFederationToken`, and EKS has no access entry for a federated user. So an agent could not use `kubectl` with the owner's rights, or any EKS rights at all, through a secret with no role. The owner wants an agent to use the owner's full rights for short work, such as `kubectl exec`, when the owner approves it on the phone.

## What is decided

**A caller of kind agent may have a grant to an aws secret when the secret has a session policy, or when the grant has an approval on use.** Any mark other than none is enough, for example `aws/user: 15m` or `aws/user-readonly: session`. With a session policy, the keys have only the rights of the work, and need no tap. With an approval and no session policy, the keys can have all the rights of the secret, but each use needs a passkey tap first. The load still refuses a grant that has neither, and the error names both ways.

**A grant to a secret with `mfa` may now go to an agent.** ADR 0044 makes such a grant need an approval on use, so the new rule accepts it. Whether an agent gets keys that may call IAM is now a choice in the policy, not in the code.

**A secret with a role needs no `Allow *` session policy for an agent any more.** Before this decision, an agent grant to a role needed a session policy that took nothing away, only to satisfy the rule. Now an approval does that, and the session policy stays for real limits.

## Considered Options

- Keep the rule, and give the agent an admin role in AWS with its own EKS access entry: the agent then never has the owner's identity, but AWS gets a second wide role to keep in step with the owner's rights.
- Drop the rule for agents: a grant to a wide secret with no tap then loads, and the owner must remember to add the approval.

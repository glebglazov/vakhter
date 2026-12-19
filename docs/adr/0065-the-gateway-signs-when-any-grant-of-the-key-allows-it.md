# The gateway signs when any grant of the key allows it

> **Changes [ADR 0051](0051-the-gateway-signs-with-ssh-keys-as-an-ssh-agent.md)**: a caller may hold several secrets with the same public key. The other rules of ADR 0051 stay.

ADR 0051 puts the limits on the secret, so one key with other limits for two callers gets two secrets with the same reference. The policy then refused a caller that held two of them, because the agent protocol names a key only by its public half, and the gateway could not tell which limits applied. The owner, who logs in to GitHub and to a server with one key, needed a third secret with the union of the hosts, while the agents kept the secret for GitHub alone. The host keys of GitHub were then in two secrets, and each new host meant an edit of the combined secret.

## What is decided

**A caller may hold several secrets with the same public key.** The policy accepts such grants.

**The gateway tries each of them.** A sign request names a public key. The gateway takes each secret with that key that the caller has a grant for, in the order of the grants, and checks the limits of each. It signs when one of them allows the request. When more than one allows it, it uses one that needs no approval on use, so a tap is never asked for a use that another grant gives without one. The rights of the caller do not grow: the request was already allowed by one of its grants.

**The audit line and the approval name the secret that allowed the use.** A refusal names each secret with its reason, and the first secret stands for the request in the audit log.

**The key is listed once.** `GET /ssh/keys` gives each public key once, with a comment that names each secret, so ssh offers the key once.

## Considered Options

- Keep the refusal, and a combined secret for each mix of hosts: the host keys repeat in each secret, and the policy says less about who may reach what.
- Limits on the grant: ADR 0051 rejected it, and this decision needs no new field.
- Pass the request on to the user's own agent after a refusal: an agent would then reach the keys that the gateway keeps from it.

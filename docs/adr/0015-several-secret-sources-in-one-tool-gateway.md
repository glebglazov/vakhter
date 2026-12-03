# One tool gateway reads secrets from several secret sources

A tool gateway may read secrets from several secret sources. A secret source is one 1Password account, or one account and region of AWS Secrets Manager, and each secret source that the tool gateway reads has its own secret zero. The policy declares each secret source by name. Each secret names its secret source and a reference in the format of that source. The tool gateway does not find the source from the reference, because an `op://` reference has no account and two accounts can each have a vault named `Gateway`. If the policy declares only one secret source, a secret may omit it.

Personal and work secrets may be in one tool gateway. Then only the policy keeps their callers apart: a break-in to the tool gateway opens every secret source that it reads. Several secret sources still give a smaller blast radius for each secret zero at rest, and you can revoke one source alone.

## Considered Options

- Several 1Password service accounts, and the vault in each `op://` reference selects the account: no new policy key, but two accounts can have vaults with the same name.
- One tool gateway for each trust domain, personal and work apart: a break-in opens only one domain, but one machine runs two tool gateways, with two gateway CAs and two ports.
- 1Password only: a secret from another store, such as AWS Secrets Manager, must be copied into a Gateway vault, and each rotation must be done in two places.

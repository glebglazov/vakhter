# One tool gateway may load several service accounts, within one trust domain

A tool gateway may read secrets with several service accounts, and the vault in each `op://` reference picks the service account. All secrets are then in the memory of one process, so only the policy keeps callers apart: a break-in to the tool gateway opens every vault it reads. Several service accounts give a smaller blast radius for each secret zero at rest, and revocation of one vault alone. A trust domain that must stay closed when another is broken into, such as personal and work, gets its own tool gateway.

# Local tool gateways, and a remote one for callers that cannot keep a service account

Each machine that can keep a service account runs its own local tool gateway, so your Mac and hetzner-workbench keep working when the tailnet is down. A remote tool gateway on the tailnet serves callers that cannot keep a secret zero, such as zavod containers. It is one more service to run and protect.

## Considered Options

- Local only: each zavod node runs its own tool gateway and service account, and its containers use it.
- Remote only, one tool gateway per trust domain: one secret zero per domain, but every machine's tools stop when it stops.

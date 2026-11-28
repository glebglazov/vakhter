---
status: superseded by ADR-0012
---
# One tool gateway on each machine

> **Superseded by [ADR-0012](0012-local-and-remote-tool-gateways.md):** each machine that can keep a service account still runs a local tool gateway, but a remote tool gateway on the tailnet now also serves callers that cannot, such as zavod containers.

Each machine that runs agents runs its own tool gateway, local only, with its own service account and audit log. No tool gateway listens on the network, and you can revoke the service account of one machine alone.

## Considered Options

- One for personal and one for work, on the tailnet: fewer service accounts, but a network service to protect.
- One for everything: the fewest parts and the largest blast radius.

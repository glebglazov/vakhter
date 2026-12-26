# With more than one gateway, each secret names its gateways

This changes [ADR 0045](0045-a-secret-names-the-gateways-that-load-it.md), where a secret with no `gateways` list loads on every gateway. Root on a gateway can read each secret that the gateway holds, and no approval stops that. So a missing line can give a broad token to the least protected gateway, and nothing tells the owner.

## What is decided

**When the `gateways:` key of the policy lists more than one gateway, `policy stage` refuses a policy with a secret that has no `gateways` list.** The error names each such secret and the gateways to choose from. To put a secret on every gateway, the owner lists every gateway.

**A policy with one gateway, or with no `gateways:` key, stays as it was.** There a list can say nothing new.

**Only the stage checks this.** A policy that was approved before this rule still loads at a start, so an upgrade takes no secret away.

## Consequences

- After the upgrade, the owner of several gateways adds the lists before the next policy change. Until then, a secret with no list still loads on every gateway.
- A new gateway gets no secret by itself. The owner adds its name to the list of each secret that it needs.

## Considered Options

- **A warning in place of the refusal.** The secret would still go to every gateway, and a tool that stages the policy for the owner hides the warning.
- **A secret with no list loads on no gateway.** The next stage would take secrets away with no word, and calls would fail.
- **A secret with no list loads only on a marked gateway.** This adds a mark to the policy, and the place of a secret would depend on a line in another file.

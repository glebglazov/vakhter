# A grant may ask before the calls that its rules name

> Supersedes the `operations` shape of [ADR 0069](0069-a-grant-may-deny-listed-operations.md): deny rules move to the `deny` of the caller. Builds the "marked operation" part of [ADR 0033](0033-operation-rules-limit-each-grant-to-listed-methods-and-paths.md). The allow list of ADR 0033 is not built yet.
>
> **Changed by [ADR 0100](0100-one-map-has-the-whole-rule-of-each-grant.md):** a mark and an ask rule are in the entry of their secret in `grants`. `ask` and `approvals` are gone.

An approval on use (ADR 0038) covers each call of a grant. A broad secret, such as a classic GitHub token, does much work that the owner lets an agent do alone, and a few things that the owner wants to see first, such as making a repository. With a mark on the whole grant, the agent asks for each read too, and the owner taps through approvals that tell nothing. A deny rule (ADR 0069) stops the few calls, but then the owner cannot let one through when the work needs it.

## What is decided

**`ask` is the key of the approval on use, and `approvals` is its old name.** A caller writes, for each grant, one of two forms:

```yaml
callers:
  coding:
    ask:
      aws/tds-agent: reason 30m           # a mark: each call of the grant asks
      github/work:                        # a map: only the calls of a rule ask
        POST /orgs/*/repos: command
        POST /graphql createRepository: command
    deny:
      github/work:
        - POST /repos/*/*/transfer
```

- A mark is one of the marks of ADR 0038, 0060 and 0068: a duration, `session`, `command`, `reason` or `reason` with a duration.
- A map goes from a rule to a mark. A rule has the form of a deny rule: `METHOD /path`, or `METHOD /path field` for a GraphQL field. A call that no rule of the map matches goes through with no approval.
- One grant has a mark or a map, never both. A map with no rule, a rule twice, or a rule for an `aws` or `ssh` tool is a policy error.
- `approvals` still reads, with its old meaning: a mark for each grant, and no map. A caller with both `ask` and `approvals` is a policy error. `policy stage` and `policy show` warn of each caller that uses `approvals`. A later version removes the old name.

**`deny` is a key of the caller.** It maps each grant to its list of deny rules. `operations` is gone, with no old name: no running policy used it.

**Deny first, then ask.** The gateway checks the deny rules of the grant first. A denied call gets 403 and the audit outcome `refused`, and the phone gets nothing. Then a call that a rule of the map matches asks, as an approval on use does. The phone and the audit line name the rule: "Ask rule: POST /orgs/*/repos" on the phone, and "approval on use for ask rule POST /orgs/*/repos" in the audit reason.

**When a call matches several rules, the strictest mark asks.** `command` is the strictest, then `reason` with the shorter time first, then a duration with the shorter time first, then `session`. Of two equal marks, the first rule in sorted order asks. So the pick does not depend on the order of the file, and one call asks once.

**A hold covers one rule.** The approval of a rule holds for that rule only, keyed as the mark says (the token, and the command or the reason). The approval of a whole grant never covers a rule, and the approval of a rule never covers the whole grant or another rule.

**A GraphQL ask rule asks when it cannot read the body.** A deny rule refuses such a call (ADR 0069). An ask rule sends it to the phone: the owner sees the call and decides.

**Staging.** A new ask rule or a stricter mark is a removal and applies at once. A dropped ask rule or a weaker mark is an addition and waits for `vakhter policy approve`. A changed rule is a new rule and a dropped rule. A grant that changes from a mark to a map, or back, waits whole: one file holds one form, so until the approval the grant keeps the ask that it has. Deny rules keep the union of ADR 0069.

## Consequences

- An agent can use a broad token alone for most of its work, and the owner approves the few calls that matter, with the rule on the phone.
- An ask list covers only what it names, as a deny list does. A new endpoint that does the same thing goes through until the owner adds a rule.
- A gateway older than this ADR refuses a policy with `ask` or `deny`. Upgrade every gateway before the stage.
- `policy show` prints `ask:` for the marks and the rules, and `--as` lines say "ask: … asks before RULE (mark)".

## Considered Options

- **Keep `approvals` and add a second key for the rules.** Two keys for one idea: the owner would have to know which key holds which form.
- **Rename with no old name.** Each running policy uses `approvals`. A gateway upgrade would then stop the policy on the disk from loading.
- **Ask rules under `operations`, next to `deny`.** It splits the asks of one grant across two keys, and leaves the whole-grant mark in a third.
- **The first matching rule in file order asks.** YAML maps have no order that the gateway keeps, and a person who sorts the file must not change who asks.
- **A met policy that holds both forms for one grant.** It is the exact meet of a move between forms, but a file then needs a form that the owner may not write.

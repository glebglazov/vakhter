# A grant may deny listed operations

> Builds the deny half of [ADR 0033](0033-operation-rules-limit-each-grant-to-listed-methods-and-paths.md). The allow list of ADR 0033 is not built yet.
>
> **Superseded by [ADR 0070](0070-a-grant-may-ask-before-the-calls-that-its-rules-name.md) for the shape:** the deny rules of a grant are in the `deny` of the caller, `deny: {github/work: [POST /orgs/*/repos]}`, and `operations` is gone. The rules, their order before the ask, and their staging stay as below.
>
> **Changed by [ADR 0100](0100-one-map-has-the-whole-rule-of-each-grant.md):** a deny rule is in the entry of its secret in `grants`, and `deny` is gone.

A broad secret can do more than an agent needs. A classic GitHub token of an org owner can make a repository in the org, and no scope of the token takes that away without also taking away the owner's work in other orgs. A fine-grained token has one owner, so it cannot replace the classic token for work across owners. The owner wants agents to use the same token for all their work and to be unable to make a repository. A list of the few calls to refuse fits this better than a list of every call to allow.

## What is decided

**A caller lists deny rules for each grant under `operations`.** The key is the secret of the grant, as in `approvals`:

```yaml
callers:
  coding:
    operations:
      github/work:
        deny:
          - POST /orgs/*/repos
          - POST /graphql createRepository
```

The tool gateway refuses each call of that grant that a rule matches, with 403 and the message "vakhter: caller coding may not use github/work for this call: deny rule POST /orgs/*/repos". The audit log gets a line with the outcome `refused` and the reason "deny rule POST /orgs/*/repos". A refused call does not go upstream, and it does not ask for an approval on use: the gateway checks the rules before the approval.

**A rule is the text "METHOD /path" or "METHOD /path field".**

- METHOD is an HTTP method in capitals, or `*` for any method.
- The path starts with `/`. Each `*` in it is one whole segment. There is no `**`, no query and no part of a segment. The gateway cleans the path of the call (`//`, `.` and `..`) before it compares, and compares each segment with no regard to case, as GitHub does. The segment counts must be equal, so `/orgs/*/repos` does not match `/orgs/x/repos/y`.
- The optional third word is a GraphQL field name. The rule then matches only a call whose GraphQL document names that field.

**A GraphQL rule errs on the side of deny.** The gateway reads the body of a call that a GraphQL rule's method and path match. It reads every `query` of the JSON body, also each one of a batch, and collects each name token outside strings and comments. An alias, a fragment or a variable name also counts. A rule matches when its field is among those names. So `query { createRepository: viewer { login } }` is refused, though it makes no repository. The gateway refuses the call also when it cannot read the document: a body larger than 1 MiB, a `Content-Encoding` other than `identity`, a body that is not JSON, or a string that does not end. The body goes upstream unchanged when no rule matches.

**A rule is only for an `http` tool.** An `aws` or `ssh` tool has no HTTP call to match, so `policy stage` refuses a rule for its grant.

**A new deny rule is a removal, and a dropped one is an addition.** A deny rule takes a right away. When a stage changes the rules of a grant, the rules that apply at once are the union of the old and the new rules. A changed rule is a new rule and a dropped rule: the new one applies at once, and the old one stays until `vakhter policy approve`.

**`operations` leaves room for `allow`.** Each entry is an object with a `deny` list, so the allow list of ADR 0033 can come as an `allow` list next to it. Until then, `policy stage` refuses an `allow` key as unknown.

## Consequences

- The tool gateway must parse each GraphQL call of a grant that has a GraphQL rule, and keeps the body in memory up to 1 MiB.
- A deny list is only as good as the list of ways to do the operation. A new endpoint of an API that does the same thing goes through until the owner adds a rule for it. An allow list (ADR 0033) has no such gap; this is why it stays the target for tools with a small API.
- A gateway older than this ADR refuses a policy with `operations`. Upgrade every gateway before the stage.
- A field name in a comment or a string does not count, but a field name used as an alias does. An agent that gets a false 403 can rename its alias.

## Considered Options

- **A fine-grained GitHub token for agents.** It has one resource owner, so the agent loses the work in the other orgs of the owner.
- **The org setting that stops members from making repositories.** It also stops the owner's other tools, and an org owner can make repositories anyway.
- **An allow list (ADR 0033) for GitHub.** The GitHub API has hundreds of endpoints, and the owner would keep a long list for one forbidden call.
- **A full GraphQL parser.** It would tell an alias from a field, and refuse fewer calls by mistake. Each difference between it and GitHub's own parser would be a way past the rule. A name scan has none of those, and refuses more.
- **Regular expressions or globs with `**` in the path.** They are hard to read in an approval diff, and a wide pattern can match more than the owner meant.

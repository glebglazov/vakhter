# The policy grants named callers a named secret of a tool

> **Changed by [ADR 0100](0100-one-map-has-the-whole-rule-of-each-grant.md):** a grant is written `github/agent: free`, with its rule.

The policy lists callers, such as `coding` or `triage`, and each caller's grants. A grant names a tool and one of its named secrets, for example `github: agent`. An agent session gets the rights of its caller, so the policy names roles and not each run. A grant names the secret and not only the tool, because one host can need two tokens: a narrow one for agents and a broad one for you after an approval (ADR 0007). vakhter loads from 1Password only the secrets that some grant names.

## Considered Options

- Grants stored on each gateway token: no caller list, but the rights are spread over the token store, where no one can review them.
- A grant names only a tool: two tokens for one host would then need two tools with the same host.

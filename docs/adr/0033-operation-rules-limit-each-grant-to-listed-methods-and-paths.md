# Operation rules limit each grant to listed methods and paths

> **Partly built:** [ADR 0069](0069-a-grant-may-deny-listed-operations.md) builds deny rules, and [ADR 0070](0070-a-grant-may-ask-before-the-calls-that-its-rules-name.md) builds the marked operation as an ask rule. The allow list is not built yet.

A grant can list the operations that it allows: an HTTP method and a path pattern. The tool gateway refuses any other call of that grant with 403, and writes the refusal to the audit log. A rule can also mark an operation, and a marked operation waits for an approval ([ADR 0003](0003-phone-approval-for-marked-operations.md)). Rules are built before agents get their own callers.

Some secrets can do everything that you can do in their tool, and their API gives no narrower version: the Todoist token is one. Only a rule in the gateway can make such a secret read-only for an agent. Where the API has scopes, such as a scoped Atlassian API token or a fine-grained GitHub token, the narrow secret does most of the work, and a rule adds limits that scopes cannot express, such as one Jira project.

## Considered Options

- The scopes of each secret at its API are the only limit: no rules to keep, but a broad secret stays broad for every agent.

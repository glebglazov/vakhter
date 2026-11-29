# A call picks one of the caller's granted secrets with a suffix on the gateway token

A grant names one or more secrets of one tool: `newrelic: [prod, nonprod]`. A call picks one with a suffix on its gateway token, `vkt_…#nonprod`. vakhter uses the picked secret when the grant names it, and answers 403 when it does not. A call with no pick gets the secret when the grant names only one, and a 403 that lists the secrets the caller may pick when it names more. A gateway token cannot contain `#`, because its alphabet is base64url, so the split has one meaning. The audit line names the secret that went in.

So one caller with one token can use two keys of one tool, also in one process: Terraform sends `#prod` with one provider and `#nonprod` with the other.

## Considered Options

- A caller for each key: no code, but one person shows as two callers, with two tokens.
- The pick fixed at `token issue`: no suffix, but one token for each combination of keys.
- Route by the account in the request body: no change for the caller, but each API puts the account in a different place, and one query can name two accounts.

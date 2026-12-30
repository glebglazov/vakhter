# One map has the whole rule of each grant

> Changes the form of [ADR 0010](0010-grants-name-a-caller-and-a-secret.md), [ADR 0069](0069-a-grant-may-deny-listed-operations.md) and [ADR 0070](0070-a-grant-may-ask-before-the-calls-that-its-rules-name.md). What a grant, a deny rule and an ask rule do stays the same.

The rules of a caller were in three keys. `grants` named the secrets by tool, and `ask` and `deny` named them again as `tool/secret`. To learn what one secret may do, a person had to read all three and join them. A grant with nothing in `ask` was free, and nothing on its line said so. `ask` also had an old name, `approvals`.

## What is decided

**`grants` is one map from `tool/secret` to the whole rule of that secret.** `ask`, `deny` and `approvals` are gone.

```yaml
grants:
  openai/work: 15m
  ssh/github: free
  github/work:
    default: free
    POST /user/repos: command
    POST /repos/*/*/transfer: deny
```

**`free` is written out.** A secret with no rule is an error, so a line that somebody did not finish gives nothing.

**With an ask rule, `default` is `free`.** A mark on the `default` and a mark on a rule would put two approvals on one grant, and no gateway supports that. The error says so. A `default` with a mark can still have `deny` rules.

**`policy show` prints the same map.** The text that it prints can go into a policy file.

**The old form is read only in a policy that is already approved.** So an upgrade does not stop a gateway. `policy stage` refuses the old form and prints the new `grants` of each caller, ready to paste. When a staged change gives and takes no right, stage says so.

## Consequences

- Each owner changes their caller files and approves once.
- An older vakhter cannot read an approved policy in the new form. Upgrade every gateway before the stage. A gateway that goes back to an older version after the approval does not start.
- The reader of the old form goes away in a later version. A gateway must have an approved policy in the new form before it gets that version.
- When a removal at once adds a deny rule for a call that has an ask rule, the ask rule goes, because one rule has one line. The deny rule came first already, so no call changes.

## Considered Options

- **Keep the three keys and make `policy show` join them.** The files, which the owner edits and approves, stay hard to read.
- **Group the secrets under their tool.** It adds a level, and `ask`, the token reference and the audit log already write `tool/secret`.
- **Let an empty rule mean `free`.** A half-written line would then give the widest access.
- **Let `stage` accept both forms.** Two forms for one idea would stay in the files with no end.

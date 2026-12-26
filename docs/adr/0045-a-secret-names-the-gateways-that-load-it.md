# A secret names the gateways that load it

> Changed by [ADR 0071](0071-with-more-than-one-gateway-each-secret-names-its-gateways.md): a stage refuses a secret with no list when the policy lists more than one gateway.

This changes [ADR 0041](0041-the-gateway-runs-on-linux-with-systemd-and-passkey-proofs-only.md) D4, where each gateway reads the same policy files and so loads the same secrets. After [ADR 0044](0044-the-gateway-holds-the-mfa-seed-and-a-passkey-approval-is-the-human-step.md), a gateway that loads `aws-admin/tds` holds the access key and the MFA seed, and root on that machine can change IAM in the AWS account. Then the least protected gateway decides how safe the account is. `hetzner-workbench` is a public server that runs agents. It does not need that secret.

## What is decided

**A secret can have `gateways`, a list of gateway names.** Only the gateways that the list names load the secret. A secret with no list loads on every gateway, as before. The load refuses an empty list, a name that is not one DNS label in lower case, and a name that is listed twice.

```yaml
aws-admin:
  kind: aws
  secrets:
    tds:
      reference: op://TDS/aws/secret_access_key
      access_key_id: AKIA…
      mfa: {…}
      gateways: [macbook-tds-1]
```

**The gateway name is the tailnet machine name.** It is the first label of `--approve-name`, for example `macbook-tds-1` for `macbook-tds-1.tail7b22fc.ts.net`. A gateway with no approval page has no name, and it loads only the secrets with no list.

**Each gateway runs only its own part of the policy.** At each load of the approved or the staged policy, the gateway drops each secret that is not for it, the grants and the approvals on use that name such a secret, and a tool with no secret left. It never reads, holds, grants or compares a secret for another gateway. A call to such a secret gets the refusal of a call with no grant.

**The gate follows from this.** Adding a gateway to a list gives that gateway a secret, so it is an addition there and waits for a proof there. On a gateway that already loads the secret, the same change gives no right and applies at once. Taking a gateway out of a list is a removal on that gateway.

**`policy show` names the gateways of a secret**, for example `(only on macbook-tds-1)`.

## Considered Options

- A list on the secret source: one line for many secrets, but the owner's AWS key and the agents' AWS keys can come from the same source, and only one of them must stay on the Mac.
- A list on the grant: a grant can be scoped, but the secret is still loaded, so root still has it.
- One policy folder for each machine: chezmoi can render one, but then two files must change for each shared grant, and a signed policy for all gateways cannot cover them with one hash.
- A gateway name from `os.Hostname`: the Mac's host name is not its tailnet name, and the tailnet name is the one that the owner sees in the approval page and the notices.

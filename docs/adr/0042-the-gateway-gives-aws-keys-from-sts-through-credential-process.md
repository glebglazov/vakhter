# The gateway gives AWS keys from STS, through credential_process

This adds details to [ADR 0008](0008-aws-through-credential-process.md), which chose credential_process. A caller holds no `op://` value and no long-lived key. The AWS profile runs `vakhter aws credentials aws/tds`. The helper asks the gateway, and the gateway uses the secret access key that it keeps in memory to get STS keys.

## What is decided

**An aws tool has no host and no header.** A tool has a `kind`: `http` (the default, as before) or `aws`. The gateway never acts on an AWS request, so an aws tool serves no host, adds nothing to the gateway CA, and has no header. A policy that gives either to an aws tool is refused. The grants, the picks and the approval-on-use marks work as for any tool: the grant `aws: tds` and the mark `aws/tds: session`.

**The access key ID is in the policy. The secret access key is the only secret.** AWS sends the access key ID in the clear in every request, so it is not a secret and sits in the policy file next to `role_arn` and `duration`. The `reference` of the secret points to the secret access key. So the policy shows the person who approves which key and which role a change names, and a change of either is an addition ([ADR 0031](0031-chezmoi-stages-the-policy-and-only-additions-wait-for-a-proof.md)). A longer `duration` is also an addition, because a leaked key then works longer. A shorter one is a removal.

**AssumeRole when the secret names a role, GetSessionToken when it does not.** `role_arn` is optional. With it, the gateway calls STS `AssumeRole`, and AWS enforces the role: a secret for agents can name a role with fewer rights than the secret for the owner. CloudTrail shows the role session name, `vakhter-<caller>`, with `-<session>` for an agent session, so each call is traceable to a caller. The role must allow the IAM user to assume it, and that change is in AWS, not in vakhter. Without a role, the gateway calls `GetSessionToken`: the keys have the IAM user's own rights and need no change in AWS, but they call no IAM API without MFA, so a Terraform plan of a stack with `aws_iam_*` resources fails. The owner's key made no IAM API call in the 90 days before this decision (CloudTrail showed only console calls), so the first secret starts with no role. A role is added when IAM work needs it. A secret with no role and a session policy uses `GetFederationToken` ([ADR 0043](0043-a-session-policy-gives-an-agent-only-the-aws-rights-of-its-work.md)). A changed, added or removed `role_arn` is an addition, because the rights of the keys change. The gateway calls the global endpoint `sts.amazonaws.com`, region `us-east-1`, so it serves the `aws` partition only.

**The keys live 1 h by default.** `duration` is optional. It must be from 15 minutes to 12 hours. 1 h is the AssumeRole default, and it is the most that AWS allows when the role is assumed from another role. The SDK runs the helper again before the keys expire, so a short life costs the caller nothing it sees.

**The gateway keeps the keys for each caller, session and secret.** The AWS SDK keeps no keys between processes, and one `make check` starts many. The gateway keeps the keys until 5 minutes before they expire, so most runs make no STS call. The cache key holds the caller, the session, the secret and its policy values, so a change of the role, the duration or the session policy misses the cache. The grant and the approval are checked before the cache is read: keys in the cache never go to a token that has lost its right. An STS error is not kept.

**One call path for a secret.** The check of the token, the grant, the loaded secret and the approval on use is one method that the proxy and the credentials endpoint both call. A second copy of this check could drift.

**SigV4 is written in the repository.** One STS call needs one signed POST request. A POST, not a GET, because a session policy in the query can make the URL longer than STS takes. The AWS SDK is large and `go.mod` stays small, so the gateway has about 60 lines of signing code, tested with the example from the AWS documentation.

**The helper reads the gateway address from a flag.** `vakhter aws credentials` takes `--gateway`, and its default is the proxy address that `install` owns. It gets the token as `vakhter run` does, so an agent session uses the token of its own session. It calls the gateway over plain HTTP on `127.0.0.1`, with no proxy: the S3 calls of the SDK go straight to AWS, and the gateway CA has no AWS host. Its stdout is the JSON and nothing else. A refusal is the gateway's own message on stderr, with exit status 1.

**The endpoint is `GET /credentials/<tool>/<secret>`** on the proxy address, with the gateway token as `Authorization: Bearer`. The answer is the credential_process JSON with `Cache-Control: no-store`. The audit entry has the outcome `keys` and the reason `sts` or `cached`, and never a key.

## Considered Options

- AssumeRole only, with a role required for each secret: one STS call in the code, but no key works until a role exists in AWS, and the owner's work needed no IAM call.
- GetSessionToken only: no change in AWS, but no IAM work and no narrower role for agents ever.
- The long-lived key through credential_process: the shortest code, but each AWS process then holds a key with no end, the same as `op-cache run` gives today.
- `vakhter run` fills `AWS_*` in the environment: it needs no endpoint, but the keys are in the environment of every child process, cannot be renewed after they expire, and do not reach a tool that a hook starts with no wrapper.

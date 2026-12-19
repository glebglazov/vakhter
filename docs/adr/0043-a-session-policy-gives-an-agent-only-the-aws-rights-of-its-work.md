# A session policy gives an agent only the AWS rights of its work

This adds to [ADR 0042](0042-the-gateway-gives-aws-keys-from-sts-through-credential-process.md). With `GetSessionToken`, the STS keys of an agent have all the rights of the IAM user except IAM. The approval on use and the 1-hour life limit the damage in time, but not in scope. A test on 2026-12-04 showed that `make check` in `github_terraform` needs only two S3 statements: read the state objects, and list their prefix.

## What is decided

**A secret of an aws tool can have a session policy, inline in the policy file.** `session_policy` is a list of IAM statements with the IAM key names: `Effect`, `Action` or `NotAction`, `Resource` or `NotResource`, and the optional `Condition` and `Sid`. vakhter adds `Version` and the `Statement` wrapper, and keeps the policy as compact JSON with the keys of each object sorted, so the same YAML always gives the same text. The load refuses an empty list, because a session with no statement has no rights. It refuses an `Effect` other than `Allow` or `Deny`, a statement with no action or no resource, an unknown key such as `Principal`, and JSON longer than the 2,048 characters that STS takes. The policy is on the secret, not on the grant: a secret is one set of rights, the grants stay plain names, and the gate shows each set of rights once. An inline policy keeps the whole policy inside the gate. A managed policy ARN would let a change in AWS change the rights with no gate.

**The role and the session policy choose the STS call.**

| | No session policy | With a session policy |
|---|---|---|
| No role | `GetSessionToken`: the IAM user's rights, no IAM | `GetFederationToken`: the IAM user's rights and the policy, no IAM, no STS except `GetCallerIdentity` |
| A role | `AssumeRole`: the role's rights | `AssumeRole` with `Policy`: the role's rights and the policy |

`GetSessionToken` stays for a secret with neither. It keeps the owner's rights, and `AssumeRole` from those keys still works.

**A caller of kind agent may have a grant to an aws secret only when the secret has a session policy.** [ADR 0058](0058-an-approval-on-use-also-lets-an-agent-have-wide-aws-keys.md) adds a second way: an approval on use. This is also true for a secret with a role, because a role can be an admin role. The load refuses a policy that breaks the rule, so the policy cannot break it. A caller of kind human is not limited: a narrow policy would refuse calls each time the work moves.

**The gate treats each change of the text of a session policy as an addition, except a new one.** A session policy only takes rights away, so a session policy where none was is a removal and applies at once. A removed session policy is an addition. Any other change of its text is an addition too, even one that only removes a statement. vakhter cannot prove that one IAM policy gives fewer rights than another: wildcards, `NotAction` and conditions can give the same right in many ways. A proof that is sometimes not needed costs a tap on the phone. A wrong "removal" costs a silent widening. While a change waits, the meet keeps the old session policy, and takes the new one only when the old secret had none. The diff line shows each statement in a short form, such as `Allow s3:GetObject on arn:aws:s3:::bucket/*`, with a condition as JSON. A changed policy shows the statements that only the new policy has with `+` and those that only the old one has with `-`.

**The name of a federation session has the caller and the start of the session.** `GetFederationToken` takes a name of 2 to 32 characters, and CloudTrail shows it as `federated-user/<name>` on each call of the keys. The name is `vakhter-`, the caller cut to 15 characters, `-`, and the first 8 characters of the session, for example `vakhter-coding-5f1c9a2e`. With no session, it is `vakhter-` and the caller cut to 24 characters. The characters that STS does not take become `-`, as in the role session name. The audit log keeps the full session, so the two join by the prefix and the time. `AssumeRole` keeps its 64-character name.

**The gateway sends the STS call as a POST.** A session policy of 2,048 characters is about three times longer when it is encoded in a URL, so the form goes in the body.

## Considered Options

- A session policy as a JSON file in the policy folder: easy to copy from the AWS console, but the gate must read and compare a second file.
- Managed policy ARNs: the text lives in IAM, but a change in AWS changes the rights with no gate, and making a policy needs IAM rights.
- A session policy on every aws secret: the owner's secret then needs `Action: "*"`, and its keys lose `AssumeRole` and the bucket policies that name the IAM user.
- No rule for agents: an agent grant to a secret with all rights loads, and the owner must remember the rule.
- Compare the statements in the gate: fewer proofs, but a wrong guess lets a wider policy in with no proof.
- A name of the caller and a hash of the session: always the same length, but nobody can read the session from it.

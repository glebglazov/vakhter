# The gateway holds the MFA seed, and a passkey approval is the human step

This adds to [ADR 0042](0042-the-gateway-gives-aws-keys-from-sts-through-credential-process.md). `GetSessionToken` keys call no IAM API unless the call has `SerialNumber` and `TokenCode`. The owner's work in `github_terraform` has `aws_iam_*` resources, so the owner needs keys that may call IAM, and always through vakhter. The owner's MFA device is a virtual one, `arn:aws:iam::412041701469:mfa/1Password`, and its TOTP seed is in 1Password.

## What is decided

**An aws secret can name an MFA device, and the gateway makes the code.** `mfa` has `serial`, the ARN of the device, and `reference`, where its TOTP seed is. The seed is a secret of the gateway: it loads from the source of the secret, with the same `vakhter secrets load`, the same handoff and the same refresh, and it stays only in memory. In the vault it is a second value of the secret, named `<tool>/<secret>/mfa`. When the gateway calls STS, it makes the 6-digit code of the current 30-second step (RFC 6238, HMAC-SHA1) and sends it with the serial.

**A typed code adds no safety here.** The access key in the gateway already has all the IAM rights of the user, with no MFA: an attacker who reads the gateway's memory can call IAM with it directly. The code only proves that a person was there when the keys were made. The passkey approval on the phone proves the same thing, and it is already in the path. So the seed stays with the access key, and no person types a code.

**A grant to a secret with `mfa` must have an approval on use.** Any mark other than none, for example `aws-admin/tds: 15m`. The load refuses a policy that breaks the rule, so keys that may call IAM never go out with no tap on the phone. The approval page does not change.

**`mfa` is only for `GetSessionToken`.** The load refuses it on a secret with a `role_arn` or a `session_policy`. Since [ADR 0058](0058-an-approval-on-use-also-lets-an-agent-have-wide-aws-keys.md), a caller of kind agent may have a grant to a secret with `mfa`, because that grant always has an approval on use.

**The seed is a 1Password one-time password field.** The gateway takes the `otpauth://totp/...?secret=...` URI that 1Password gives, or the bare base32 secret. A URI with another algorithm, number of digits or period is refused, because AWS takes only SHA1, 6 and 30. A seed that gives no code does not load, and the line names the seed's reference and the reason, never the value.

**Each code goes to STS once.** AWS refuses a code that it saw already. The gateway keeps, for each device, the last step whose code it sent. A call in a step that was used waits for the next step while its request lasts (the helper waits 60 seconds). If the request ends first, the call fails with a message that says to try again. The keys stay in the cache as before, so most runs make no STS call.

**The gate treats a new device as an addition.** A new `mfa`, another serial and another seed reference are additions, because the keys then may call IAM. A removed `mfa` is a removal. While a change waits, the meet has no device when the old secret had none, and keeps the old one when both differ.

**No code and no seed is in a log.** The audit reason says `sts with MFA` or `cached with MFA`. The diff, `policy show` and the errors name the serial and the reference, which are pointers.

## Considered Options

- The owner types the code on the approval page: a second step on each use, and it adds nothing that the access key in the gateway does not already allow.
- A role with IAM rights, assumed with `AssumeRole`: needs a change in AWS and a role that trusts the user, and the user's key can still call IAM with no MFA.
- No IAM through vakhter: the owner then keeps a long-lived key outside the gateway for IAM work.

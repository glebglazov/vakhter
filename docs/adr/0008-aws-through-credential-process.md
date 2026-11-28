# AWS gets short-lived keys through credential_process

AWS signs each request on the client, so the tool gateway cannot only change a header. It keeps the long-lived key, calls STS AssumeRole, and gives the AWS CLI, the SDKs and Terraform keys that expire after about one hour, through credential_process. An agent gets a role with fewer rights, and AWS enforces that role. Short-lived keys are in each AWS process, but they expire.

## Considered Options

- Sign each request again in the tool gateway: no key in any process, but presigned URLs fail, and chunked uploads need each chunk signed again.
- Leave AWS out: agents get no AWS access, and the long-lived key stays on disk.

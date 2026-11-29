# A Basic header carries the gateway token as its password

git and Bundler send a `user:token` pair as `Authorization: Basic <base64>`, not a token as the last word. vakhter reads the header shape from each call, not from the tool. When the header is `Basic` and one base64 word, vakhter decodes it and takes the password as the gateway token. When the password is empty, it takes the user. It puts the secret in that place, keeps the other part, and encodes the pair again. Any other header keeps the rule of today: the gateway token is the last word. So one tool, such as github, serves `gh` with `token vkt_…` and Bundler with Basic on the same hosts.

A URL cannot hold `#`, so in a Basic pair the pick may come as `%23`, its escape. A gateway token is base64url and has no `%`, so the split has one meaning. The token reference `vakhter://<user>@<tool>#<secret>` gives `<user>:<gateway token>%23<secret>`, the value that `BUNDLE_RUBYGEMS__PKG__GITHUB__COM` and a git URL take.

Bundler reaches the proxy only through `http_proxy`, because Ruby's net-http-persistent reads that one variable for HTTP and HTTPS. So `vakhter run` sets `http_proxy` and `HTTP_PROXY` too, and vakhter sends a plain HTTP call to a host of no tool upstream as it is. A plain HTTP call to a tool host gets 403, so a secret never goes over plain HTTP.

vakhter scrubs the answer of the secret and of the base64 pair that holds it. A 401 from vakhter carries `WWW-Authenticate: Basic`, because git sends its credentials only after a Basic challenge.

## Considered Options

- A `scheme: basic` field on each tool: the shape is written in the policy, but GitHub takes both shapes on the same hosts, so the github tool would need two entries for one secret.
- A reference that keeps `#` in the pair: one sign for the pick, but Bundler and git refuse a URL with `#` in its user part.

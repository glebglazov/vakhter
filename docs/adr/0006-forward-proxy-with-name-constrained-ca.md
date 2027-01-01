# CLIs reach the tool gateway as a forward proxy that opens their TLS

> **Changed by [ADR 0102](0102-an-iphone-or-ipad-signs-the-ca-of-each-gateway.md):** a Mac trusts the root of an iPhone or iPad, which signs the CA of each gateway.

gh, td and the New Relic CLI cannot take another API address. So they reach the tool gateway through HTTPS_PROXY, and the tool gateway opens their TLS with a certificate from the gateway CA. It then puts the secret in place of the gateway token. A tool that takes a base URL can use that instead. The gateway CA has a name constraint, so a leaked CA key cannot fake a host that is not the host of a tool.

## Consequences

- You trust the gateway CA one time in the login keychain. Node tools also need NODE_EXTRA_CA_CERTS.
- When a tool gets a new host, the gateway CA must change, because the name constraint is fixed when the CA is made.
- In srt, srt's own proxy must send traffic on to the tool gateway. Until that works, agents use MCP tools.

## Considered Options

- Base URL only: no CA, but none of the three CLIs can use the tool gateway.
- A command broker that runs the CLI as the gateway user: works for any CLI, but the CLI runs away from your repository and holds the secret again.

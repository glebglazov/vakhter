# A tool may name the address the gateway connects to

The public name of a tool is sometimes the wrong address for an API call. Redash at `redash.tripledotapi.com` is reachable only through an AWS Verified Access TCP endpoint, which has another host name. The certificate and the HTTP `Host` must still be those of `redash.tripledotapi.com`. A client that uses `curl --connect-to` does this, but the client then sends its connection to the gateway as a CONNECT to the endpoint name, and the gateway no longer sees a tool host.

## What is decided

**An http tool may have `connect: HOST` or `connect: HOST:PORT`.** The port is 443 when it is not given. It is the **connect address** of the tool. The policy reader parses it once, at stage time, into a typed value on the tool. It refuses an empty host, a scheme, a path, a user, a space and a port outside 1 to 65535. A tool of kind `aws` or `ssh` has no host, so `connect:` on it is an error.

**The gateway dials the connect address for each connection to a host of the tool.** The default upstream transport has one `DialContext`. It looks up the host of the connection in the running policy. When the tool has a connect address, it opens the connection to that address. This covers the call of a caller, and also an exchange or an adapter request to a host of the tool, because they all use the one transport. TLS does not change: the server name and the certificate check stay on the host of the request, and the `Host` header stays as it was. A host of no tool, and so a tunnel, is not changed. The dial reads the running policy, so a change takes effect for each new connection.

**Any change of `connect:` waits for a proof.** Adding, changing or removing it changes where the secret of the tool goes, and vakhter cannot tell that the new address is safer. So the diff lists each change as an addition (`~tool NAME: connect OLD -> NEW`, with `none` for no address), and a new tool with a connect address lists it too. The meet of the running and the staged policy keeps the running address. The hash of the policy files covers the text of the files, so it covers `connect:` with no change.

**`vakhter policy show` names it.** The `hosts:` line of the tool ends with `via HOST:PORT`, and so does the line of `--as`.

## Consequences

- The owner of the connect address sees the secret of the tool, as the owner of the host does. Its TLS stays checked for the real name, so a host that cannot show a valid certificate for the tool host gets no call.
- The `Host` header keeps the authority of the CONNECT of the caller, with its port, as before this decision.

## Considered Options

- A client-side `curl --connect-to`: the gateway cannot see the real host, and the request leaves the tool's rules.
- A separate host name for the endpoint in `hosts:`: the caller would use the endpoint name, the certificate check would be for that name, and the `Host` would be wrong.
- A connect address that applies only to the caller's call: an exchange to a host of the same tool would then fail to reach the host, so it applies to every connection to a host of the tool.
- A change of the connect address that applies at once: it would let a staged policy move a secret with no proof.

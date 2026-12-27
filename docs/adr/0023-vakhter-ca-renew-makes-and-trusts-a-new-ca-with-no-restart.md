# vakhter ca renew makes and trusts a new gateway CA, and serve uses it with no restart

> **Changed by [ADR 0080](0080-a-new-gateway-ca-waits-beside-the-old-one.md):** a CA for new hosts waits beside the old one until `vakhter ca trust`.

A new host in the policy needs a new gateway CA, because the name constraints of a CA cannot change. `vakhter ca renew` does every step of that change: it moves the old CA to `old-ca/<SHA-1>/` in the home, makes a new CA for the hosts of the policy, trusts it in the login keychain, and removes the old one from the keychain. A running `serve` sees the new `ca.pem` and uses it from its next reload, together with the policy that needed it. So adding a host takes one command and no restart.

No restart is for the gateway only. A program that `vakhter run` started read the CA file when it started, and Node keeps it in memory, so it trusts only the old CA and its calls through the gateway fail TLS. The command says to restart those programs, such as each `claude-personal` session.

The person runs the command, not `serve`. macOS asks for a password or Touch ID before it trusts a root, and a gateway that runs in the background cannot ask. When the old CA cannot be removed from the keychain, the command prints the `security delete-certificate` line to run.

## Considered Options

- `serve --new-ca`: no new command, but a restart for each new host, and the gateway would ask for keychain access at start.
- A CA with no name constraints: no renew at all, but a trusted root that can sign for any host.

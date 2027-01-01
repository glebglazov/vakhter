# One gateway sends another its owner secrets after one proof

> **Changed by [ADR 0090](0090-the-source-can-start-a-relay-and-the-asker-checks-the-approval-itself.md):** the source can start the ask, a new ask replaces the request that waits, and a loaded secret changes only with an approval of the vakhter app.
>
> **Changed by [ADR 0104](0104-any-lead-gateway-sends-secrets-and-the-receiver-checks-your-signature.md):** with lead gateways, several gateways can send.

This follows [ADR 0045](0045-a-secret-names-the-gateways-that-load-it.md). `hetzner-workbench` uses owner secrets, for example the owner's GitHub token for agents. Before this decision, the owner had to sign in to 1Password on Hetzner after each restart, over SSH and with the account password. The Mac already has the 1Password app and Touch ID. One tap on the phone must be enough.

## What is decided

**The policy lists each gateway with its gateway key.** A `gateways:` block names each gateway, the public half of its gateway key, and the optional `secrets_from` and `owner_load`:

```yaml
gateways:
  macbook-tds-1: {key: "ed25519:…"}
  hetzner-workbench: {key: "ed25519:…", secrets_from: macbook-tds-1}
```

The load refuses a `secrets_from` that is not listed, that names the gateway itself, or that names a gateway with its own `secrets_from`. A change of a key or of `secrets_from` is an addition, so it waits for a proof.

**The sending gateway holds the owner secrets of the gateways that it sends to.** It loads them with its own owner secrets, from its own 1Password session, but it never serves them. A call to such a secret on the Mac gets the refusal of a call with no grant.

**The receiving gateway asks.** When it has owner secrets that are not loaded, it sends a signed ask to `POST /relay/ask` on the approval page of the sending gateway. It asks again after 30 seconds, and then after double the wait each time, up to 10 minutes. The sending gateway keeps one ask for each gateway for 1 hour and shows a notice. One proof on its page sends all the owner secrets of the asker, signed, to `POST /relay/values` on the asker's approval page.

**Each message is signed and fresh.** A message has a kind, a nonce, the time and the names of the two gateways. A gateway takes it only when the signature matches the key of the sender in its own policy and the time is within 5 minutes. A send must carry the nonce of an open ask of the receiving gateway, and that nonce closes at its first use, so an old send does not work again. An ask that comes again only opens the same notice again. Both paths are only on the tailnet, and a refusal gives 403 with no reason.

**The receiving gateway takes only what its policy grants.** It takes a value only for a secret of an owner source that it grants, with the same source and reference. A relay replaces the values it holds, so a rotated secret comes through with no restart.

**An owner load on the receiving gateway is allowed by default.** If the Mac is off, the owner can still run `vakhter secrets load` on Hetzner. `owner_load: refused` turns this off: then the gateway refuses owner values in `secrets load` and `policy approve`, and doctor does not check its op accounts.

**A load that signs in with the account password signs out at its end.** `vakhter secrets load` runs `op signout` for each session that it opened, so the session does not live on after the load.

## Considered Options

- The receiving gateway reads 1Password itself with a service account: it then keeps a secret zero for the owner's Private vault on a public server.
- The Mac pushes at each load, with no ask: the Mac cannot tell when Hetzner restarted, so the secrets stay away until the owner thinks of it.
- A shared secret between the gateways in place of keys: it must be put on both machines and kept in sync, and it cannot tell which gateway signed.
- Only the owner secrets that the asker names: a broken or changed asker could ask for more, so the sending gateway sends what the policy grants the asker and nothing else.

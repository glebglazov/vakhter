# The relay seals the values to a key that each ask makes

This changes [ADR 0046](0046-one-gateway-sends-another-its-owner-secrets-after-one-proof.md). Before this decision, a relay send carried the owner secrets as plain JSON in a signed message. TLS to the tailnet name of the receiving gateway, inside WireGuard, was the only encryption. Anything that ends that TLS connection could read the values: a proxy such as `tailscale serve` in front of the page, a TLS check that is wrong, or a log of request bodies.

## What is decided

**Each ask makes a new ask key.** The receiving gateway makes an X25519 key pair for each ask and puts the public half in the signed ask. The private half stays only in memory, with the nonce of that ask. It goes when the ask closes: at the send that answers it, when its hour ends, or at a restart. The ask is signed with the gateway key, so the sending gateway knows that the public half comes from the asker. The policy does not list the ask key.

**The sending gateway seals the values to the ask key.** It seals the JSON of the values as an anonymous sealed box of NaCl (`golang.org/x/crypto/nacl/box`): X25519 with a key pair made for that one box, and XSalsa20-Poly1305. It then signs the message with the sealed values in it, as before. A new ask from the same gateway moves the waiting send to the new nonce and the new ask key.

**Sealing is not optional.** The sending gateway refuses an ask with no ask key. The receiving gateway refuses a send that the private half of its open ask does not open, also a send with no sealed values. The message kinds change to `vakhter/relay-ask/2` and `vakhter/relay-values/2`, so a gateway of the old version refuses the new messages, and the new version refuses the old ones. Both gateways update together.

## Considered Options

- One fixed encryption key for each gateway, made at setup and listed in the `gateways:` block: the sending gateway could seal with no ask, for example to push a rotated secret at once. But every send answers an ask, the private half must live on disk, a key change waits for a proof, and a leak of that one file opens every send that someone recorded in the past. A key for each ask gives forward secrecy and needs no state.
- An encryption key derived from the Ed25519 gateway key: one key for both signatures and encryption is a known bad practice, and a separate key costs nothing.
- HPKE (RFC 9180): the standard choice, but the Go version of this module has no HPKE in the standard library. The sealed box of `x/crypto` does the same job here, from a module that vakhter already uses.
- TLS only, as before: the values are then readable wherever TLS ends, which is not always the receiving gateway.
- An HTTP path that shows the public keys of each gateway: per-ask keys come in the ask and need no lookup. For the gateway key, trust must come from the policy that the owner approved, not from a fetch at run time.

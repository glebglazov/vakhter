# Only an approver device reads the pages of what waits

This narrows [ADR 0032](0032-a-passkey-on-the-phone-is-the-proof-on-every-machine.md) and follows [ADR 0046](0046-one-gateway-sends-another-its-owner-secrets-after-one-proof.md) and [ADR 0049](0049-one-gateway-is-the-notice-hub-and-each-gateway-keeps-its-own-page.md). The tailnet keeps `hetzner-workbench` isolated: it may start no connection to the owner's devices. But the relay and the notice hub need it to post to the approval page of `macbook-tds-1`. So the tailnet policy now lets the tag of the server reach TCP 7843 of the owner's devices, and nothing else. Before this decision, the list of operations (`GET /`) and the text of each operation (`GET /op/<nonce>`) answered any address of the tailnet. Thus any process on the server could read what waits on the Mac.

## What is decided

**The list and the text of an operation answer only an approver device.** Another address gets 403 with no detail, as a proof from it does. The phone and the iPad are approver devices, so a tap on a notice opens the page as before.

**The other paths stay as they are.** A relay path takes only a message that is signed with the gateway key of a gateway of the policy. An enrollment and a device add take a signature from any address of the tailnet, because the device is not an approver device yet, and the person at the CLI confirms its IP. The static files (scripts, style, icons, manifest) have no data.

## Considered Options

- The receiving gateway keeps one connection open from the sending gateway, so that the tailnet needs no rule from the server: it carries the same signed messages, so it gives the server no less, and it adds a second path for asks and notices with its own reconnects and timeouts.
- A tailnet rule only for the Mac: the admin console did not take a single owner device as the destination. The pages of each gateway now check the address, so the wider rule gives the server nothing more to read.
- Keep the pages open to the tailnet: the text of an operation holds no secret, but it tells the server what the owner does on the Mac, and when.

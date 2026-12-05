# One gateway is the notice hub, and each gateway keeps its own page

This changes [ADR 0034](0034-the-approval-page-sends-a-web-push-notice-to-the-phone.md) and follows [ADR 0046](0046-one-gateway-sends-another-its-owner-secrets-after-one-proof.md) and [ADR 0047](0047-one-passkey-address-for-all-gateways-of-the-tailnet.md). Before this decision, each gateway sent its notices to the phones that subscribed on its own page. With two gateways, the owner kept two Home Screen apps and turned on notices in each. We want one notice and one Home Screen app for all gateways. We do not want an approval server: with it, the approval of a Mac operation needs Hetzner, and root on Hetzner can show false text.

## What is decided

**The policy names the notice hub.** `notices_to` in the `gateways:` block names the gateway that sends the notices of this gateway:

```yaml
gateways:
  macbook-tds-1: {key: "ed25519:…", notices_to: hetzner-workbench}
  hetzner-workbench: {key: "ed25519:…", secrets_from: macbook-tds-1}
```

The load refuses a `notices_to` that is not listed, that names the gateway itself, or that names a gateway with its own `notices_to`. Thus a notice goes through one other gateway at most. A hub needs no entry of its own other than its key. The hub always sends its own notices.

**A new or changed hub is an addition.** The hub gets the first line of the text of each operation of the gateway, and it gets the right to show that line on the owner's phone. Thus `notices_to` gives the hub something that it did not have, and the change waits for a proof. A `notices_to` that the change removes is a removal: the gateway then sends its own notices again, and the hub gets less. Until the approval, the meet keeps the old value, as it does for `secrets_from`.

**The gateway sends the notice to the hub, and the hub sends it to its phones.** The gateway signs a message with its gateway key and posts it to `POST /relay/notice` on the approval page of the hub. The message has the same form and checks as a relay message: a kind, the two gateway names, a nonce and the time. The notice in it has only the nonce of the operation, the title, the first line of the text (160 bytes at most) and the time to live. It has no other line of the text, no secret, no gateway token and no link. The hub makes the link itself, from the name of the sender: `https://<sender>.<tailnet>:<port>/op/<nonce>`. Thus a sender cannot point the phone at another page. The hub adds the sender's name to the title, so the owner sees which gateway asks. The close of a notice goes the same way as the notice.

**The hub refuses what it cannot trust.** The hub takes a notice only when the sender is in its policy, the signature matches the key of the sender, the policy names the hub in the `notices_to` of the sender, the time is within 5 minutes, and the hub did not see the nonce of the message before. The hub keeps each nonce until the time of its message is too old. A refusal gives 403 with no reason, and the audit log and the log of the hub tell why. A hub with no phone that gets notices also refuses, so that the sender sends its own notice.

**A tap opens the page of the gateway that asks.** That page shows its own text, sees the IP of the phone, and checks the passkey signature, as before. The passkey address is shared (ADR 0047), so the same passkey signs on that page. The hub does not see the proof and cannot make one. Each gateway keeps its own approver devices (ADR 0048), so a device add runs on each gateway.

**When the hub does not answer in 3 seconds, the gateway sends its own notice.** An approval on use holds a call for 30 seconds. A POST over the tailnet takes much less than one second, also through a relay server. Thus a hub that takes 3 seconds is down or stuck, and the gateway's own notice still leaves the owner 27 seconds. The owner gets that notice only on a phone that subscribed on the gateway's own page. Thus no approval of a Mac operation needs Hetzner: when Hetzner is down, the Mac works as before this decision.

**Status and doctor show the hub.** `vakhter status` shows the hub, and whether the hub took the last notice. On the hub, it shows the gateways that send their notices to it. `vakhter doctor` gives a warning when the hub did not take the last notice, and a failure on the hub when no phone gets its notices.

## What the owner must do one time

1. Add `notices_to: hetzner-workbench` to the entry of `macbook-tds-1`, stage the policy on both gateways, and approve it on each.
2. On the phone, open the page of `hetzner-workbench`, add it to the Home Screen, open it from there, and turn on notices.
3. Keep the subscription on the page of the Mac. It gets the notices of the Mac when Hetzner is down.

## Must be tried on iOS

A tap on a notice of the Home Screen app of the hub opens a page of another address. The service worker opens it in a new window. We did not try this on iOS. Make sure that iOS opens the page, and that 1Password offers the passkey on that page. If 1Password does not offer it there, remove `notices_to`. The gateway then sends its own notices again.

## Considered Options

- An approval server on Hetzner: one page and one approver list, but the approval of a Mac operation needs Hetzner, and root on Hetzner can show false text.
- Each gateway sends its notices to the phones of all gateways, with the push subscriptions copied between them: the subscriptions are then on each gateway, and each gateway needs the private VAPID key of the gateway where the phone subscribed.
- The sender gives the link: a broken sender could then point the phone at a page of another machine. The hub makes the link from the name of the sender, so it is always the sender's own page.
- Send the full text to the hub: the hub then knows more about each operation than the phone shows, and it does not need that.
- A longer wait for the hub, such as 10 seconds: a stuck hub then takes a third of the time of an approval on use before the gateway sends its own notice.

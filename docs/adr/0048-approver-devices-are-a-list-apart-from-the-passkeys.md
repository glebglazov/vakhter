# Approver devices are a list apart from the passkeys

This follows [ADR 0047](0047-one-passkey-address-for-all-gateways-of-the-tailnet.md). It replaces [ADR 0035](0035-the-phone-that-enrolls-a-passkey-is-the-only-address-that-may-approve.md), and it narrows D1 of [ADR 0041](0041-the-gateway-runs-on-linux-with-systemd-and-passkey-proofs-only.md). Before this decision, each passkey kept the tailnet IP that registered it, and the approval page took a proof only from that IP. A passkey in 1Password is on the phone, the iPad and the Mac at the same time. With one IP for each passkey, only one of these devices could approve, and an imported passkey carried the IP of the gateway that exported it.

## What is decided

**The gateway keeps its approver devices in a separate list.** `state/approvers.json` holds a name, a tailnet IP and a date for each approver device. The approval page takes a proof, and a subscription to notices, only from the IP of an approver device. Any passkey of the gateway can sign from any approver device. A passkey no longer keeps an IP.

**A new device signs a link, and the person confirms its IP.** `vakhter proof device add --name ipad` shows a link to `/device/<id>` on the approval page. The device opens the link and signs its challenge with a passkey that the gateway knows. The CLI then shows the IP that signed and asks the person to confirm it, as enroll does. Only after a yes does the device become an approver device. The page refuses an IP that is an approver device already.

**A device add adds rights.** It needs a proof from an existing approver device or Touch ID. While no passkey can approve, root can add a device with no proof. A device add needs at least one passkey that can sign here.

**A device remove needs a proof.** `vakhter proof device remove NAME` takes the right to approve away from an IP, so the holder of a passkey must agree. `vakhter proof device list` shows the devices and needs no proof.

**Enroll still records the enrolling device.** The device that registers a new passkey becomes an approver device after the person confirms its IP, unless its IP is one already. `proof reset` removes the passkeys and the approver devices. An import adds passkeys and no approver device.

**The update moves the old IPs into the list once.** At start, while `approvers.json` is missing, the gateway makes each IP of the keys file an approver device named after its key. A key with no IP could not approve before. Now any key can approve, so the migration removes such a key, and the audit log names it. Each step can run again after a stop.

## Considered Options

- Keep one IP for each passkey: a passkey in 1Password signs from several devices, and only one of them could approve.
- Take a proof from any IP of the tailnet: a stolen tailnet device with access to the page could then try to approve.
- Make the import also add the IP that the other gateway knows: the IP of a device can differ between tailnets, and the person did not confirm it on this gateway.
- Keep the migrated keys that had no IP: with the new rule they could approve at once, which is more than they could do before the update.

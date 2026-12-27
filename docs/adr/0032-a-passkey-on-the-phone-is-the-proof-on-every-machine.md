# A passkey on the phone is the proof on every machine

> **Changed by [ADR 0078](0078-the-apps-sign-the-policy-and-its-files-travel-with-the-signature.md):** an app on the roster approves too, and only an app approves a policy for every gateway.

The tool gateway serves an approval page on the tailnet, at an HTTPS `*.ts.net` name with a `tailscale cert`. For a proof, the CLI prints a link and the phone gets a notice. The page shows the gateway's own text of the operation. A passkey on the phone signs the gateway's one-time challenge after Face ID. The gateway accepts the signature only when the `rpIdHash`, the `origin` and the challenge are its own, so a fake page cannot get a signature that it accepts. This is the proof for policy changes ([ADR 0031](0031-chezmoi-stages-the-policy-and-only-additions-wait-for-a-proof.md)), elevation ([ADR 0027](0027-vakhter-elevate-gives-broad-grants-for-15-minutes.md)) and marked operations ([ADR 0003](0003-phone-approval-for-marked-operations.md)).

The same page works at the desk, on the Mac over SSH, and on a Linux machine with no Touch ID, such as hetzner-workbench. A remote tool gateway for agent systems with their own identities ([ADR 0012](0012-local-and-remote-tool-gateways.md)) sends its approvals to the same phone. An agent cannot drive the phone.

The sudo password is a proof only on a machine where no agent runs as your user. Where an agent shares your user, it can put a fake `sudo` in your shell files, or read the password from a terminal that it controls, and the gateway then sees a correct root peer. This narrows [ADR 0025](0025-each-installation-names-the-proofs-it-accepts.md). The Mac prompt program of [ADR 0028](0028-a-root-owned-prompt-program-shows-the-gateways-text.md) is built now, as a second proof that is asked at the same time ([ADR 0040](0040-the-mac-prompt-program-gives-a-touch-id-proof-asked-with-the-phone-passkey.md)).

The phone must be on the tailnet, and the notice needs a channel on the tailnet. Both are not set up yet.

## Considered Options

- Touch ID through the Mac prompt program, and the sudo password elsewhere: a fast proof at the desk, but the weak sudo proof on every remote machine, and a Swift build and a code hash to update after each build.
- Both the phone and the Mac prompt program now: two proofs to build and keep for a few seconds saved at the desk.

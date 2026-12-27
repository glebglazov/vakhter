# The gateway runs on Linux with systemd and passkey proofs only

> **Changed by [ADR 0082](0082-the-touch-id-program-goes-away.md):** the prompt program is gone on the Mac too, and `touch_id` in a policy is a warning on every system.

This extends [ADR 0032](0032-a-passkey-on-the-phone-is-the-proof-on-every-machine.md) and [ADR 0040](0040-the-mac-prompt-program-gives-a-touch-id-proof-asked-with-the-phone-passkey.md). The first target is `hetzner-workbench`, Ubuntu 24.04 with systemd. `vakhter setup`, `vakhter doctor` and `vakhter serve` are the same commands on the Mac and on Linux. The control protocol, the proxy on `127.0.0.1:7841`, the approval page, `tailscale cert`, Web Push, the vault handoff and the start notice do not change.

## D1. No Touch ID on Linux. Safari on the Mac is one more passkey device.

A Linux machine has no fingerprint sensor and no Secure Enclave. The gateway trusts the Mac prompt program only because it reads the code hash of the program from the peer of a local socket (ADR 0040). A gateway on another machine cannot make that check, so the Mac prompt program does not serve a remote gateway. It would not tell the real program from another program that shows other text.

The owner still gets Touch ID at the desk. Safari on the Mac opens the approval page of the Linux gateway, enrolls its own passkey with `vakhter proof enroll --name mac`, and asks for Touch ID when the gateway asks for a proof. For the gateway it is the same proof as a passkey from the iPhone. The approval page takes a proof only from the tailnet address that the approver enrolled from, so a passkey that syncs from the iPhone does not make the Mac an approver: the Mac must enroll from its own address. This needs no change in the proof code.

## D2. One `setup` and one `doctor`. The service manager is a part of its own.

`install.System` keeps the user part and the part that reads the system. The service manager is a second interface, `Services`, with `ServiceLoaded`, `LoadService` and `UnloadService`. It has two implementations: `Launchd`, which is the code that `MacOS` used, and `Systemd`. The prompt program part (`PromptAgents`, the prompt binary and plist, the code hash) is macOS only, and `Layout` has no prompt paths on Linux.

A policy whose gateway `proofs` lists `touch_id` is refused at `policy stage` on a gateway that has no prompt program, with the reason. The other choice was to ignore `touch_id` there. That would make two machines with the same policy file differ without a word, so it was refused. A policy for Linux lists `passkey` only. `doctor` leaves out the prompt check where there is no prompt program, and it checks the service manager's job for the daemon and for the renewal.

A separate setup for Linux was refused: a fix on one system would not reach the other.

## D3. The system user is `_vakhter` on Linux too.

`useradd --system` makes it, with no home folder and the shell `/usr/sbin/nologin`. Ubuntu already has such names (`_apt`). One name stays the same in the code, the docs, the output of `doctor` and the audit log. The number comes from the top of the Linux system range (999) downward, and the user and the group get the same number, as on the Mac.

## D4. The same policy files. The owner's folder follows the system.

The owner's policy folder and token files are in `~/.config/vakhter` on Linux, and in `~/Library/Application Support/vakhter` on the Mac. One function, `install.OwnerDataDir`, owns this, for the owner's own process and for root under sudo. Owner sources keep `read_by: owner`. `op` on Linux has no app, so the password sign-in of `secrets load` applies.

## Where things are on Linux

| Part | Place |
|---|---|
| Binary | `/usr/local/libexec/vakhter/vakhter`, root, 0755 |
| State | `/var/lib/vakhter/state`, `_vakhter`, 0700 |
| Public | `/var/lib/vakhter/public`, `_vakhter`, 0755 |
| Daemon | `/etc/systemd/system/vakhter.service`, run as `_vakhter` |
| Renewal | `vakhter-cert.service` (root, once) and `vakhter-cert.timer` (04:17 each day, `Persistent=true`) |
| Control socket | `/run/vakhter/vakhter.sock`, 0666 as on the Mac |
| Log | the journal: `journalctl -u vakhter.service` |

The socket folder is made by the unit (`RuntimeDirectory=vakhter`), and not by `setup`. `/run` is empty after each boot, so a folder that `setup` made once would be gone when the daemon starts, and the daemon runs as `_vakhter` and cannot make a folder in `/run`. systemd makes the folder at each start, with the right owner, and removes it at each stop. For this reason `doctor` does not check the socket folder on Linux. It checks that the socket answers.

The peer check uses `SO_PEERCRED` for the user and the process id, and `/proc/<pid>/comm` for the name of the process. A system that is neither macOS nor Linux compiles, and `serve` there answers nobody.

## The CA is trusted through the bundle

Go on macOS trusts only the keychain. Go on Linux reads `SSL_CERT_FILE`, and `vakhter run` already sets it to a bundle of the public roots and the gateway CA. So `setup` and `vakhter ca renew` have no trust step on Linux, and `doctor` checks that the CA file is a certificate and that the public roots are found.

## D5. The owner builds on the machine and runs `sudo ./vakhter setup`.

The owner builds from the clone (`go build ./cmd/vakhter`) and runs `sudo ./vakhter setup`. `setup` copies its own binary to the installed path (`Options.SelfBinary`), as on the Mac. There is no package and no release build.

## Limits

- There is no Touch ID on a Linux gateway. The proofs are passkeys: the iPhone, the iPad and Safari on the Mac. Away from the desk the phone is the only one that answers.
- A reboot loses the owner secrets. The gateway keeps secrets in memory only, and the vault handoff carries them only across `sudo vakhter setup` and `doctor --fix`, because root moves them. After a reboot systemd starts the gateway with no secrets, it tells the phone that some are not loaded, and the owner runs `vakhter secrets load` over SSH. That load needs one proof.
- `op` has no app on the machine, so each load asks for the 1Password password. The work account must be added with `op account add`.
- The gateway can start before Tailscale has an address. The approval page tries again until the address and the certificate exist, as on the Mac. The unit starts after `tailscaled.service`.
- The Linux code is tested against fakes, and against the real user database through `getent`. `useradd`, `systemctl` and `tailscale cert` run for the first time when the owner runs `setup`.

## Considered Options

- The Mac prompt program serves gateways on other machines: refused in D1.
- No proof at the Mac for a Linux gateway: it works, but each proof at the desk then needs the phone.
- A smaller policy for the Linux machine: it makes a grant that is added on the Mac missing there.
- A service account for the Linux gateway (`read_by: gateway`), so that a reboot loads the secrets alone: it needs the secrets in a vault that a service account can read, which the owner did not choose.
- A socket folder under `/var/lib/vakhter` that `setup` makes: it survives a reboot, but the socket would then be in the state area, and the folder would need its own repair step. `RuntimeDirectory` is the systemd way.

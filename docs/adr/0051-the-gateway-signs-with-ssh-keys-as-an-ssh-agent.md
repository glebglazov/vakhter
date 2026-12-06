# The gateway signs with SSH keys as an SSH agent

Before this decision, each SSH key for git and for logins was a file in `~/.ssh` or a key in the 1Password agent. An agent that ran as the owner could sign with every key, for any host and for any data. The keys must stay in the tool gateway, as the API secrets do. Each caller signs only with its own keys, only for what each key is for, and each signature gets one audit line.

## What is decided

**An SSH tool holds private keys and has no hosts and no header.** A tool of `kind: ssh` has secrets whose `reference` points to an OpenSSH or PKCS #8 private key (ed25519, RSA or ECDSA) with no passphrase. Each secret also names its `public_key` as an `authorized_keys` line. The load parses each key and checks it against its public key. A key that does not parse or does not match fails the load of that secret only, and the error shows the two fingerprints and no key material. `policy show` prints the fingerprint and the public key of each secret.

```yaml
tools:
  ssh:
    kind: ssh
    secrets:
      github:
        reference: op://Private/github-ssh/private_key
        public_key: ssh-ed25519 AAAA…
        hosts:
          github.com: ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"]
      signing:
        reference: op://Private/git-signing/private_key
        public_key: ssh-ed25519 AAAA…
        namespaces: [git]
callers:
  gleb: {kind: human, grants: {ssh: [github, signing]}}
```

The public key is in the policy, as the `access_key_id` of an AWS tool is. The owner can then read and approve which key a caller gets, and a change of the key is an addition that waits for a proof.

**The limits are on the secret, not on the grant.** `hosts` and `namespaces` are fields of the secret. A caller that must have other limits gets another secret with the same reference, as ADR 0042 does for AWS keys with other rights. With no limits, the key signs any login and any sshsig signature. With limits, it signs only what they name. More uses is an addition and fewer uses is a removal, so the first limit on a key is a removal, and the removal of the last limit is an addition.

**A host is a name and the list of its host keys.** The name, for example `github.com`, is a label for the owner, the audit log and the phone. The host keys decide. The owner copies them from the host's published keys or from `ssh-keyscan`, as for `known_hosts`. A host name, an IP address or a port cannot decide, because the agent never sees them: the agent sees only the host key in the `session-bind@openssh.com` message that ssh sends after the key exchange. The gateway checks the host key's signature of the session ID in each bind, and that the login is for the session of the last bind.

**A key with host limits signs only a bound login.** A login with no session-bind gets no signature, because the gateway cannot tell the host. OpenSSH 8.9 and later sends the bind.

**A key with a namespace limit signs only sshsig data in that namespace.** `ssh-keygen -Y sign`, and so `git commit -S` with `gpg.format ssh`, sign data that starts with `SSHSIG` and holds the namespace. A key with only `namespaces: [git]` signs no login.

**Data that is neither a login nor sshsig gets no signature.** The gateway must know what it signs to apply the limits and to write the audit line.

**A forwarded agent gets no signature.** When a bind says that the agent connection is forwarded (`ssh -A`), the gateway refuses. A process on the far host could otherwise sign with a key of this machine. There is no option to allow it.

**The gateway signs at two paths, and `vakhter ssh-agent` talks to them.** `GET /ssh/keys` lists the keys that the caller has a grant for, and `POST /ssh/sign` signs with one of them. Both take the caller's gateway token as `Authorization: Bearer`. `vakhter ssh-agent` serves the ssh-agent protocol on a Unix socket, keeps the session-binds of each connection, and sends each list and sign request to the gateway. It refuses to add, remove or lock a key, because it holds none. The gateway's reason for a refusal goes to the agent's stderr, because the agent protocol carries no reason.

**`vakhter run` starts the agent only for a caller that has a key.** It asks the gateway for the list first. With one key or more, it starts `vakhter ssh-agent --with-parent` and sets `SSH_AUTH_SOCK` for the command. With no key, or when the gateway cannot list, the command keeps its own `SSH_AUTH_SOCK`. The agent makes a new folder of mode 0700 in the user's temporary folder, with the socket in it at mode 0600. It runs in its own process group, so a Ctrl-C to the command does not stop it. It stops when its parent process ends, that is when the command that run became ends, and it then removes the folder.

**Each signature gets one audit line, and a list gets one only when it is refused.** The line names the caller, the tool and secret, `ssh-login` or `sshsig`, the host name (or the fingerprint of the host key when the key has no host limit), the namespace, and the result. It never holds the key, the signed data or the signature. A list happens at each ssh start and tells nothing new, so a granted list writes no line.

**Approval on use works as for any grant.** A marked grant waits for the phone after the limits pass. The phone shows `ssh-login` and the host, or `sshsig` and the namespace.

**There is no doctor check for SSH.** `vakhter run` sets `SSH_AUTH_SOCK` itself, so there is no setting that can be wrong. A key that does not load is already in the doctor check of the secrets.

## Considered Options

- Limits on the grant: one key could then serve two callers with other limits, but the grant then has its own fields for one kind of tool only, and the AWS tool already uses one secret for each set of rights.
- A host named by its name or address: the agent cannot see either, so the limit would trust the client.
- An option to sign for a forwarded agent: the far host could then sign with the key while the connection is open. A key that a far host needs belongs in a gateway on that host.
- Sign any data with a key that has no limits: the audit line then cannot say what the signature was for.
- One agent for each user, started at login, in place of one for each `vakhter run`: the agent must hold the token of the caller, and under a Claude Code agent that is the token of the agent session, so one agent for all callers would sign as the wrong caller.
- Keep `SSH_AUTH_SOCK` and add the gateway's keys to the user's own agent: the keys would then be on the user's machine, which is what this decision stops.

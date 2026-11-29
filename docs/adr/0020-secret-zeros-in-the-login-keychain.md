# Each secret zero is kept in the login keychain

The tool gateway keeps the secret zero of each secret source as one item in the login keychain, and reads it at start. A secret zero is never in chezmoi, an env file or a backup. So vakhter starts with no prompt, as the service account decision wants, and a copy of the home folder or a backup gives no secret zero. On Linux, where there is no login keychain, a file with mode 0600 or a systemd credential takes its place.

## Considered Options

- A file with mode 0600 in the vakhter home: simple and the same on each OS, but each process that runs as you can read it, and a backup copies it.
- No secret zero, and Touch ID for each `op read` at start: nothing at rest, but vakhter cannot start after a reboot with no person present.

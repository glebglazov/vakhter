# On a Mac, the secret zeros of the system user are files that only it can read

> **Amended by [ADR 0037](0037-a-secret-source-names-who-reads-it-and-the-owner-loads-what-only-the-owner-reads.md):** only a source with `read_by: gateway` has a secret zero. A source with `read_by: owner` has none, so nothing that opens its store is kept on disk.

[ADR 0020](0020-secret-zeros-in-the-login-keychain.md) keeps each secret zero in the login keychain. After [ADR 0021](0021-system-user-and-touch-id-proof.md), the tool gateway runs as `_vakhter`, which has no login keychain. So each secret zero is a file in the gateway's state folder, mode 0600, owned by `_vakhter`. `sudo vakhter source set NAME` writes it from stdin. ADR 0020 rejected a file because each process of yours could read it, and because a backup copies it. A file of `_vakhter` fixes the first reason. The second stays: a full-disk backup copies the file.

## Considered Options

- The System keychain: only root reads it, so the gateway starts as root and then changes to `_vakhter`. A full-disk backup can copy the keychain and its key too, so it does not fix the backup reason, and the gateway runs as root at each start.

# Shims send every listed command through vakhter run

The owner kept hand-made wrappers that disagreed. A zsh script, linked as `gh`, `npm` and `gem`, ran `vakhter run` only when the environment held a `vakhter://` value. A second script for `ssh` ran it only when the control socket existed. A third wrapped `ssh-keygen`. Each had its own rule for when the gateway applies, and each found the real command in its own way. An agent's `vakhter run` exits 1 when the gateway is down or when it cannot get a session token, so a wrapper that always called `run` broke the command. A wrapper that never called it left the secrets unfilled.

## What is decided

**A shim is a link to the vakhter binary, named for the command.** When the name of the program that starts vakhter does not begin with `vakhter`, vakhter runs in shim mode for that name, and all its arguments belong to the real command. There is no flag parsing.

**A shim finds the real command by walking PATH.** It skips the shim folder, any candidate that is not a regular executable file, and any candidate that is a link to the vakhter binary. A mise shim folder (`.../mise/shims`) is asked with `mise which NAME`. When mise has no answer, or answers with vakhter itself, the folder is skipped, because a mise shim for a tool that mise does not provide hands the call to the next one on PATH, which would be the shim again. With no real command the shim prints `NAME: no NAME executable found` and exits 127.

**The control socket decides about the gateway.** When the socket exists, the shim runs the real command, by its absolute path, as `vakhter run` does: token references filled, the proxy and the CA set, the session token for an agent, the SSH agent. `run` and the shim share one function. When that fails before the command starts, the shim prints one line, `vakhter: ERROR; NAME runs without the gateway`, and runs the command plain. With no socket the command runs plain and says nothing. A plain run keeps the environment as it is, PATH too, so a child such as git that starts ssh meets the shims.

**`vakhter shims sync [--dir DIR] NAME...` makes the links.** The folder defaults to `shims` in the owner's vakhter home. It makes or repairs one link for each name, removes a link that points at a file called `vakhter` and is not listed, and leaves every other entry alone. It refuses a name that is empty, holds `/`, or begins with `vakhter`, and a listed name that a foreign file holds. A second run with the same names changes nothing. It prints the folder, one line, so that a shell can put it first on PATH.

## Consequences

- Each call of a listed command costs about 30 ms for the extra process and the socket check.
- `scp` on macOS calls `/usr/bin/ssh` by its full path, so it bypasses the ssh shim.
- The fallback runs the command plain. Then the 1Password SSH agent applies, and a token reference stays unfilled. The one line on stderr says so.
- One rule replaces three. The list of commands is the argument of `shims sync`, in one place.

## Considered Options

- Keep the scripts and fix each: three rules stay, and each needs its own tests.
- A shell function for each command: it does not apply to a child process, such as git that starts ssh, or to an agent's non-interactive shell.
- Run through the gateway only when the environment holds a token reference: the SSH agent and the session token of an agent are not decided by the environment, so `ssh` and `git` would not sign through the gateway.

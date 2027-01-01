# vakhter owns the shell and agent wiring

> **Changes [ADR 0055](0055-a-launcher-names-the-agent-session-of-a-harness.md)**: the launcher is an agent shim that vakhter makes, and the profile code comes from `vakhter shell-init`. The rules of ADR 0055 stay.

The wiring around the gateway lived only in the owner's dotfiles: a launcher script linked as each harness, `~/.zshenv` lines that put the shim folders on PATH and read the token file, and a chezmoi script that made the shims. A new user had none of it, so the first run took 10 steps and the dead ends of a missing PATH entry or an owner token in an agent's shell.

## What is decided

**`vakhter init [DIR]` writes a starter policy source.** It has one secret source with `read_by: owner`, a human caller named for `$USER`, the agent caller `coding` and one example tool with a grant and an approval on use. It goes to the folder that `policy stage` reads by default, which setup copies into a new gateway. init loads the files with the policy loader before it writes them, never writes into a folder that has files, and prints the next command.

**An agent shim starts a harness as an agent session.** It is a link to vakhter in the agent shims folder (`agent-shims` in the owner's vakhter home), named for the harness. `vakhter shims sync --agent NAME...` makes the links. The shim sets a new `VAKHTER_SESSION` (`<name>-<uuid>`), removes `VAKHTER_TOKEN`, and starts the real harness: the first executable of that name on PATH that is not in a shims folder and not a link to vakhter, as a shim finds it (ADR 0061). When the env holds a token reference in a variable where the harness reads the key of its own model calls (`CLAUDE_CODE_OAUTH_TOKEN` or `ANTHROPIC_API_KEY` for `claude`, `OPENAI_API_KEY` for `codex`, `OPENCODE_API_KEY` for `opencode` and `pi`) and the gateway answers, the harness runs as under `vakhter run`. Otherwise it runs plain, so a harness starts with the gateway down. A shim counts its nesting in `VAKHTER_AGENT_SHIM_DEPTH`. A harness may start a harness of the same name, but a shim that meets a depth of 4 was started again and again by a wrapper further on PATH (by fork or exec), and it stops with an error in place of a loop.

**`vakhter shell-init zsh|bash` prints the profile code.** A profile runs `eval "$(vakhter shell-init zsh)"`. The code puts the agent shims folder, then the shims folder, first on PATH, and removes an earlier entry of each, so a second eval adds nothing. Outside an agent it sets `VAKHTER_TOKEN` from the human token file: the code reads the file, so the token is never in the output. In an agent process it removes `VAKHTER_TOKEN`. vakhter decides this when it prints the code, with the same rule that `vakhter run` uses (`VAKHTER_SESSION`, or Claude Code's variables), and also for `CLAUDECODE=1` with no session ID.

**The human token keeps its 30 days, with a warning 3 days before it ends.** `shell-init` asks the gateway for the end of the token, for at most one second, and prints on stderr when less than 3 days are left or the token has ended, with the command that gets a new one: `vakhter token issue --as NAME`. `vakhter doctor` warns in the same window with the same command. With the gateway down, `shell-init` says nothing.

**`sudo vakhter setup` trusts the gateway CA and makes the shims, as the user who ran sudo.** It runs `security` with that user's ID and home, so the trust goes to the user's login keychain and macOS asks that user. The shims and the agent shims go to the user's folders, made by `vakhter shims sync` that runs as that user. A folder keeps the names that it has; an empty one gets `gh` and `npm`, or `claude`, `codex`, `opencode` and `pi`. A trust or a sync that fails prints the command and does not stop the setup. Its last message gives the profile line.

## Consequences

- The owner's dotfiles keep one line, `eval "$(vakhter shell-init zsh)"`, and lose the launcher script and the PATH and token lines.
- Each new shell runs vakhter once, and asks the gateway once when it answers.
- The agent shims folder comes before the shims folder, so a name in both runs as an agent shim.

## Considered Options

- Keep the wiring in the docs, for each user to copy: the copies drift, and a test cannot keep them true.
- A shell script that `shell-init` prints with the agent test in shell: the rule would live in two places, in Go and in shell.
- An agent shim that always runs the harness through `vakhter run`: every harness would need the gateway to start, and its children would all get the proxy.

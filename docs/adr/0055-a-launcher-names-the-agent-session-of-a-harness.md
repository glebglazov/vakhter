# A launcher names the agent session of a harness, and an agent's env holds no owner token

> **Changed by [ADR 0064](0064-vakhter-owns-the-shell-and-agent-wiring.md):** the launcher is an agent shim that vakhter makes (`vakhter shims sync --agent`), and the `~/.zshenv` lines come from `vakhter shell-init`.

> **Amended by [ADR 0057](0057-an-agent-session-token-ends-after-its-session-ttl-with-no-use.md):** the token of an agent session ends after the `session_ttl` with no use, not after the `session_ttl` from its issue.

[ADR 0038](0038-an-agent-session-gets-its-own-token-and-a-marked-grant-needs-a-phone-approval-on-use.md) saw an agent session only by the variables that Claude Code sets in the commands of its agent. Three things fell outside it. The harness itself, such as `claude-p`, which runs `vakhter run -- claude`, ran before those variables existed, so its own calls went as the owner. Codex, OpenCode and pi set no such variables, so their commands went as the owner. And `~/.zshenv` read `gleb.token` into `VAKHTER_TOKEN` in every shell, so each agent's shell held the owner's token.

## What is decided

**`VAKHTER_SESSION` names an agent session.** When it is set, `vakhter run`, `vakhter aws credentials` and `vakhter ssh-agent` treat the process as that agent session, as they treat a Claude Code session, and get its `coding` token in the same way: with no proof, kept in the owner's cache folder, and issued again after it ends. `VAKHTER_SESSION` wins over Claude Code's variables, so a Claude Code harness and its commands share one token. The name follows the same pattern as a Claude Code session id.

**A launcher starts each harness.** `~/.local/agent-bin` comes first on PATH and holds one launcher, linked as `claude`, `codex`, `opencode` and `pi`. It sets a new `VAKHTER_SESSION` (`<tool>-<uuid>`), removes `VAKHTER_TOKEN`, and starts the next executable of that name on PATH. The launcher asks the gateway nothing: `vakhter run` gets the token when a command first needs one. A Claude Code started with a token reference in `CLAUDE_CODE_OAUTH_TOKEN` (`claude-personal`) runs through `vakhter run`, so its model calls go as the session's `coding` token.

**An agent's shells get no owner token.** `~/.zshenv` reads `gleb.token` only when neither `VAKHTER_SESSION` nor `CLAUDECODE=1` is set, and removes `VAKHTER_TOKEN` otherwise. This also covers a Claude Code that started without the launcher.

## Consequences

- A harness that `vakhter run` starts holds its token for the whole run. After the `session_ttl` of `coding` (8 h) its own calls get 401 until it starts again. Commands that the agent starts get a new token by themselves.
- The owner's token is still readable as a file by any process of the owner ([ADR 0007](0007-same-base-rights-approval-to-elevate.md)). This decision removes it from the default path of an agent, not from its reach.
- A harness started by an absolute path, or by a launcher outside PATH, misses `VAKHTER_SESSION`. A Claude Code still gets its own session from its variables, and other harnesses get no token.

## Considered Options

- `vakhter run --session NAME`: it covers only a harness that runs through `vakhter run`, and the session would not reach the commands of a harness that sets no variables of its own.
- A `vakhter agent` command that issues the token at start: it calls the gateway for each start, `claude --version` included, and a gateway that does not answer would stop the harness from starting.
- A zsh function for each harness: a script or another tool that starts the harness, such as Muxify, does not load it.

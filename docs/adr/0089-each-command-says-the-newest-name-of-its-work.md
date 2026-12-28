# Each command says the newest name of its work

A request for an approval on use names the agent session by its session label. vakhter sent the label once, with `token.issue`, and the token kept it while the session worked. The owner renames their work, or moves a tmux session to other work, and the request then showed the old name. The label was also a short tmux name, and not the title that the owner knows from the tool where they plan the work.

## What is decided

**A label command gives the name.** `VAKHTER_LABEL_COMMAND` holds a shell command, and its first line of output is the label. The order is `VAKHTER_LABEL`, the label command, the tmux session name. The owner sets it once in their shell settings. vakhter knows no such tool by name.

**Each intent carries the label**, and it wins over the label of the token. A call with no intent still shows the label of the token.

**The label command cannot ask for an approval.** It gets no `VAKHTER_TOKEN` and no `VAKHTER_REASON`. It has 1 second. When it fails or prints nothing, the tmux session name counts.

**An intent also names the harness** of a Claude Code that no agent shim started. The name of such a session is a bare UUID, so the request showed only the caller.

## Consequences

- A command that gives a reason waits for the label command. A command with no reason sends no intent and does not wait.
- The label stays a claim. A process of the owner can send any label, as it can send any reason.

## Considered Options

- **The agent sends the name in a variable.** Each agent needs a rule for it, forgets it or changes its words, and does not see a rename.
- **A variable that is set when the shell starts.** It goes old after a rename.
- **vakhter calls the tool of the owner by itself.** vakhter would then depend on one tool and follow its output.

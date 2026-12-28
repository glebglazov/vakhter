# A request for an approval on use shows the command and the reason

> **Amended by [ADR 0089](0089-each-command-says-the-newest-name-of-its-work.md):** each intent carries the session label, and a label command can give it.

A request for an approval on use said only who and what: "Agent session claude-1f0c… of coding wants aws/tds: GET sts.amazonaws.com/credentials/aws". The owner could not tell which agent asked, which command made the call, or why. So the owner approved without the facts, or refused work that was correct.

## What is decided

**A command registers an intent, and its calls carry the ID.** `vakhter run` and `vakhter aws credentials` send the operation `intent.register` on the control socket. It holds the gateway token, the command line, the folder and the reason, and the gateway gives an ID. `vakhter run` puts the ID after a `~` in each token that it fills (`vkt_…~i7f3a#work`). `vakhter aws credentials`, and the SSH agent that `vakhter run` starts, send it in the header `Vakhter-Intent`. The ID comes before the pick because a query parameter cannot hold a `#` (ADR 0054). A token is base64url, so it never contains `~`.

- An intent belongs to the token that registered it. An ID that another token sends shows nothing.
- An intent is kept in memory for 8 hours, at most 10,000 at a time. A restart forgets them.
- A command registers only when `VAKHTER_REASON` is set. An intent with no reason serves nothing, and the launcher of a harness, which starts it with `vakhter run`, must not put an intent in every token of the harness. A failed registration prints a warning, and the command runs.

**The reason comes from `VAKHTER_REASON`.** A hook of the harness can set it from the description of the tool call. When the agent sets it itself, its value wins.

**An agent with no reason gets 403 at once.** A call of a caller of kind `agent` that needs a new request for an approval on use, with no reason, gets "set VAKHTER_REASON to the reason and run the command again", and no request goes to the phone. A human caller gets the request with "No reason given."

**The token of an agent session keeps a session label.** `vakhter run` sends `VAKHTER_LABEL`, or else the tmux session name of `$TMUX_PANE`, with `token.issue`.

**The text puts the facts first.** The first line, which the notice shows, is `<harness> · <label> asks for <tool/secret>`. Then come the command, the folder, the session and the call, then "The agent says (not checked): <reason>", then what an approval gives. The gateway changes each control character and newline of the caller's text to a space, and cuts it: the reason to 140 characters, the command to 200, the folder to 120, the label to 60.

**The command line is a claim on macOS.** The gateway runs as `_vakhter`, and macOS gives the arguments of a process only to its owner and to root. So the client reads the command line, and the text says "the vakhter client says". On Linux the gateway reads `/proc/<pid>/cmdline` of the peer (or of its parent for `vakhter aws credentials`) itself, and the text says "seen by the gateway".

## Consequences

- An agent that calls the control socket directly can send any command line and any reason. Only the caller, the session, the secret and the call are facts. The text marks what is a claim.
- An agent that is not told about `VAKHTER_REASON` gets 403 at its first marked call. The 403 body tells it what to do.
- The audit entries of an approval on use have `command` and `because`.

## Considered Options

- The latest intent of the token, with no ID in the call: two commands of one session that run at the same time would show the wrong command.
- The ID after the pick (`vkt_…#work~i7f3a`), as the proposal said: a token with no pick would then hold a `#`, which breaks a query tool.
- Read the command line from the kernel in the gateway on macOS: the kernel refuses it to a user that is not the owner of the process.

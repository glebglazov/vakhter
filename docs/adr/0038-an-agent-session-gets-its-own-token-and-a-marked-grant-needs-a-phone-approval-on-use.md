# An agent session gets its own token, and a marked grant needs a phone approval on use

> **Amended by [ADR 0057](0057-an-agent-session-token-ends-after-its-session-ttl-with-no-use.md):** the token of an agent session ends after the `session_ttl` with no use, not after the `session_ttl` from its issue.

An agent that runs as you can read your gateway token, so your token must give no more than an agent's token ([ADR 0007](0007-same-base-rights-approval-to-elevate.md)). Two parts make that true with no launcher and no command to remember.

**An agent session takes its own token by itself.** `vakhter run` is the command that `gh`, `npm`, `td` and the other wrapped tools call. It sees a Claude Code agent by two variables in its environment, `CLAUDECODE=1` and `CLAUDE_CODE_SESSION_ID`. It then uses a token of the caller `coding` for that session, in place of `VAKHTER_TOKEN`. It asks `token.issue` for it with no proof ([ADR 0030](0030-agent-sessions-with-base-grants-need-no-proof.md)), names the session in the request, and keeps the token in the owner's cache folder (mode 0600, one file for each session). It reads that file on later runs. It asks again when the token has ended or the tool gateway does not know it, for example after a revoke. Without the two variables, `VAKHTER_TOKEN` applies as before, and `gleb.token` and the `~/.zshenv` export stay. Under a failure, `vakhter run` does not fall back to your token: it stops and says why. The token is never printed.

The default `session_ttl` stays 8 h, as in the code and the design sketch. [ADR 0030](0030-agent-sessions-with-base-grants-need-no-proof.md) said 12 h at most, and a policy may still set up to that.

**A marked grant needs a phone approval on use.** A caller lists `approvals` in the policy: each key is a granted secret (`openai/work`), and each value is how long one approval holds, a duration (`15m`) or `session` (the rest of the token's life). Any token can ask, yours or an agent's. When a call uses a marked grant and the token holds no live approval for it, the proxy starts a request: a pending proof on the approval page and a notice to the phone ([ADR 0034](0034-the-approval-page-sends-a-web-push-notice-to-the-phone.md)). Its text names the caller, the agent session, the secret, and the method and path of the call. The proxy holds the call for up to 30 seconds.

- The owner approves in time: the call goes on, and the token holds that grant for the approval's time.
- The owner does not approve in time: the call gets 403, "vakhter: openai/work needs your approval: it waits on your phone; try again after you approve". The request stays open for its own 60 seconds, so a retry after the approval goes through with no new notice.
- A second call of the same token and grant joins the open request. It makes no second notice.
- The approval is for one token and one grant. Another token, or another grant of the same token, asks again.
- The time of an approval is read from the policy at each call, so a shorter time applies to approvals that are already given. A restart of the tool gateway forgets them.
- The audit log has an entry for each call with its outcome, and an `asked`, `approved` or `expired` entry for each request. It names the caller and the session, never a token.

The policy marks the grants that spend money. A mark takes rights away, so staging it applies at once. Taking a mark away, or making its time longer, is an addition and waits for a proof ([ADR 0031](0031-chezmoi-stages-the-policy-and-only-additions-wait-for-a-proof.md)); `session` counts as longer than any duration. An approved policy of an older version has no `approvals` and loads as it is. This is the first built form of [ADR 0003](0003-phone-approval-for-marked-operations.md). Marks on a method and a path wait for the operation rules ([ADR 0033](0033-operation-rules-limit-each-grant-to-listed-methods-and-paths.md)).

## Considered Options

- A launcher that starts each agent with its token, with an hourly renewal: it needs a wrapper that every way of starting an agent (tmux, membr, Muxify) must use, and a token that ends in the middle of a session.
- `vakhter elevate -- CMD` for a command with broad grants ([ADR 0027](0027-vakhter-elevate-gives-broad-grants-for-15-minutes.md)): the owner must know in advance which command needs money, and an agent cannot ask for it. Approval on use asks at the moment of need.
- Your standing token with broad grants, as before: a process that runs as you reads it, so an agent holds the same grants for 30 days.
- A mark that covers one call only: the strongest, but an agent that makes many calls would send a notice for each one.

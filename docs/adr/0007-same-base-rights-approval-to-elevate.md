# You and your agents have the same base rights, and you elevate with an approval

> **Amended by [ADR 0038](0038-an-agent-session-gets-its-own-token-and-a-marked-grant-needs-a-phone-approval-on-use.md):** the second, broader secret is still a secret that the policy grants, and its use needs a phone approval, for you and for your agents alike. Your token gives no more than an agent's token without that approval.

An agent that runs as you can read any gateway token in your files, so a token cannot give you more rights than an agent. You and your agents get the same base rights. For more, you approve the operation on your phone, and the tool gateway then uses a second, broader secret. A bug in the policy cannot give an agent more than the narrow secret allows.

## Considered Options

- The same rights for both: simple, but you lose the operations that you do not trust an agent with.
- Agents as another OS user: the strongest separation, but a large change to how agents, tmux and pop work.

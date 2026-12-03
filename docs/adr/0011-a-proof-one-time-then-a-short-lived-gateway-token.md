# An agent session shows a proof one time, then uses a short-lived gateway token

> **Amended by [ADR 0038](0038-an-agent-session-gets-its-own-token-and-a-marked-grant-needs-a-phone-approval-on-use.md):** an agent session is named in its token, and `vakhter run` gets its token for it. A grant marked in the policy needs a phone approval each time a token without a live approval uses it.

Identity has two steps. An agent session shows a proof one time and gets a gateway token that expires after the caller's `session_ttl`. Each API call then carries only that token, so the forward proxy and the CLIs do not change when a new kind of proof comes.

Locally, all agents run as you. On macOS, `ps -E` shows the environment of any process of yours that is not an Apple system program, so an agent can read another agent's gateway token, and any process of yours can ask for a token. So a local caller with base rights needs no proof: its grants guard against mistakes, not attacks. A caller marked `proof: approval` gets a token only after your tap on the phone. Remotely, the proof is the caller's tailnet machine (`tailscale whois`), and the gateway token works only from that machine.

## Considered Options

- A separate OS user for each agent caller: the strongest local proof, and too large a change to how agents, tmux and pop work.
- mTLS client certificates or keys in files: as strong as a gateway token in a file, so they add nothing. Keys help only when they cannot leave their hardware.

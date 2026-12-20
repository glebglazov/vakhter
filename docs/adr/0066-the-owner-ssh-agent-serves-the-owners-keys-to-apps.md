# The owner SSH agent serves the owner's keys to apps

> **Changes [ADR 0051](0051-the-gateway-signs-with-ssh-keys-as-an-ssh-agent.md)**: one agent for the owner, which runs while the owner is logged in, serves the owner's apps. Doctor checks it. The agent of each `vakhter run` and the other rules of ADR 0051 stay.

An app on the Mac, such as Muxify.app, starts `/usr/bin/ssh` with the `SSH_AUTH_SOCK` that launchd gives it. That agent holds no key. The login key is only in the tool gateway, so the app cannot log in. A shell gets the keys through the ssh shim, which starts `vakhter ssh-agent --with-parent` for each command. An app never runs the shim. The owner's apps must get the owner's keys, and an agent session must not get them.

## What is decided

**`vakhter ssh-agent --listen PATH --token-file FILE` serves on a fixed socket.** It serves the keys of the human caller of the token file for as long as it runs. It reads the token file again at each new connection, so a new token from `vakhter token issue --as NAME` applies with no restart. The socket has mode 0600, in the folder `ssh-agent` of mode 0700 in the owner's vakhter home. A socket file that nothing answers on is from a run that crashed, and the agent replaces it. A socket that answers belongs to an agent that runs, and the new agent stops with an error. The socket is fixed because an app reads `SSH_AUTH_SOCK` one time, when it starts: a path that changes at each start of the agent leaves each app with a socket that does not answer.

**The agent refuses each connection that it cannot trust.** For each connection, the agent asks the kernel for the uid and the pid of the peer (`LOCAL_PEERCRED` and `LOCAL_PEERPID`). It refuses the connection when:

- the uid of the peer is not the uid of the agent;
- the peer, or a parent of the peer up to launchd, is an agent process by the rule of `vakhter run`: `VAKHTER_SESSION`, or `CLAUDECODE=1`;
- the agent cannot read the user, the environment or the parent of a process of the owner.

The agent reads each environment from the kernel (`kern.procargs2`). It passes a parent of another user, such as `login`, which runs as root, and it goes on to the parents above it. An agent cannot mark a process of another user without root. A refusal closes the connection and writes one line to the log of the agent, with the pid and the reason. The line holds no token and no command line.

**An empty environment tells nothing.** For a program of the system, such as `/bin/zsh`, `/usr/bin/ssh` or `/usr/bin/ssh-add`, macOS gives no environment and no error to a user that is not root. The check then goes on to the parent. It finds an agent session through a parent that is not a program of the system and that has the mark in the environment that it got at its start. The harness that an agent shim starts has `VAKHTER_SESSION` (ADR 0064).

**launchd gives the socket to apps.** At its start, the agent runs `launchctl setenv SSH_AUTH_SOCK PATH` for the user's session (`--launchd-setenv`). Only an app that starts after this gets the socket. An app that runs keeps the value that it has until it starts again. A clean stop puts back nothing: the value then points at a socket that does not answer, until the agent starts again. Shells do not change: the ssh shim gives each command its own agent, as ADR 0051 says.

**`sudo vakhter setup` installs the agent as a LaunchAgent on macOS.** The plist is `/Library/LaunchAgents/dev.glebglazov.vakhter.ssh-agent.plist`. Root owns it, with mode 0644, so no process of the owner can change what the agent runs. The plist starts the installed binary with the token file of the human caller of setup (`--as`, or the one human caller of the policy), and with `--only-uid` of the owner. launchd loads a plist of `/Library/LaunchAgents` in the graphical session of each user who logs in, so the agent of another user stops at once, with success. KeepAlive starts the agent again only after a failure. Setup starts the agent again when its plist or the binary changed. The agent writes to `~/Library/Logs/vakhter-ssh-agent.log`. `vakhter uninstall` stops the agent and removes the plist. Linux has no LaunchAgent, and setup there does not install the agent.

**Doctor checks the agent.** The check "owner SSH agent for apps" looks for the plist, for the agent in launchd's list of the user's session, for an answer on the socket, and for the socket in launchd's `SSH_AUTH_SOCK`. When launchd gives another value, the fix starts the agent again (`launchctl kickstart -k`), and then the person quits and starts again each app that uses ssh.

**The requests carry no intent.** An intent is an ID that the gateway gives to the token that registers it, with a reason. An app gives no reason, and vakhter registers an intent only for a command that gives one (ADR 0059).

## Consequences

- A process of the owner that shows no mark up to launchd can use the owner's keys: an app, a shell in Terminal, or a process that an agent starts outside its line of parents, for example with `open`, or as a child of launchd after a double fork. This is the limit of the owner's token file (ADR 0021): the agent runs as the owner's user. The check stops a command of an agent that finds the socket in the environment that it got. It does not stop an agent that tries to get out.
- A harness that starts with no agent shim marks only its children, with `CLAUDECODE=1`. When only programs of the system come between it and ssh, the check cannot see the mark. Start each harness through its agent shim.
- Each sign of an app gets the audit line of the human caller, as a sign through `vakhter run` does.

## Considered Options

- Change each app so that it starts ssh through `vakhter run`: vakhter does not own the apps.
- A new socket path at each start, as the agent of `vakhter run` has: each restart leaves the apps with a socket that does not answer.
- Refuse a peer with an empty environment: macOS gives an empty environment for `/usr/bin/ssh`, so no app could sign.
- Trust the uid alone: an agent's ssh that got launchd's `SSH_AUTH_SOCK` from its parents would sign as the owner.
- The plist in `~/Library/LaunchAgents`, owned by the owner: root then writes into a folder that the owner controls, and any process of the owner can change what the agent runs.

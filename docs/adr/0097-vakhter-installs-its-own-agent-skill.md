# vakhter installs its own agent skill

An agent must know how to run a command through vakhter, what a reason is, and what to do at a refusal. Each owner wrote this for their own agents, and the text became wrong when vakhter changed.

## What is decided

**The repository has one skill, `skills/vakhter/SKILL.md`, and the program holds a copy.** `vakhter skill install` writes it for the agents of the user. The skill then fits the installed version. The install needs no Node and downloads nothing.

**It goes in `~/.agents/skills`, which many harnesses read, and in `~/.claude/skills` when `~/.claude` is there.** When one is a link to the other, the file is written once. Root gets a refusal, because the agents run as the owner.

**The last line of the installed file holds the SHA-256 of the text above it.** When the hash is right, nobody changed the file, and a newer vakhter replaces it. When it is wrong or absent, the file stays, and the command fails and says why. The other folder still gets the skill.

**`vakhter doctor` names an old skill as its last step.** It is a warning, so it never comes before a step that the gateway needs. No skill, or a skill that a person changed, needs no step.

**The skill holds nothing about one owner, and names no wait time.** Machines, paths and private rules go in a file of the owner.

## Consequences

- After `vakhter upgrade`, the owner or an agent runs `vakhter skill install` again on each computer.
- An owner who wants other words keeps a file of their own, and gets no new versions of the skill.

## Considered Options

- **Only `npx skills add`.** It takes the newest skill of the repository, which can tell of commands that the installed vakhter does not have. It needs Node and the network. The folder has the form that `npx skills` finds, so it stays the other way to install.
- **Let `sudo vakhter setup` or the upgrader write the skill.** Both run as root, and a change in the folder of the owner's agents must be a choice of the owner.
- **Keep a list of the hashes of all old versions.** Each change of the skill would need a new entry. The line in the file does the same with no list.
- **Replace each file, and keep a backup.** The rules that a person added would no longer reach their agents, and nobody would see it.

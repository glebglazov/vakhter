---
name: vakhter
description: "Use tool APIs and servers through vakhter, the tool gateway that keeps the owner's secrets. Use when an env value starts with `vakhter://`, when a command needs a token, a key or an SSH login that you do not have, when an error starts with `vakhter:` or says that an approval is needed, or when the user asks to set up or repair vakhter."
---

# vakhter

vakhter keeps the secrets of tools and adds them to your API calls. You hold
only a gateway token, which `vakhter run` gets for you. The **owner** is the
person who approves, on their phone or computer.

## Run a command

- `vakhter shims sync` made a **shim** for some commands: a link to vakhter
  with the name of the command. Run such a command as usual, for example
  `gh pr list`. `command -v gh` shows if you get the shim.
- Run each other command that needs a secret as `vakhter run -- CMD ARGS`.
- `vakhter policy show` lists the tools and the secret names that a caller
  can use.

A **token reference** goes where the program expects its token, as a whole env
value: `vakhter://TOOL`, or `vakhter://TOOL#SECRET` to pick one of several
secrets. It is a pointer and not a secret, so it can go in a file.
`vakhter run` and the shims fill it. Anywhere else it is only a string, and the
API refuses it.

## Say why

Some calls wait for the owner's approval. Give the reason in the same command:

```sh
VAKHTER_REASON='<purpose of the whole task>' gh pr list
```

The reason is the purpose of the whole task, not of this one command. Use the
same words for each command of the task: one approval can then cover them all,
and other words can ask the owner again. Change it only when the purpose
changes.

## When vakhter refuses a call

- **It needs an approval.** Tell the owner what waits and why. Do other work,
  then run the command once more later, with the same reason. Do not run it in
  a loop.
- **It has no grant, or a deny rule refuses it.** Tell the owner which access
  you need. Only a change of the policy gives it.
- **Anything else.** Find the message in the
  [error table](https://github.com/glebglazov/vakhter/blob/master/docs/using.md#errors).
  When it is not there, or the gateway does not answer, run
  `vakhter doctor --json`. Its `next` is the next step, and its `who` says who
  does it. Do the `agent` steps. Give the owner each `sudo`, `phone` and
  `person` step, with its exact command.

## What only the owner can do

- Approve a call or a change of the policy.
- Run `sudo`. Do not ask for the password.
- Read a secret. Work with the token reference, and do not look for the value
  in another place.

## More

- [Using vakhter](https://github.com/glebglazov/vakhter/blob/master/docs/using.md):
  daily use, how to change the policy, and each error.
- [Getting started](https://github.com/glebglazov/vakhter/blob/master/docs/getting-started.md):
  the first setup.

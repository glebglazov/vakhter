# Env files hold token references, and `vakhter run` fills them with the gateway token

A caller's env file says which tool and which secret a variable is for, with a token reference: `NEWRELIC_API_KEY=vakhter://newrelic#prod`. `vakhter run -- <cmd>` starts the command with each token reference replaced by the caller's gateway token and its pick (`vkt_…#prod`), taken from `VAKHTER_TOKEN`. It also sets `HTTPS_PROXY` to the tool gateway, `NODE_EXTRA_CA_CERTS` to the gateway CA, and `SSL_CERT_FILE` to the public roots plus the gateway CA, for that command only. So the real secrets leave the env files and the shell, an agent finds nothing by itself, and a program in your shell does not depend on vakhter unless it runs through `vakhter run`.

`vakhter run` checks only the form of a token reference. The tool gateway checks the grant on each call, as before. `op-cache run` leaves a token reference as it is, so the two commands can run together for an env that still has `op://` secrets of other tools.

## Considered Options

- Each tool lists its env vars in the policy, and `vakhter run` sets them all: env files need no change, but the pick depends on the project, and a project var such as a Terraform variable would need a policy entry and a pick from a flag.
- Shell wrappers for `gh` and `newrelic` now, `vakhter run` later: the secrets leave the dotfiles sooner, but the wrappers are code that `vakhter run` then deletes.
- `HTTPS_PROXY` in the whole shell: no command to remember, but each program in the shell then fails when vakhter does not run.

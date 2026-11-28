# The policy is a folder of files, and no file overrides another

vakhter reads every `*.yaml` file under `policy.d/` and joins them. A tool or caller that two files define is an error that names both files, and vakhter does not start. So chezmoi, a project or zavod can each own the file of its caller, a delete of the file removes the caller, and the order of the files never changes the result. `vakhter policy show` prints the joined policy with the file of each entry, so the rights stay reviewable in one place.

## Considered Options

- A fixed layout, `tools.yaml` and `callers/<name>.yaml`: no duplicates are possible, but a project that adds a tool and a caller writes two files.
- One file: simplest to read, but each change to an agent edits the same file.

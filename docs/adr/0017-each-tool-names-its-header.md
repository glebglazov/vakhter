# Each tool names the header that carries its secret

A tool in the policy must name its header, for example `header: Authorization` or `header: Api-Key`. vakhter does not start when a tool has no header. `vakhter policy show --as <caller>` prints, for each host, what a call of that caller gets: the header and the secret that goes into its last word, a 403 for a tool with no grant, or a blind tunnel. So the place that vakhter changes is written in the tool's own file, and the result for one caller is visible without reading two files together.

## Considered Options

- Keep `Authorization` as the default, and add only `policy show --as`: shorter tool files, but the header that vakhter changes is not written anywhere for most tools.

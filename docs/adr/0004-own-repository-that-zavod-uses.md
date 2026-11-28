# vakhter is its own repository, and zavod uses it

The tool gateway is a separate repository, independent of software_zavod, that zavod later runs on its control host. Your machines run it with no Temporal and no MySQL. vakhter reuses the design of zavod's LLM Gateway (caller tokens kept as hashes, a references file of op:// values, tailnet identity), but it copies no code from zavod, because zavod is work code.

## Considered Options

- Move the LLM Gateway into its own package inside software_zavod: one code base, but personal machines then depend on a work repository.
- Add tool routes to zavod's gateway where it is: the smallest change, but every machine then needs a zavod control plane.

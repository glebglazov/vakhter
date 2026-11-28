# vakhter

A tool gateway: it keeps tool secrets in memory and adds them to the API calls
of callers that hold only a gateway token. Read `GLOSSARY.md` and use its
words. Decisions are in `docs/adr/`; the current design sketch is in
`docs/design/`.

- `go test ./...` runs every test. `go vet ./...` must pass.
- No secret and no gateway token in a log line, an error, or the audit log.
- Work on the checked-out branch. Do not create branches.

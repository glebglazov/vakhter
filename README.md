# vakhter

vakhter is a tool gateway. It keeps the secrets of your tools in memory, and
it adds them to the API calls of callers that hold only a gateway token: you
in your shell, and your agents. A change that adds rights waits for your
approval in the vakhter app, or with a passkey on your phone.

To start, read [Getting started](docs/getting-started.md). It takes you from
nothing to a call through the gateway, and a test runs every step of it.

At any time, this command tells you the next step and who does it:

```sh
vakhter doctor
```

## Documents

- [Getting started](docs/getting-started.md): the first run, step by step.
- [Using vakhter](docs/using.md): daily use, and what to do on each error.
- [The vakhter app](docs/app.md): approve on an iPhone, iPad or Mac.
- [How vakhter works between your devices](docs/how-it-works.md): what travels
  between your computers and devices, and who checks it.
- [Secrets](docs/secrets.md): how a secret gets to a gateway, and what each
  way protects against.
- [Security](SECURITY.md): who can approve what, how to choose a safe setup, and
  what to do when a machine or a key is lost.
- [The sandbox](docs/sandbox.md): try a change of vakhter apart from the
  installed one.
- [Decisions](docs/adr/): why vakhter works as it does, one record for each
  decision.
- [Design](docs/design/): the current design sketch.
- [Glossary](GLOSSARY.md): the words that the code and the documents use.

# The sandbox

The sandbox runs two gateways and the app, apart from the vakhter that you
installed. Use it to try a change before you install it.

```sh
make sandbox
```

It needs no sudo, no Tailscale and no 1Password. It makes its own folder in
`/tmp`, its own ports, its own CA, a fake secret and a fake API. It opens the
app in a new iPhone simulator. Ctrl-C stops all of it and deletes the folder
and the simulators.

`APP` says which simulators to open:

```sh
make sandbox APP=iphone,ipad
```

```sh
make sandbox APP=iphone,mac
```

```sh
make sandbox APP=none
```

`LEADS=1` starts three gateways. `one` and `two` are
[lead gateways](secrets.md#lead-gateways), and `three` gets its secret from them:

```sh
make sandbox LEADS=1
```

`mac` opens the Mac app on this Mac, as the app of the gateway `one`. This
build keeps its keys in memory and asks for no finger, and it reads nothing of
the Mac app that you installed. Use **Copy the code** in its window and
**Paste** in the simulator.

When it is ready, it prints the commands to use. They have the folder of this
run in them. `one` and `two` are the vakhter of each gateway:

- `one sudo reset --with app` pairs a gateway. There is no real sudo.
- `one run -- CMD` runs a command through the gateway. Each call of the demo
  tool waits for your approval in the app.
  `VAKHTER_REASON`, `VAKHTER_LABEL` and `VAKHTER_LABEL_COMMAND` count here too.
- `one policy stage DIR` and `one policy approve` change the policy of both
  gateways, with your approval in the app. `one policy show` shows it.
- `one ca trust` starts to trust the root of a simulator, or to use the CA for a
  new host. It never touches your keychain.
- `one status`, `one token list` and `one audit` work too.
- `one secrets load` and `one secrets sync` work with `LEADS=1`. They read a fake
  value in place of 1Password.
- `one up` stages nothing and builds nothing, and does the rest with one approval.
  Use it with `LEADS=1`, after `one policy stage DIR`.
- `one off` stops a gateway, and it loses its secrets. `one on` starts it again.
- `two` is the notice hub, and `three` with `LEADS=1`. Pair it too, and the simulator shows a notice for
  each request while the app is closed. The sandbox plays Apple and prints each
  notice.
- `face` shows a face or a finger that fits to the simulators.

To run it with another policy, change `sandboxPolicy` in
`cmd/vakhter/sandbox.go`.

## What it does not test

- `vakhter setup`, `doctor`, the read of 1Password and the shims. They look at this
  computer, so the sandbox refuses them. The journey tests cover them with
  fakes.
- The approval page and passkeys. A browser does not trust the CA of the
  sandbox, and the sandbox does not add it to your keychain.
- The camera, and the key that asks for a face or a finger. A simulator has
  neither, and the Mac app of the sandbox does not use the chip. Use a real
  device for these.
- Apple's push service, and an app that a closed request wakes to take its
  notice away. A simulator does not wake the app for this, so the notice stays
  until you open the app.

## Why an installed vakhter cannot do this

The sandbox replaces sudo and the check of the tailnet address with fakes. This
code is only in a build with the Go tag `sandbox`, which `make build`, `make install`
and `vakhter upgrade` never set.

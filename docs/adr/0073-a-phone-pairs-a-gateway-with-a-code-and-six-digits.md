# A phone pairs a gateway with a code and six digits

> **Changed by [ADR 0083](0083-a-gateway-approves-with-the-app-or-with-passkeys-never-both.md):** a pairing removes the passkeys of the gateway.

ADR 0072 defines the signed roster, and says that the signature of its first version proves nothing about the owner. This ADR says how a gateway gets that first version, and how the vakhter apps talk to a gateway after that.

## What is decided

**The gateway shows an invite at its terminal, and the phone answers it with the roster.** The invite is a QR code with the address of the gateway, its public key and a one-time secret. The answer holds all versions of the roster, and a check that is made with the secret.

**The gateway keeps the roster only after the owner types its 6 digits.** An agent can read the terminal, so it can have the secret and answer first with its own roster. The digits come from the hash of the roster, and the owner reads them on the phone.

**The gateway takes one answer and gives one try.** It signs the hash of the answer that it took. A phone that came second gets no such signature, so it shows no digits. An answer without the secret does not close the invite, or anybody on the tailnet could stop a pairing.

**An app signs each call with its read key.** The call names the gateway key, the route, the time and a one-time number. The gateway signs each answer with that number. So a call works once, on one gateway and one route, and an old answer does not fit a new call. The address of the device decides nothing, except that it is on the tailnet.

**A read key never approves.** What an app approves has its own signature, of the approve key, over the nonce and the exact words of the request.

**An app counts as soon as the gateway is on a roster.** No policy names it. An app cannot approve a policy yet: the other gateways take a policy version only with a passkey signature, so they would stay on the old one.

**A gateway takes a roster version from anybody.** It checks the chain itself, so nobody signs the message that brings it. Each gateway sends its versions to the others, and a phone needs to reach only one of them.

**The key of a gateway in the roster wins over its key in the policy.** A gateway that was never on the roster keeps its key from the policy, so the relay works while the owner pairs one gateway after the other. A gateway that the owner took off the roster is unknown at once, though the policy still has its key.

**A roster file that does not check stops the start.** Without the file, the gateway would forget which gateways and approvers the owner removed.

## Consequences

- Nobody can reach this yet: the approval page does not serve these routes, and no command opens an invite. `approve.AppHandler` and the tests are the only users.
- A gateway that the owner took off the roster gets no word from the others. Until an app or a gateway tells it, the apps still count there. The secrets on it must be changed in each case.
- `/relay/roster` sends all versions each time. A version is one or two kilobytes and a message may have 1 MiB, so there is room for some hundreds.

## Considered Options

- **Trust the first answer to the invite.** An agent that reads the terminal could be first.
- **Show the digits at the terminal and compare them on the phone.** The gateway could not know that somebody compared them.
- **Send the hash of the roster in the message between gateways, and ask for what is missing.** It is less to send, but it needs a second route and a second failure path.

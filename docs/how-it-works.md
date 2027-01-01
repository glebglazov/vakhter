# How vakhter works between your devices

This page tells what travels between your computers and your devices, on which
path, and who checks it. For daily use, read [The vakhter app](app.md). For
what an attacker can do, read [Security](../SECURITY.md).

A **gateway** is a computer that runs vakhter. A **device** is an iPhone, an iPad
or a Mac with the vakhter app. The **list** names your devices and your gateways,
with their public keys. The code calls it the [roster](../GLOSSARY.md).

## The devices never talk to each other

Everything goes through the gateways, over HTTPS on your tailnet. There is no
server of vakhter.

```mermaid
flowchart LR
    phone["iPhone"] <--> a["gateway: laptop"]
    phone <--> b["gateway: server"]
    pad["iPad"] <--> a
    pad <--> b
    a <--> b
    mac["Mac app on laptop"] <-->|control socket| a
    mac <--> b
    b -.->|notices only| apple["Apple"]
    apple -.-> phone
    apple -.-> pad
```

The Mac app reaches the gateway of its own Mac through a local socket, so that
part works with Tailscale off.

No gateway is the first one. Each has a full copy of the list and of the policy,
and checks each signature by itself. So a gateway can carry a change, but it
cannot make one.

| What travels | Who signs it | How it gets there |
| --- | --- | --- |
| The list | an iPhone or iPad on the list | from the device to the gateways, and from gateway to gateway |
| The policy, with its files | any device on the list | the same |
| A [release](../GLOSSARY.md), with its programs | an iPhone or iPad on the list | from the gateway of the computer that built it to the others |
| A request that waits for you | nobody: it only asks | the device reads it from the gateway that asks |
| Your approval of a request | the device | only to the gateway that asked |
| A send of secrets from a [lead gateway](../GLOSSARY.md) | any device on the list | from the device to the lead gateway, and with the secrets to each gateway that the send names |
| A notice | nobody: it approves nothing | from the notice hub, through Apple. Neither can read what a request is about |
| The history, and the open accesses | nobody | the app reads them from each gateway |
| "Close" of an open access | the device, with the key that it reads with | only to the gateway that has it |

## Who does what

You approve once. The gateways do the work, and try again until each gateway has
it.

| Who | What it does | Tests |
| --- | --- | --- |
| You | Approve, on one device and once for all gateways | `TestOneTouchInAnAppChangesThePolicyOfEachGateway`, `TestOneTouchOnThePhoneGivesEachGatewayTheRelease`, `TestOneApprovalOfASyncReachesEachGatewayAlsoOneThatIsOff` |
| Every gateway | Checks each signature itself, also when a lead gateway brings it | `TestAPolicyVersionThatDoesNotFitChangesNothing`, `TestOnlyASignatureUnderTheReleaseApprovesIt`, `TestTheServerChecksASendItself` |
| Every gateway | Carries the list, the policy and the releases to the others, also to one that was off | `TestTheRosterReachesTheOtherGatewayAndARemovalCutsIt`, `TestAGatewayThatWasOffGetsTheVersionsThatItMissed`, `TestAGatewayThatJoinsLaterGetsTheRelease` |
| Every gateway | Gives the staged policy to the others, where it only waits | `TestAPolicyStagedOnOneGatewayIsApprovedOnAnother`, `TestTheNewestStagedPolicyWinsOnEachGateway`, `TestAChangeThatIsOverDoesNotComeBackFromAGatewayThatWasOff` |
| Every gateway | Asks a lead gateway for the secrets that it misses, and the next one when that one is off | `TestEitherLeadSendsTheSecretsOfTheServer`, `TestTheServerGoesToTheOtherLeadWhenTheFirstGoesOff` |
| Only a lead gateway | Sends secrets to the others | `TestAGatewayThatIsNoLeadSendsNothing` |
| Only a lead gateway | Takes the secrets that you read from 1Password, when the policy does not say `owner_load: allowed` for another one | `TestWithALeadTheOwnerLoadsOnlyOnALead` |
| No gateway | Approves. A lead gateway cannot do it either | `TestOnlyTheAppSignsASend`, `TestTheServerChecksASendItself` |

The rows about a lead gateway are true when your policy has one
([Secrets](secrets.md#lead-gateways)). Each test in the table must exist:
`TestEachResponsibilityHasATest` checks this.

## Follow one change: a new name for a device

You rename `iPad 2` to `iPad` on the iPhone. The new name is a new version of the
whole list, as for each other change of it: a device or a gateway that you add
or take off.

```mermaid
sequenceDiagram
    participant P as iPhone
    participant L as laptop
    participant S as server
    participant T as iPad
    T->>S: What is new after version 7? (the call stays open)
    P->>P: Face ID signs version 8
    P->>L: version 8
    L->>L: It comes after 7, and a phone of version 7 signed it
    L-->>P: taken
    L->>S: all versions
    S->>S: the same checks
    S-->>T: version 8
    T->>T: the same checks
```

1. **The iPhone signs version 8.** It names version 7 by its hash, so nobody can
   change or skip a version.
2. **The iPhone sends it to every gateway at once.** The change counts when one of
   them took it. If none answers, nothing changed, and the app says so.
3. **The gateways send it to each other.** Each takes a version only when it comes
   after its own newest one, and an iPhone or iPad on that one signed it. So a
   new device cannot let itself in.
4. **Each open app gets it from a gateway,** and does the same checks.

A renamed device keeps its keys. So it needs no new pairing, and its old
approvals stay good.

The policy goes a little differently. The gateway where you stage it sends the
files to the others, and they wait on each one. So you can approve on any of
them, also when the first one is off. The app gives your signature to the
gateway that asked for it. That gateway then sends the signed version and its
files to the others. Each one checks that the files are the signed ones.

## How an app hears of something new

An open app keeps one call open to each gateway. The call says what the app has:
the newest version of the list, the policy, and the requests that it shows. The
gateway answers as soon as it has something else, or after 25 seconds with
nothing. Then the app calls again. So a change shows almost at once, with no
notice from Apple.

The app signs each call with its read key, which needs no face or finger. This
key proves which app asks. It cannot approve anything.

## When something is off

| What is off | What happens |
| --- | --- |
| A lead gateway | The others ask the other lead gateway for their secrets. A send that you approved waits for up to 24 hours for a gateway that is off |
| A gateway | The other gateways try again after 30 seconds, and then after longer waits of up to 10 minutes. An open app also brings it what it missed. It gets each missed version, and checks them in order |
| The app is closed | It gets the changes when you open it. Only [the notices](app.md#notices) reach a closed app, and a change of the list sends none |
| The notice hub | An open app still shows each request. A closed one gets no notice |
| Tailscale on a device | The app reaches no gateway, so it shows and approves nothing. A Mac app still works with the gateway of its own Mac |
| A gateway that you took off the list | The others accept nothing from it any more. They do not tell it, so [change its secrets](app.md#take-something-off) |

## Two devices change something at the same time

Then two versions have the same number, and each names the same version before
it. This is a **split**. Each gateway keeps the one that it got first and refuses
the other one.

The app shows this and offers **Repair the list** or **Repair the policy**. The
repair is the next version, and it names both sides, so every gateway takes it. For
the list, it keeps what either side added, and leaves out what either side took
off. You read it and approve it, as each other change.

## What only one gateway knows

- **The secrets.** They are in the memory of the gateway that uses them. A gateway
  can send some to another one, sealed for it, and only after
  [your approval](secrets.md).
- **An approval of a request.** The device signs the text, the gateway and a number
  for one use, so the approval is good nowhere else and only once. An approval of a
  send from a lead gateway names the gateways that get the secrets, and each of them
  takes it once.
- **The open accesses.** The app reads them from each gateway, and closes one only
  there.
- **The history.** The app reads it from each gateway and joins it.

## Read more

- The list: [ADR 0072](adr/0072-a-signed-roster-lists-the-approvers-and-the-gateways.md),
  and how it travels: [ADR 0073](adr/0073-a-phone-pairs-a-gateway-with-a-code-and-six-digits.md)
  and [ADR 0074](adr/0074-the-iphone-app-keeps-two-keys-and-writes-the-text-of-a-roster-change.md).
- The Mac app: [ADR 0076](adr/0076-the-mac-app-approves-and-never-changes-the-roster.md).
- The policy: [ADR 0078](adr/0078-the-apps-sign-the-policy-and-its-files-travel-with-the-signature.md).
- The history: [ADR 0085](adr/0085-each-gateway-keeps-a-history-of-approvals-for-the-apps.md).
- The staged policy on each gateway: [ADR 0105](adr/0105-the-gateways-give-each-other-the-staged-policy.md).
- The lead gateways: [ADR 0104](adr/0104-any-lead-gateway-sends-secrets-and-the-receiver-checks-your-signature.md).
- The open accesses: [ADR 0092](adr/0092-the-apps-list-the-open-accesses-and-close-them.md).

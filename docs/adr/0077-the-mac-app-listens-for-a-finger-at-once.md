# The Mac app listens for a finger at once

ADR 0076 opens a panel for a request and asks for the finger after a press. The owner wants one touch, and no press.

## What is decided

**The panel has the sensor in it.** It uses the Touch ID view of macOS, so no window of the system comes in front and the keyboard stays where the owner types. The panel shows the text of the gateway next to the sensor.

**The sensor listens only when it is clear what a touch approves.** One request waits, its whole text is in view, and the panel is open for one second. With more requests, or a text that scrolls, each request has the button of ADR 0076.

**It stops when the request or the panel goes away.** Each request gets a new question, and one touch signs once. After an error, or when macOS ends the question, the button comes back.

## Consequences

- An agent can choose the moment of a request. A finger that touches the sensor for something else, more than one second after the panel opens, approves it. The older Touch ID dialog had this too.
- The key does not change: the Secure Enclave still asks for a finger for each signature.

## Considered Options

- **Open the system dialog at once.** It takes the keyboard from the owner and hides the text of the gateway.
- **Listen for the first of several requests.** The owner can read one and approve another.

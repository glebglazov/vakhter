# The panel of the Mac app takes the keyboard

ADR 0076 and ADR 0077 let the panel open without the keyboard, so that the owner types on in another window, and expected the sensor to listen at once. It did not. The Touch ID view of macOS turns the sensor off in a window that does not have the keyboard, so the owner had to click the panel first.

**The panel takes the keyboard when it opens.** The sensor then listens with no click. The app in front stays in front, and it gets the keyboard back when the panel closes.

**No key approves.** The panel has no button that a Return presses, so what the owner types at that moment approves nothing. It is lost. The sensor still waits one second before it listens.

**The panel says when the sensor is off.** After a click in another window, its text is "Click here, then touch the sensor".

## Options not taken

- **Keep the click.** Then the owner has two steps for each approval, and the panel looks ready when it is not.
- **Use the dialog of macOS.** It takes the keyboard too, and hides the text of the gateway.

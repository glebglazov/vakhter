# The Mac app has one way to approve

A request was in two places: in the panel, where the sensor listened, and in the main window, with a button that opened the Touch ID question of macOS. The panel had that button too, for a long text, for more than one request, and after an error. So the owner could not know which one to expect.

## What is decided

**The sensor in the panel is the one way to approve a request.** It listens with no press. The main window names what waits and opens the panel. The repair of a policy uses the same view in its own sheet.

**The panel shows one request at a time.** So it is clear what a touch approves, also when more wait. A request that comes later does not take the place of the one on the screen.

**A long text must be seen to its end before the sensor listens.** The button was there for this case: the owner first had to do something.

**One view at a time listens.** The Mac has one sensor, and a touch must not go to a window that the owner does not look at.

## Consequences

- After a wrong finger, an error or a cancel, a button starts the sensor again. It approves nothing.
- The iPhone and iPad keep their button. There, Face ID would approve at a look, before the owner read the text.

## Considered Options

- **Only the button.** It is a press more for each request, and macOS then shows a window of its own that hides the text.
- **The sensor in the main window too.** Two windows would listen for one finger.

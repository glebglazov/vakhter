# A load asks the 1Password app first, and Enter changes to the password

[ADR 0039](0039-root-hands-the-owner-secrets-across-a-restart-and-the-phone-hears-when-some-are-missing.md) made `vakhter secrets load` skip the 1Password app when `SSH_CONNECTION` is set. The variable does not tell if `op` can reach the app. A tmux session that an SSH client makes gives the variable to its panes, and they keep it when the owner sits at the Mac. The app serves `op` there, but the load asked for the account password. In the other direction, a phone can attach to a pane that has no variable, and Touch ID then waits on a screen that the owner cannot touch.

**The load asks the app first, and `SSH_CONNECTION` decides nothing.** In a plain SSH session macOS keeps `op` from the files of the app, and `op` says at once that it is not signed in. The load then asks for the password, as before. `OP_BIOMETRIC_UNLOCK_ENABLED=false` still turns the app off.

**Enter changes to the password.** When the app does not answer for two seconds, the terminal says that Enter changes to the account password. Enter stops the waiting `op`, and the rest of the load uses the password. Only the owner knows which device is in their hands, so the load does not guess it.

**`vakhter doctor` warns of an account that is not added to the op CLI.** It fails only when the app is turned off, because the app can serve that account.

## Options not taken

- **Ask tmux which client is active.** It works for tmux only, and one pane can have a client on the Mac and one on the phone at the same time.
- **Ask `op whoami` if it reaches the app.** The answer is only in the text of an error, and it does not tell where the owner is.
- **Clear `SSH_CONNECTION` in the shell profile.** Each machine then needs the repair, and other tools read the variable.

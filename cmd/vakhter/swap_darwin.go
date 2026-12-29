package main

import "golang.org/x/sys/unix"

// swapFolders exchanges two folders in one step, so that a power loss leaves the
// Mac with the old app or the new one, and never with none.
func swapFolders(a, b string) error { return unix.RenamexNp(a, b, unix.RENAME_SWAP) }

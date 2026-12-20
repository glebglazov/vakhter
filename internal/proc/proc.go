// Package proc reads from the kernel what a process runs: its arguments, its
// environment, its user and its parent. The tool gateway shows the arguments
// in an approval on use, so the owner sees the command that asks and not only
// the call it makes. The owner SSH agent reads the environment of a peer and
// of its parents, to refuse an agent session.
package proc

import "errors"

// ErrNotAllowed: the kernel does not give the arguments or the environment of
// this process to this user. On macOS only the owner of a process and root can
// read them.
var ErrNotAllowed = errors.New("the kernel does not give the arguments of this process")

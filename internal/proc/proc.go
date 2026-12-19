// Package proc reads from the kernel what a process runs: its arguments and
// its parent. The tool gateway shows them in an approval on use, so the owner
// sees the command that asks and not only the call it makes.
package proc

import "errors"

// ErrNotAllowed: the kernel does not give the arguments of this process to
// this user. On macOS only the owner of a process and root can read them.
var ErrNotAllowed = errors.New("the kernel does not give the arguments of this process")

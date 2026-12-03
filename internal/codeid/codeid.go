// Package codeid tells which program a process runs, by the code signature
// that the kernel and the Security framework verify, and not by a path or a
// name that the process picks. The gateway uses it to accept the Touch ID
// prompt program only when its code is the code that setup pinned.
package codeid

import "errors"

// Identity is what a code signature says about a program.
type Identity struct {
	// CDHash is the code directory hash in hex. It covers every page of the
	// program and its entitlements and flags, so a program changed in one byte
	// has another hash. An ad-hoc signature has no certificate: this hash is
	// the whole identity.
	CDHash string
	// Path is where the program file is. For a running process it is the path
	// that it started from, which the process does not choose again.
	Path string
	// Runtime is true when the signature has the hardened runtime flag: the
	// kernel then refuses injected libraries and a debugger.
	Runtime bool
}

// ErrUnsupported is the error where the Security framework is not available:
// a build for another system, or without cgo.
var ErrUnsupported = errors.New("reading a code signature is built for macOS with cgo only")

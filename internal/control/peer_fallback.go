//go:build !darwin && !linux

package control

import (
	"errors"
	"net"
)

// The kernel's peer check is built for macOS and Linux only. A build for
// another system compiles, and serve there answers nobody.
func readPeer(*net.UnixConn) (Peer, error) {
	return Peer{}, errors.New("reading the peer of a socket is built for macOS and Linux only")
}

func processName(int) string { return "" }

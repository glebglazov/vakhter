//go:build !darwin

package control

import (
	"errors"
	"net"
)

// Step 1 is macOS only. A build for another system compiles, and serve there
// answers nobody.
func readPeer(*net.UnixConn) (Peer, error) {
	return Peer{}, errors.New("reading the peer of a socket is built for macOS only")
}

func processName(int) string { return "" }

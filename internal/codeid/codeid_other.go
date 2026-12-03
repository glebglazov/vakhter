//go:build !darwin || !cgo

package codeid

import "net"

func Static(string) (Identity, error) { return Identity{}, ErrUnsupported }

func OfPeer(*net.UnixConn) (Identity, error) { return Identity{}, ErrUnsupported }

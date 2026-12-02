package control

import (
	"errors"
	"net"

	"golang.org/x/sys/unix"
)

// readPeer asks the kernel who is at the other end: the uid from
// LOCAL_PEERCRED and the pid from LOCAL_PEERPID. A client cannot forge either.
func readPeer(c *net.UnixConn) (Peer, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return Peer{}, err
	}
	var p Peer
	var inner error
	err = raw.Control(func(fd uintptr) {
		cred, e := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if e != nil {
			inner = e
			return
		}
		pid, e := unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
		if e != nil {
			inner = e
			return
		}
		p = Peer{UID: int(cred.Uid), PID: pid}
	})
	return p, errors.Join(err, inner)
}

package control

import (
	"errors"
	"net"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// ReadPeer asks the kernel who is at the other end of a Unix socket: SO_PEERCRED gives the uid
// and the pid that the peer had when it connected. A client cannot forge either.
func ReadPeer(c *net.UnixConn) (Peer, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return Peer{}, err
	}
	var p Peer
	var inner error
	err = raw.Control(func(fd uintptr) {
		cred, e := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if e != nil {
			inner = e
			return
		}
		p = Peer{UID: int(cred.Uid), PID: int(cred.Pid)}
	})
	return p, errors.Join(err, inner)
}

// processName is the short command name of pid, or "" when the process is
// gone. The process picks its own name, so the text shows the pid too.
func processName(pid int) string {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/comm")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

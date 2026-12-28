package secrets

import (
	"bytes"
	"context"
	"os"

	"golang.org/x/sys/unix"
)

// isTerminal says whether a person can press a key on f. /dev/null passes
// too, but it only ever gives an end of file, which waitEnter ignores.
func isTerminal(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

// waitEnter lets the owner leave the wait for the 1Password app. It returns
// true when a line arrives on f, and false when ctx ends or f has no more
// input. It reads only when input is ready, and nothing reads f after it
// returns, so the password that the owner types next goes to op in full.
func waitEnter(ctx context.Context, f *os.File) bool {
	const pollMillis = 100
	buf := make([]byte, 256)
	for ctx.Err() == nil {
		fds := []unix.PollFd{{Fd: int32(f.Fd()), Events: unix.POLLIN}}
		n, err := unix.Poll(fds, pollMillis)
		if err == unix.EINTR || (err == nil && n == 0) {
			continue
		}
		if err != nil || ctx.Err() != nil {
			return false
		}
		n, err = unix.Read(int(f.Fd()), buf)
		if err == unix.EINTR {
			continue
		}
		if err != nil || n <= 0 {
			return false
		}
		if bytes.ContainsAny(buf[:n], "\r\n") {
			return true
		}
	}
	return false
}

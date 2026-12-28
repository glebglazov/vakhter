package proc

import (
	"bytes"
	"encoding/binary"
	"errors"

	"golang.org/x/sys/unix"
)

// Args reads the arguments from kern.procargs2.
func Args(pid int) ([]string, error) {
	args, _, err := procargs(pid)
	return args, err
}

// Env reads the environment from kern.procargs2: the one that the process got
// when it started. A later change of its own environment is not there. For a
// program of the system, such as /bin/zsh or /usr/bin/ssh, macOS gives no
// environment and no error to a user that is not root, so an empty
// environment tells nothing.
func Env(pid int) ([]string, error) {
	_, env, err := procargs(pid)
	return env, err
}

// procargs reads kern.procargs2: the argument count, the path of the program,
// NUL padding, the arguments, then the environment, each string ended by a
// NUL. An empty string ends the environment; the strings that follow it are
// for the loader.
func procargs(pid int) (args, env []string, err error) {
	raw, err := unix.SysctlRaw("kern.procargs2", pid)
	if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EPERM) {
		return nil, nil, ErrNotAllowed
	}
	if err != nil {
		return nil, nil, err
	}
	if len(raw) < 4 {
		return nil, nil, errors.New("short kern.procargs2")
	}
	argc := int(binary.LittleEndian.Uint32(raw))
	rest := raw[4:]
	i := bytes.IndexByte(rest, 0)
	if i < 0 {
		return nil, nil, errors.New("bad kern.procargs2")
	}
	rest = bytes.TrimLeft(rest[i:], "\x00")
	next := func() string {
		end := bytes.IndexByte(rest, 0)
		if end < 0 {
			end = len(rest)
		}
		s := string(rest[:end])
		rest = rest[min(end+1, len(rest)):]
		return s
	}
	args = make([]string, 0, argc)
	for len(args) < argc && len(rest) > 0 {
		args = append(args, next())
	}
	for len(rest) > 0 && rest[0] != 0 {
		env = append(env, next())
	}
	return args, env, nil
}

// Parent gives the pid of the process that started pid.
func Parent(pid int) (int, error) {
	k, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return 0, err
	}
	return int(k.Eproc.Ppid), nil
}

// UID gives the effective uid of pid.
func UID(pid int) (int, error) {
	k, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return 0, err
	}
	return int(k.Eproc.Ucred.Uid), nil
}

// zombie is SZOMB of sys/proc.h.
const zombie = 5

// started gives the start time of pid in microseconds.
func started(pid int) (int64, error) {
	k, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return 0, err
	}
	if k.Proc.P_stat == zombie {
		return 0, errEnded
	}
	return k.Proc.P_starttime.Nano() / 1000, nil
}

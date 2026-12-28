package proc

import (
	"errors"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// Args reads /proc/<pid>/cmdline, where each argument ends with a NUL.
func Args(pid int) ([]string, error) {
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
	if errors.Is(err, os.ErrPermission) {
		return nil, ErrNotAllowed
	}
	if err != nil {
		return nil, err
	}
	return strings.Split(strings.TrimSuffix(string(raw), "\x00"), "\x00"), nil
}

// Env reads /proc/<pid>/environ: the environment that the process got when
// it started, each variable ended by a NUL.
func Env(pid int) ([]string, error) {
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/environ")
	if errors.Is(err, os.ErrPermission) {
		return nil, ErrNotAllowed
	}
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, nil
	}
	return strings.Split(strings.TrimSuffix(string(raw), "\x00"), "\x00"), nil
}

// UID gives the owner of /proc/<pid>, which is the effective uid of pid.
func UID(pid int) (int, error) {
	fi, err := os.Stat("/proc/" + strconv.Itoa(pid))
	if err != nil {
		return 0, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, errors.New("no owner for /proc/" + strconv.Itoa(pid))
	}
	return int(st.Uid), nil
}

// Parent gives the pid of the process that started pid.
func Parent(pid int) (int, error) {
	fields, err := stat(pid)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(fields[1])
}

// started gives the start time of pid in clock ticks since the boot.
func started(pid int) (int64, error) {
	fields, err := stat(pid)
	if err != nil {
		return 0, err
	}
	if fields[0] == "Z" || fields[0] == "X" {
		return 0, errEnded
	}
	return strconv.ParseInt(fields[19], 10, 64)
}

// stat reads /proc/<pid>/stat from its third field, the state, to its 22nd,
// the start time, and on. The second field is the program name in parentheses
// and can hold spaces, so the count starts after the last ')'.
func stat(pid int) ([]string, error) {
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return nil, err
	}
	s := string(raw)
	fields := strings.Fields(s[strings.LastIndexByte(s, ')')+1:])
	if len(fields) < 20 {
		return nil, errors.New("bad /proc stat")
	}
	return fields, nil
}

package proc

import (
	"errors"
	"os"
	"strconv"
	"strings"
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

// Parent reads the fourth field of /proc/<pid>/stat. The second field is the
// program name in parentheses and can hold spaces, so the count starts after
// the last ')'.
func Parent(pid int) (int, error) {
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0, err
	}
	s := string(raw)
	fields := strings.Fields(s[strings.LastIndexByte(s, ')')+1:])
	if len(fields) < 2 {
		return 0, errors.New("bad /proc stat")
	}
	return strconv.Atoi(fields[1])
}

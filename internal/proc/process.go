package proc

import "errors"

// A Process is one run of a program. The kernel gives the pid of an ended
// process to a new one, so a pid alone can name two; the start time tells them
// apart. An exec keeps both. The zero value is no process.
type Process struct {
	pid   int
	start int64 // in the unit of the kernel, so only good to compare
}

// Find gives the process that has pid now.
func Find(pid int) (Process, error) {
	if pid <= 0 {
		return Process{}, errors.New("no pid")
	}
	start, err := started(pid)
	if err != nil {
		return Process{}, err
	}
	return Process{pid: pid, start: start}, nil
}

// Known says whether p is a process, and not the zero value.
func (p Process) Known() bool { return p.pid != 0 }

// Ended asks the kernel whether p is gone. A process that ended and that its
// parent did not collect yet is gone too, and so is one that the kernel does
// not show any more.
func (p Process) Ended() bool {
	now, err := Find(p.pid)
	return err != nil || now != p
}

// errEnded: the kernel still lists the process, but it runs no more.
var errEnded = errors.New("the process ended")

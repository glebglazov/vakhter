package install

import (
	"fmt"
	"time"
)

// jobWait is longer than the 20 seconds after which launchd kills a program
// that does not end. Tests make it short.
var (
	jobWait = 30 * time.Second
	jobPoll = 100 * time.Millisecond
)

// stopJob takes a job out of the service manager, when it is loaded, and
// returns when it is gone, so that the caller can load it again. launchctl
// bootout returns while the program still ends: until then launchd has the
// job, and refuses to load it.
func stopJob(name string, loaded func() (bool, error), unload func() error) error {
	if is, err := loaded(); err != nil || !is {
		return err
	}
	if err := unload(); err != nil {
		return err
	}
	gone, err := waitFor(func() (bool, error) {
		is, err := loaded()
		return !is, err
	})
	if err == nil && !gone {
		err = fmt.Errorf("%s still runs %s after its stop", name, jobWait)
	}
	return err
}

// waitFor asks until the answer is yes, for jobWait at most, and says whether
// it was.
func waitFor(ready func() (bool, error)) (bool, error) {
	for deadline := time.Now().Add(jobWait); ; time.Sleep(jobPoll) {
		if ok, err := ready(); err != nil || ok {
			return ok, err
		}
		if time.Now().After(deadline) {
			return false, nil
		}
	}
}

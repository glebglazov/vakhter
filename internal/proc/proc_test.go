package proc

import (
	"os"
	"os/exec"
	"slices"
	"testing"
	"time"
)

func TestArgsOfAChild(t *testing.T) {
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	var args []string
	var err error
	for range 50 { // the child may not have exec'd sleep yet
		if args, err = Args(cmd.Process.Pid); err == nil && slices.Equal(args, []string{"sleep", "30"}) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil || !slices.Equal(args, []string{"sleep", "30"}) {
		t.Fatalf("Args = %q, %v; want [sleep 30]", args, err)
	}
	ppid, err := Parent(cmd.Process.Pid)
	if err != nil || ppid != os.Getpid() {
		t.Fatalf("Parent = %d, %v; want %d", ppid, err, os.Getpid())
	}
}

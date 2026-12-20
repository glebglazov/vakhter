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

// TestHelperSleeps is the child of TestEnvAndUIDOfAChild: a program that is
// not a program of the system, so macOS gives its environment.
func TestHelperSleeps(t *testing.T) {
	if os.Getenv("PROC_HELPER") == "1" {
		time.Sleep(30 * time.Second)
	}
}

func TestEnvAndUIDOfAChild(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperSleeps$")
	cmd.Env = []string{"PROC_HELPER=1", "VAKHTER_SESSION=claude-1"}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	var env []string
	var err error
	for range 50 { // the child may not have exec'd yet
		if env, err = Env(cmd.Process.Pid); err == nil && slices.Contains(env, "VAKHTER_SESSION=claude-1") {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil || !slices.Equal(env, cmd.Env) {
		t.Fatalf("Env = %q, %v; want %q", env, err, cmd.Env)
	}
	if uid, err := UID(cmd.Process.Pid); err != nil || uid != os.Getuid() {
		t.Fatalf("UID = %d, %v; want %d", uid, err, os.Getuid())
	}
	if os.Getuid() != 0 {
		if _, err := Env(1); err == nil {
			t.Fatal("the environment of pid 1 is readable by a user")
		}
	}
}

package proc

import (
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestAProcessEndsAndItsPidIsNotEnough(t *testing.T) {
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	p, err := Find(cmd.Process.Pid)
	if err != nil || !p.Known() || p.Ended() {
		t.Fatalf("Find = %+v, %v, ended %v; want a process that runs", p, err, p.Ended())
	}
	if other := (Process{pid: p.pid, start: p.start - 1}); !other.Ended() {
		t.Error("an earlier process with the same pid counts as running")
	}
	cmd.Process.Kill()
	for end := time.Now().Add(5 * time.Second); !p.Ended(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("a killed process that nobody collected counts as running")
		}
	}
	cmd.Wait()
	if !p.Ended() {
		t.Error("a collected process counts as running")
	}
}

func TestAnExecKeepsTheProcess(t *testing.T) {
	cmd := exec.Command("sh", "-c", "read x; exec sleep 30")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	p, err := Find(cmd.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	in.Write([]byte("go\n"))
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if args, _ := Args(cmd.Process.Pid); len(args) == 2 && args[0] == "sleep" {
			break
		}
		if time.Now().After(end) {
			t.Fatal("no exec")
		}
	}
	if p.Ended() {
		t.Error("a process that ran exec counts as ended")
	}
}

func TestNoProcess(t *testing.T) {
	if p, err := Find(0); err == nil || p.Known() {
		t.Errorf("Find(0) = %+v, %v", p, err)
	}
	if p, err := Find(os.Getpid()); err != nil || !p.Known() {
		t.Errorf("Find(self) = %+v, %v", p, err)
	}
}

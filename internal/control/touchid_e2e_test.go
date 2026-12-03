package control

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/codeid"
	"github.com/glebglazov/vakhter/internal/prompt"
)

// These tests run the real Swift program, built as the test build with a
// software key and no dialog, against the real gateway. The gateway reads the
// real code signature of the process at the end of the socket and compares it
// with the hash that "setup" pinned. The test user stands in for root.

type program struct {
	cmd    *exec.Cmd
	stderr *syncBuffer
	lock   string
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}
func (b *syncBuffer) String() string { b.mu.Lock(); defer b.mu.Unlock(); return b.buf.String() }

// realRig builds the program, pins it, and starts a gateway that takes it. It
// returns the rig and a function that starts the program with more arguments.
func realRig(t *testing.T, tweak ...func(*Config)) (*rig, func(args ...string) *program) {
	t.Helper()
	if testing.Short() {
		t.Skip("builds the Swift program")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(dir, "vakhter-prompt")
	if err := prompt.Build(context.Background(), binary, prompt.BuildOptions{Socket: filepath.Join(dir, "unused.sock"), Test: true}); err != nil {
		t.Skipf("no Swift toolchain: %v", err)
	}
	id, err := codeid.Static(binary)
	if err != nil {
		t.Fatal(err)
	}
	r := macRig(t, func(c *Config) {
		c.PromptBinary, c.Code = binary, nil // nil: the real reader of the peer's code
		for _, f := range tweak {
			f(c)
		}
	})
	if err := os.WriteFile(filepath.Join(r.state, promptPinFile), []byte(id.CDHash+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	start := func(args ...string) *program {
		r.who.Store(int64(r.owner))
		p := &program{stderr: &syncBuffer{}, lock: filepath.Join(dir, "locked")}
		p.cmd = exec.Command(binary, append([]string{"--soft-key", "--key", filepath.Join(dir, "key"), "--lock-file", p.lock, "--socket", r.sock}, args...)...)
		p.cmd.Stderr = p.stderr
		if err := p.cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { p.cmd.Process.Kill(); p.cmd.Wait() })
		return p
	}
	return r, start
}

// enrollReal makes the program's key with a passkey proof, as setup does.
func enrollReal(t *testing.T, r *rig) {
	t.Helper()
	waitFor(t, func() bool { return r.srv.touch.current() != nil })
	s := r.open(r.owner, "touchid.enroll", nil)
	ch := s.challenge()
	if err := r.srv.Prove(ch.Nonce, r.assertion(ch.Nonce)); err != nil {
		t.Fatal(err)
	}
	result[TouchIDEnrolled](t, s)
	if !r.srv.touchIDStatus().Enrolled {
		t.Fatal("the key is not enrolled")
	}
}

func TestTheRealProgramEnrollsAndThenSignsAProofWithNoPhone(t *testing.T) {
	r, start := realRig(t)
	p := start()
	enrollReal(t, r)

	s := r.open(r.owner, "token.issue", IssueArgs{As: "gleb"})
	s.challenge()
	if res := result[IssueResult](t, s); res.Token == "" {
		t.Fatalf("no token\n%s", p.stderr)
	}
	if st := r.srv.touchIDStatus(); !st.Attached || st.Failure != "" {
		t.Fatalf("%+v", st)
	}
}

func TestTheRealProgramHoldsTheAskWhileTheScreenIsLockedAndShowsItOnUnlock(t *testing.T) {
	r, start := realRig(t)
	p := start()
	enrollReal(t, r)

	os.WriteFile(p.lock, nil, 0o600)
	time.Sleep(700 * time.Millisecond) // the program sees the lock
	s := r.open(r.owner, "token.issue", IssueArgs{As: "gleb"})
	s.challenge()
	began := time.Now()
	time.Sleep(1200 * time.Millisecond)
	os.Remove(p.lock)
	if res := result[IssueResult](t, s); res.Token == "" {
		t.Fatalf("no token\n%s", p.stderr)
	}
	if time.Since(began) < 1200*time.Millisecond {
		t.Fatal("the program answered while the screen was locked")
	}
}

func TestTheRealProgramDropsTheDialogWhenThePhoneProvesFirst(t *testing.T) {
	r, start := realRig(t)
	// The program is slow to sign: the enrollment takes 2 s, and so does a proof
	// that nobody cancels. The proof wait is longer than both.
	p := start("--sign-delay-ms", "2000")
	enrollReal(t, r)

	s := r.open(r.owner, "token.issue", IssueArgs{As: "gleb"})
	ch := s.challenge()
	time.Sleep(500 * time.Millisecond) // the program is in its dialog
	if err := r.srv.Prove(ch.Nonce, r.assertion(ch.Nonce)); err != nil {
		t.Fatal(err)
	}
	result[IssueResult](t, s)
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline) && !strings.Contains(p.stderr.String(), "dialog closed before the fingerprint"); {
		time.Sleep(10 * time.Millisecond)
	}
	if !strings.Contains(p.stderr.String(), "dialog closed before the fingerprint") {
		t.Fatalf("stderr: %q", p.stderr)
	}
}

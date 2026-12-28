package secrets

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeOpAccount is an op with one account added. It signs in with a made-up
// session token, and it reads only with that token in OP_SESSION_<user uuid>,
// or with the app integration on. Each call is appended to calls.log.
func fakeOpAccount(t *testing.T, accounts string) (calls func() []string) {
	t.Helper()
	log := filepath.Join(t.TempDir(), "calls.log")
	fakeOp(t, `
echo "$1 biometric=[$OP_BIOMETRIC_UNLOCK_ENABLED]" >> `+log+`
case "$1" in
account) echo '`+accounts+`' ;;
signout) echo "signout session=[$OP_SESSION_UU1]" >> `+log+` ;;
whoami) [ -n "$OP_SESSION_UU1" ] || { echo "account is not signed in" >&2; exit 1; } ;;
signin) echo "password:" >&2; printf 'made-up-session\n' ;;
read)
  if [ "$OP_BIOMETRIC_UNLOCK_ENABLED" = false ] && [ "$OP_SESSION_UU1" != made-up-session ]; then
    echo "not currently signed in, session=$OP_SESSION_UU1" >&2; exit 1
  fi
  printf 'the-value' ;;
esac
`)
	return func() []string {
		b, _ := os.ReadFile(log)
		return strings.Fields(strings.ReplaceAll(string(b), "\n", " "))
	}
}

// oneAccount is as op 2 lists an account added with `op account add`: the
// address has its scheme.
const oneAccount = `[{"url":"https://my.1password.com","shorthand":"me","account_uuid":"AA1","user_uuid":"UU1"}]`

var personal = Source{Name: "personal", Kind: "1password", Account: "my.1password.com"}

func TestOwnerReadWithTheAppOffSignsInOnceAndKeepsTheSessionInMemory(t *testing.T) {
	calls := fakeOpAccount(t, oneAccount)
	t.Setenv("OP_BIOMETRIC_UNLOCK_ENABLED", "false")
	o := &onePassword{}
	for _, ref := range []Reference{"op://V/a/f", "op://V/b/f"} {
		got, err := o.ReadAsOwner(context.Background(), personal, ref)
		if err != nil || got != "the-value" {
			t.Fatalf("%q, %v", got, err)
		}
	}
	signins := 0
	for _, c := range calls() {
		if c == "signin" {
			signins++
		}
	}
	if signins != 1 {
		t.Errorf("op signin ran %d times: %v", signins, calls())
	}
	if !strings.Contains(strings.Join(calls(), " "), "read biometric=[false]") {
		t.Errorf("op read ran with the app integration on: %v", calls())
	}
	if os.Getenv("OP_SESSION_UU1") != "" {
		t.Error("the session leaked into this process's environment")
	}
}

func TestOwnerReadErrorNeverHasTheSession(t *testing.T) {
	// op signs in, then a read fails and echoes the token it was given.
	fakeOp(t, `
case "$1" in
account) echo '`+oneAccount+`' ;;
whoami) exit 1 ;;
signin) printf 'made-up-session' ;;
read) echo "failed with $OP_SESSION_UU1" >&2; exit 1 ;;
esac
`)
	t.Setenv("OP_BIOMETRIC_UNLOCK_ENABLED", "false")
	_, err := (&onePassword{}).ReadAsOwner(context.Background(), personal, "op://V/a/f")
	if err == nil || strings.Contains(err.Error(), "made-up-session") || !strings.Contains(err.Error(), "failed with [session]") {
		t.Fatalf("err = %v", err)
	}
}

// A tmux pane keeps SSH_CONNECTION of the client that made its session, also
// when the owner sits at the Mac. The app decides, not the variable.
func TestOwnerReadUsesTheAppAlsoWithSSHConnectionSet(t *testing.T) {
	calls := fakeOpAccount(t, oneAccount)
	t.Setenv("SSH_CONNECTION", "1.2.3.4 5 6.7.8.9 22")
	t.Setenv("OP_BIOMETRIC_UNLOCK_ENABLED", "")
	got, err := (&onePassword{}).ReadAsOwner(context.Background(), personal, "op://V/a/f")
	if err != nil || got != "the-value" || strings.Join(calls(), " ") != "read biometric=[]" {
		t.Fatalf("%q, %v, %v", got, err, calls())
	}
}

func TestOwnerReadSignsInWhenTheAppCannotServeOp(t *testing.T) {
	// The app answers nothing: with the integration on, op reads fail as signed out.
	log := filepath.Join(t.TempDir(), "log")
	fakeOp(t, `
echo "$1 biometric=[$OP_BIOMETRIC_UNLOCK_ENABLED]" >> `+log+`
case "$1" in
account) echo '`+oneAccount+`' ;;
whoami) exit 1 ;;
signin) printf 'made-up-session' ;;
read) [ "$OP_SESSION_UU1" = made-up-session ] || { echo "[ERROR] not currently signed in" >&2; exit 1; }; printf 'the-value' ;;
esac
`)
	t.Setenv("OP_BIOMETRIC_UNLOCK_ENABLED", "")
	got, err := (&onePassword{}).ReadAsOwner(context.Background(), personal, "op://V/a/f")
	b, _ := os.ReadFile(log)
	if err != nil || got != "the-value" || !strings.Contains(string(b), "signin biometric=[false]") {
		t.Fatalf("%q, %v\n%s", got, err, b)
	}
}

func TestOwnerReadUsesASessionThatOpAlreadyHas(t *testing.T) {
	calls := fakeOpAccount(t, oneAccount)
	t.Setenv("OP_BIOMETRIC_UNLOCK_ENABLED", "false")
	t.Setenv("OP_SESSION_UU1", "made-up-session")
	got, err := (&onePassword{}).ReadAsOwner(context.Background(), personal, "op://V/a/f")
	if err != nil || got != "the-value" || has(calls(), "signin") {
		t.Fatalf("%q, %v, %v", got, err, calls())
	}
}

func has(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func TestOwnerReadNamesTheCommandThatAddsAnAccountToOp(t *testing.T) {
	fakeOpAccount(t, `[]`)
	t.Setenv("OP_BIOMETRIC_UNLOCK_ENABLED", "false")
	_, err := (&onePassword{}).ReadAsOwner(context.Background(), personal, "op://V/a/f")
	if err == nil || !strings.Contains(err.Error(), "op account add --address my.1password.com") {
		t.Fatalf("err = %v", err)
	}
}

func TestTheSessionThatALoadOpenedEndsWithTheLoad(t *testing.T) {
	calls := fakeOpAccount(t, oneAccount)
	t.Setenv("OP_BIOMETRIC_UNLOCK_ENABLED", "false")
	o := &onePassword{}
	if _, err := o.ReadAsOwner(context.Background(), personal, "op://V/a/f"); err != nil {
		t.Fatal(err)
	}
	o.EndOwnerSessions(context.Background())
	if got := strings.Join(calls(), " "); !strings.Contains(got, "signout session=[made-up-session]") {
		t.Fatalf("op signout did not run with the session: %v", got)
	}
	o.EndOwnerSessions(context.Background())
	if n := strings.Count(strings.Join(calls(), " "), "session=[made-up-session]"); n != 1 {
		t.Fatalf("op signout ran %d times", n)
	}
}

func TestASessionThatTheOwnerHadBeforeStays(t *testing.T) {
	calls := fakeOpAccount(t, oneAccount)
	t.Setenv("OP_BIOMETRIC_UNLOCK_ENABLED", "false")
	t.Setenv("OP_SESSION_UU1", "made-up-session")
	o := &onePassword{}
	if _, err := o.ReadAsOwner(context.Background(), personal, "op://V/a/f"); err != nil {
		t.Fatal(err)
	}
	o.EndOwnerSessions(context.Background())
	if got := strings.Join(calls(), " "); strings.Contains(got, "signout") {
		t.Fatalf("the owner's own session was ended: %v", got)
	}
}

// A local terminal that the owner drives from away from the Mac: the app could
// ask for Touch ID, but the integration is off, so op asks for the password.
func TestOwnerReadWithTheIntegrationOffSignsInOnTheTerminalWithNoSSH(t *testing.T) {
	calls := fakeOpAccount(t, oneAccount)
	t.Setenv("OP_BIOMETRIC_UNLOCK_ENABLED", "false")
	var prompt strings.Builder
	o := &onePassword{ownerSession{stdin: strings.NewReader("password\n"), stderr: &prompt}}
	got, err := o.ReadAsOwner(context.Background(), personal, "op://V/a/f")
	if err != nil || got != "the-value" {
		t.Fatalf("%q, %v", got, err)
	}
	if log := strings.Join(calls(), " "); !strings.Contains(log, "signin biometric=[false]") || !strings.Contains(log, "read biometric=[false]") {
		t.Errorf("op did not sign in with the integration off: %v", calls())
	}
	if !strings.Contains(prompt.String(), "password:") {
		t.Errorf("the password prompt did not reach the terminal: %q", prompt.String())
	}
}

// fakeOpWaitingForTouchID is an op whose app read waits for a finger that
// never comes, and which reads after a sign-in with the password.
func fakeOpWaitingForTouchID(t *testing.T) {
	t.Helper()
	fakeOp(t, `
case "$1" in
account) echo '`+oneAccount+`' ;;
whoami) exit 1 ;;
signin) echo "password:" >&2; printf 'made-up-session' ;;
read) [ "$OP_BIOMETRIC_UNLOCK_ENABLED" = false ] || exec sleep 60; printf 'the-value' ;;
esac
`)
	t.Setenv("OP_BIOMETRIC_UNLOCK_ENABLED", "")
}

func TestEnterChangesFromTouchIDToThePasswordForTheWholeLoad(t *testing.T) {
	fakeOpWaitingForTouchID(t)
	var terminal strings.Builder
	presses := 0
	o := &onePassword{ownerSession{
		stdin: strings.NewReader("password\n"), stderr: &terminal, noticeAfter: time.Millisecond,
		enter: func(context.Context) bool { presses++; return true },
	}}
	for _, ref := range []Reference{"op://V/a/f", "op://V/b/f"} {
		got, err := o.ReadAsOwner(context.Background(), personal, ref)
		if err != nil || got != "the-value" {
			t.Fatalf("%q, %v", got, err)
		}
	}
	if presses != 1 {
		t.Errorf("the owner pressed Enter %d times", presses)
	}
	if out := terminal.String(); !strings.Contains(out, "press Enter") || strings.Count(out, "password:") != 1 {
		t.Errorf("terminal: %q", out)
	}
}

func TestAnAnswerOfTheAppEndsTheWaitForEnter(t *testing.T) {
	fakeOp(t, `sleep 0.3; printf 'the-value'`)
	t.Setenv("OP_BIOMETRIC_UNLOCK_ENABLED", "")
	ended := false
	o := &onePassword{ownerSession{
		stderr: io.Discard, noticeAfter: time.Millisecond,
		enter: func(ctx context.Context) bool { <-ctx.Done(); ended = true; return false },
	}}
	got, err := o.ReadAsOwner(context.Background(), personal, "op://V/a/f")
	if err != nil || got != "the-value" || !ended {
		t.Fatalf("%q, %v, the wait ended: %v", got, err, ended)
	}
}

func TestWaitEnterLeavesLaterInputForThePasswordPrompt(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan bool)
	go func() { done <- waitEnter(ctx, r) }()
	cancel()
	if <-done {
		t.Fatal("Enter with no input")
	}
	w.WriteString("password\n")
	buf := make([]byte, 32)
	if n, _ := r.Read(buf); string(buf[:n]) != "password\n" {
		t.Fatalf("the next reader got %q", buf[:n])
	}
	w.WriteString("\n")
	if !waitEnter(context.Background(), r) {
		t.Fatal("Enter was not seen")
	}
}

package secrets

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"
)

const (
	biometricEnv = "OP_BIOMETRIC_UNLOCK_ENABLED"
	sessionEnv   = "OP_SESSION_"

	// NoAppIntegrationEnv in the environment of a program that reads as the
	// owner turns the 1Password app off for its op calls, so op signs in with
	// the account password on the terminal.
	NoAppIntegrationEnv = biometricEnv + "=false"
)

// appNoticeAfter is how long a read waits for the 1Password app before it
// tells the owner how to use the password. An app that is unlocked answers
// sooner, and then the owner sees nothing.
const appNoticeAfter = 2 * time.Second

// AppIntegrationOff says whether the owner switched the 1Password app off for
// op. Nothing else tells before a read if op can reach the app. SSH_CONNECTION
// does not: a tmux pane keeps it from the client that made the session, and
// the app serves op there.
func AppIntegrationOff() bool { return os.Getenv(biometricEnv) == "false" }

// OPAccount is one account that the op CLI knows, as `op account list` says.
type OPAccount struct {
	URL         string `json:"url"` // the address, for example https://my.1password.com
	Email       string `json:"email"`
	Shorthand   string `json:"shorthand"`
	AccountUUID string `json:"account_uuid"`
	UserUUID    string `json:"user_uuid"`
}

// Is says whether the address, email, shorthand or account UUID names this account.
func (a OPAccount) Is(account string) bool {
	return account != "" && (address(a.URL) == address(account) || a.Email == account || a.Shorthand == account || a.AccountUUID == account)
}

// address is a sign-in address with no scheme and no last slash. op lists an
// account that `op account add` added as https://my.1password.com, and a
// policy names it as my.1password.com.
func address(url string) string {
	return strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(url, "https://"), "http://"), "/")
}

// OPAccounts lists the accounts that are added to the op CLI.
func OPAccounts(ctx context.Context) ([]OPAccount, error) {
	cmd := exec.CommandContext(ctx, "op", "account", "list", "--format", "json")
	cmd.Env = withoutEnv(os.Environ(), "OP_SERVICE_ACCOUNT_TOKEN")
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Run(); err != nil {
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return nil, fmt.Errorf("op account list: %s", msg)
		}
		return nil, errors.New("op account list failed")
	}
	var accounts []OPAccount
	if err := json.Unmarshal(out.Bytes(), &accounts); err != nil {
		return nil, errors.New("op account list: the answer is not JSON")
	}
	return accounts, nil
}

// ownerSession is what the owner's reads of one process keep: whether op
// works without the app, and one session token for each account that the
// owner signed in to with a password. The tokens live only in this memory.
// They reach op in its own environment and nowhere else: never an argument,
// a file, a log line or an error.
type ownerSession struct {
	cliOnly  bool              // op runs with the app integration off
	ready    map[string]bool   // accounts that op CLI is signed in to
	tokens   map[string]string // account address -> session token
	userUUID map[string]string // account address -> user UUID, which names the session variable
	// stdin and stderr are the terminal that the password prompt of
	// `op signin` uses. Nil means this process's own.
	stdin  io.Reader
	stderr io.Writer
	// enter waits until the owner presses Enter (true) or ctx ends (false).
	// Nil means this process's own terminal.
	enter       func(ctx context.Context) bool
	noticeAfter time.Duration // zero means appNoticeAfter
	noticed     bool          // the owner knows about Enter
}

// ReadAsOwner reads a reference in the owner's own program. op asks the
// 1Password app first, which uses Touch ID. When op says that no app can sign
// it in, as in a plain SSH session, or when the owner presses Enter, op runs
// with the integration off from then on. The owner then signs in to each
// account once with `op signin`, whose password prompt goes to the terminal.
func (o *onePassword) ReadAsOwner(ctx context.Context, src Source, ref Reference) (string, error) {
	if AppIntegrationOff() {
		o.cliOnly = true
	}
	if !o.cliOnly {
		out, err := o.readWithApp(ctx, src.Account, ref)
		if !errors.Is(err, errUsePassword) && (err == nil || !signedOut(err)) {
			return out, err
		}
		o.cliOnly = true
	}
	if err := o.signIn(ctx, src.Account); err != nil {
		return "", err
	}
	return o.read(ctx, src.Account, ref)
}

// errUsePassword says that the owner pressed Enter in place of Touch ID.
var errUsePassword = errors.New("the owner chose the account password")

// readWithApp reads with the app. The Touch ID window is on the screen of the
// Mac, and the owner may be at another device, so Enter on the terminal stops
// op and gives errUsePassword.
func (o *onePassword) readWithApp(ctx context.Context, account string, ref Reference) (string, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type answer struct {
		value string
		err   error
	}
	read := make(chan answer, 1)
	go func() {
		value, err := o.read(ctx, account, ref)
		read <- answer{value, err}
	}()

	enter := o.enter
	if enter == nil {
		if !isTerminal(os.Stdin) {
			a := <-read
			return a.value, a.err
		}
		enter = func(ctx context.Context) bool { return waitEnter(ctx, os.Stdin) }
	}
	after := o.noticeAfter
	if after == 0 {
		after = appNoticeAfter
	}
	select {
	case a := <-read:
		return a.value, a.err
	case <-time.After(after):
	}
	if !o.noticed {
		o.noticed = true
		fmt.Fprintln(o.terminal(), "Waiting for the 1Password app on the screen of this machine. To type the account password here, press Enter.")
	}
	entered := make(chan bool, 1)
	go func() { entered <- enter(ctx) }()
	select {
	case a := <-read:
		cancel()
		<-entered // the terminal is free again before anything else reads it
		return a.value, a.err
	case pressed := <-entered:
		if pressed {
			cancel()
			<-read
			return "", errUsePassword
		}
		a := <-read
		return a.value, a.err
	}
}

// terminal is where the owner reads the prompts.
func (o *onePassword) terminal() io.Writer {
	if o.stderr != nil {
		return o.stderr
	}
	return os.Stderr
}

// signedOut tells the message of op when it has no session for the account
// and the app cannot give one.
func signedOut(err error) bool {
	msg := strings.ToLower(err.Error())
	for _, s := range []string{"not currently signed in", "not signed in", "no accounts configured", "desktop app", "app integration"} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}

// env is the environment of an op call for one account: the owner's own, with
// no service account token, and in CLI mode the integration off and the
// account's session.
func (o *onePassword) env(account string) []string {
	env := withoutEnv(os.Environ(), "OP_SERVICE_ACCOUNT_TOKEN")
	if !o.cliOnly {
		return env
	}
	env = append(withoutEnv(env, biometricEnv), NoAppIntegrationEnv)
	if tok := o.tokens[account]; tok != "" {
		env = append(env, o.sessionVar(account)+"="+tok)
	}
	return env
}

// sessionVar is the variable that op reads a session token from: its name
// holds the user UUID of the account.
func (o *onePassword) sessionVar(account string) string { return sessionEnv + o.userUUID[account] }

func (o *onePassword) read(ctx context.Context, account string, ref Reference) (string, error) {
	cmd := exec.CommandContext(ctx, "op", "read", "--no-newline", "--account", account, string(ref))
	cmd.Env = o.env(account)
	cmd.WaitDelay = time.Second // a stopped op may leave a child that holds its output
	out, err := runOp(cmd)
	if err != nil {
		// op may echo a session token in a message, so it is cut out.
		if tok := o.tokens[account]; tok != "" {
			err = errors.New(strings.ReplaceAll(err.Error(), tok, "[session]"))
		}
		return "", err
	}
	return out, nil
}

// signIn makes sure that op is signed in to the account, with no app. A
// session that op already has (an OP_SESSION variable of the owner) counts.
// Otherwise `op signin --raw` runs on the owner's terminal and its session
// token goes to this process's memory.
func (o *onePassword) signIn(ctx context.Context, account string) error {
	if o.ready[account] {
		return nil
	}
	whoami := exec.CommandContext(ctx, "op", "whoami", "--account", account)
	whoami.Env = o.env(account)
	if whoami.Run() == nil {
		o.markReady(account, "")
		return nil
	}
	accounts, err := OPAccounts(ctx)
	if err != nil {
		return err
	}
	var acct *OPAccount
	for i := range accounts {
		if accounts[i].Is(account) {
			acct = &accounts[i]
		}
	}
	if acct == nil {
		return fmt.Errorf("the account %s is not added to the op CLI: run op account add --address %s", account, account)
	}
	cmd := exec.CommandContext(ctx, "op", "signin", "--account", account, "--raw")
	cmd.Env = o.env(account)
	cmd.Stdin, cmd.Stderr = o.stdin, o.terminal()
	if cmd.Stdin == nil {
		cmd.Stdin = os.Stdin
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("op signin for %s failed", account)
	}
	tok := strings.TrimSpace(out.String())
	if tok == "" || acct.UserUUID == "" {
		return fmt.Errorf("op signin for %s gave no session", account)
	}
	o.markReady(account, tok)
	o.userUUID[account] = acct.UserUUID
	return nil
}

// EndOwnerSessions signs out of each account that signIn opened a session
// for. A session that op had before, from the owner, stays.
func (o *onePassword) EndOwnerSessions(ctx context.Context) {
	for account := range o.tokens {
		cmd := exec.CommandContext(ctx, "op", "signout", "--account", account)
		cmd.Env = o.env(account)
		cmd.Run() // a session that does not end still expires after 30 idle minutes
		delete(o.tokens, account)
		delete(o.ready, account)
	}
}

func (o *onePassword) markReady(account, token string) {
	if o.ready == nil {
		o.ready, o.tokens, o.userUUID = map[string]bool{}, map[string]string{}, map[string]string{}
	}
	o.ready[account] = true
	if token != "" {
		o.tokens[account] = token
	}
}

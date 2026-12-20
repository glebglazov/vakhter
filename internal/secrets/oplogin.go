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
)

const (
	biometricEnv = "OP_BIOMETRIC_UNLOCK_ENABLED"
	sessionEnv   = "OP_SESSION_"

	// NoAppIntegrationEnv in the environment of a program that reads as the
	// owner turns the 1Password app off for its op calls, so op signs in with
	// the account password on the terminal.
	NoAppIntegrationEnv = biometricEnv + "=false"
)

// AppIntegrationInUse says whether op can reach the owner's 1Password app, so
// that Touch ID signs op in. Over SSH, or with the integration switched off,
// it cannot, and the owner signs in to the op CLI with the account password.
func AppIntegrationInUse() bool {
	return os.Getenv("SSH_CONNECTION") == "" && os.Getenv(biometricEnv) != "false"
}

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
}

// ReadAsOwner reads a reference in the owner's own program. With the app
// integration, op uses the app and Touch ID. Over SSH, or when op says that
// the app cannot sign it in, op runs with the integration off and the owner
// signs in to each account once with `op signin`, whose password prompt goes
// to the owner's terminal.
func (o *onePassword) ReadAsOwner(ctx context.Context, src Source, ref Reference) (string, error) {
	if !AppIntegrationInUse() {
		o.cliOnly = true
	}
	if o.cliOnly {
		if err := o.signIn(ctx, src.Account); err != nil {
			return "", err
		}
	}
	out, err := o.read(ctx, src.Account, ref)
	if err != nil && !o.cliOnly && signedOut(err) {
		o.cliOnly = true
		if err := o.signIn(ctx, src.Account); err != nil {
			return "", err
		}
		out, err = o.read(ctx, src.Account, ref)
	}
	return out, err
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
	cmd.Stdin, cmd.Stderr = o.stdin, o.stderr
	if cmd.Stdin == nil {
		cmd.Stdin = os.Stdin
	}
	if cmd.Stderr == nil {
		cmd.Stderr = os.Stderr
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

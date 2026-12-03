package secrets

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// onePassword reads references of the form op://vault/item/field with `op read`.
// Its owner reads (see oplogin.go) keep session state, so the store of a kind
// is one pointer that lives as long as the process.
type onePassword struct {
	ownerSession
}

func (*onePassword) CheckSource(src Source) error {
	if src.Account == "" {
		return errors.New("account: is required, for example account: my.1password.com")
	}
	return nil
}

func (*onePassword) CheckReference(ref Reference) error {
	if !strings.HasPrefix(string(ref), "op://") {
		return errors.New("a 1Password reference starts with op://")
	}
	return nil
}

// ReadWithZero runs op with the token of a service account. The child env is
// only PATH, HOME=home (op writes its config there) and OP_SERVICE_ACCOUNT_TOKEN.
// --account is not passed: the token already names the account.
func (*onePassword) ReadWithZero(ctx context.Context, _ Source, zero, home string, ref Reference) (string, error) {
	cmd := exec.CommandContext(ctx, "op", "read", "--no-newline", string(ref))
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "OP_SERVICE_ACCOUNT_TOKEN=" + zero}
	out, err := runOp(cmd)
	if err != nil {
		// op may echo its token in a message, so the zero is cut out.
		msg := strings.ReplaceAll(err.Error(), zero, "[secret]")
		return "", errors.New(msg)
	}
	return out, nil
}

// runOp runs a prepared `op read`. A failed read has op's stderr in its error:
// op prints the value only to stdout, and only when the read works.
func runOp(cmd *exec.Cmd) (string, error) {
	var out, stderr bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return "", fmt.Errorf("op read: %s", msg)
		}
		return "", errors.New("op read failed")
	}
	return out.String(), nil
}

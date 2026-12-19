package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/glebglazov/vakhter/internal/callers"
	"github.com/glebglazov/vakhter/internal/control"
)

// tokenWarnBefore is how long before the end of the human token doctor and
// shell-init start to warn.
const tokenWarnBefore = 3 * 24 * time.Hour

// shellInit prints the shell code that a profile evals: the agent shims, then
// the shims, first on PATH, and VAKHTER_TOKEN from the human token file. An
// agent's shell gets no VAKHTER_TOKEN: vakhter run gives it the token of its
// agent session. The code reads the token file itself, so the token is never
// in the output.
func (c *cli) shellInit(ctx context.Context, args []string) error {
	fs, f := newFlags("shell-init")
	as := fs.String("as", "", "the human caller whose token file to use; default: the one token file in your vakhter home")
	names, err := parseMixed(fs, args)
	if err != nil {
		return err
	}
	if len(names) != 1 || (names[0] != "zsh" && names[0] != "bash") {
		return fmt.Errorf("shell-init takes zsh or bash\n%s", usage)
	}
	home := defaultHome()
	if home == "" {
		return fmt.Errorf("shell-init: no home folder")
	}
	// The same code runs in zsh and bash. It removes each folder from PATH
	// before it puts it first, so a second eval adds nothing.
	fmt.Fprintf(c.out, `__vk_p=":${PATH:+$PATH:}"
for __vk_d in %s %s; do
  while [[ $__vk_p == *":$__vk_d:"* ]]; do __vk_p=${__vk_p/":$__vk_d:"/:}; done
  __vk_p=":$__vk_d$__vk_p"
done
__vk_p=${__vk_p#:}
export PATH="${__vk_p%%:}"
unset __vk_p __vk_d
`, shQuote(shimsDir(home)), shQuote(agentShimsDir(home)))
	if agentProcess(os.Environ()) {
		fmt.Fprintln(c.out, "unset VAKHTER_TOKEN")
		return nil
	}
	name, file := c.humanTokenFile(home, *as)
	if file == "" {
		return nil
	}
	fmt.Fprintf(c.out, "export VAKHTER_TOKEN=\"$(cat %s 2>/dev/null)\"\n", shQuote(file))
	c.warnTokenEnd(ctx, f, name, file)
	return nil
}

// humanTokenFile is the token file that shell-init exports: the one of as, or
// the only one there is. With several and no --as it says so and gives none.
func (c *cli) humanTokenFile(home, as string) (name, file string) {
	dir := tokenDir{path: home}
	if as != "" {
		return as, dir.file(as)
	}
	files, _ := filepath.Glob(dir.file("*"))
	files = slices.DeleteFunc(files, func(f string) bool { return strings.HasPrefix(filepath.Base(f), ".") })
	switch len(files) {
	case 0:
		return "", ""
	case 1:
		return strings.TrimSuffix(filepath.Base(files[0]), ".token"), files[0]
	}
	fmt.Fprintf(c.errOut, "vakhter: %s holds several token files: give vakhter shell-init --as NAME\n", home)
	return "", ""
}

// warnTokenEnd tells the person on stderr, as the shell starts, that the
// token in file ends soon or has ended, and how to get a new one. With the
// gateway down it says nothing, and it waits at most a second for it.
func (c *cli) warnTokenEnd(ctx context.Context, f socketFlags, name, file string) {
	if !isSocket(*f.socket) {
		return
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	tokens, err := ask[[]control.TokenInfo](ctx, c, f, "token.list", nil)
	if err != nil {
		return
	}
	id := callers.TokenID(strings.TrimSpace(string(data)))
	i := slices.IndexFunc(tokens, func(t control.TokenInfo) bool { return t.ID == id })
	if i < 0 || tokens[i].Expires == nil {
		return
	}
	if msg := tokenEndText(name, time.Until(*tokens[i].Expires)); msg != "" {
		fmt.Fprintf(c.errOut, "vakhter: %s; get a new one with: %s\n", msg, renewTokenCommand(name))
	}
}

// tokenEndText says when a human token with left to live ends, or "" while
// the end is further away than tokenWarnBefore.
func tokenEndText(name string, left time.Duration) string {
	switch {
	case left <= 0:
		return "the token of " + name + " has ended"
	case left < tokenWarnBefore:
		return fmt.Sprintf("the token of %s ends in %s", name, left.Round(time.Minute))
	}
	return ""
}

// renewTokenCommand gets a new token file for the human caller name, with a
// proof on the phone.
func renewTokenCommand(name string) string { return "vakhter token issue --as " + name }

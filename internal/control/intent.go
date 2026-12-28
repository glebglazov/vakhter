package control

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/glebglazov/vakhter/internal/proc"
)

// An intent is what a command says about itself before it calls a tool: the
// command line, its folder and the reason. vakhter run and vakhter aws
// credentials register one and put its ID in each call. When a call needs an
// approval on use, the owner sees the intent, so they know what asks and why.
// Everything in an intent is the caller's claim, except a command line that
// the gateway read from the kernel itself.
type intent struct {
	token   string // callers.Identity.Key of the token that registered it
	command string // as shellLine gives it
	cut     int    // how many characters of its end are missing
	seen    bool   // the gateway read the command from the kernel
	folder  string
	reason  string
	label   string       // empty: the label of the token counts
	harness string       // empty: the session tells it, or nothing does
	process proc.Process // the command itself; not known when the kernel does not show it
	ends    time.Time
}

// over says that the command of in ended, so an approval of it serves no more
// calls. A command that the gateway cannot see ends with its intent.
func (in intent) over() bool { return in.process.Known() && in.process.Ended() }

const (
	// intentLife is how long an intent serves the calls of its command, when
	// the command does not end before. A restart forgets every intent.
	intentLife = 8 * time.Hour
	// maxIntents keeps a caller that registers in a loop from filling memory.
	maxIntents = 10000
	// The longest reason, folder, label and path that an approval shows.
	reasonLen, folderLen, labelLen, pathLen = 140, 120, 120, 200
	// commandLen is long, for the owner must see all of what they approve.
	commandLen = 4000
)

type intents struct {
	mu sync.Mutex
	m  map[string]intent // by ID
}

func newIntents() *intents { return &intents{m: map[string]intent{}} }

// add keeps in and gives its ID: "i" and 10 hex digits, which a token word
// carries after its '~'.
func (s *intents) add(in intent, now time.Time) (string, error) {
	raw := make([]byte, 5)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	id := "i" + hex.EncodeToString(raw)
	in.ends = now.Add(intentLife)
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range s.m {
		if !now.Before(v.ends) {
			delete(s.m, k)
		}
	}
	if len(s.m) >= maxIntents {
		return "", errors.New("too many intents: try again later")
	}
	s.m[id] = in
	return id, nil
}

// get finds the intent id of the token token. An intent of another token is
// not found, so an ID that leaks to another caller shows nothing.
func (s *intents) get(id, token string, now time.Time) (intent, bool) {
	if id == "" {
		return intent{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	in, ok := s.m[id]
	if !ok || in.token != token || !now.Before(in.ends) {
		return intent{}, false
	}
	return in, true
}

// prepareIntentRegister keeps the intent of a command. The gateway token in
// the arguments says whose intent it is; the arguments are never logged. The
// command line comes from the kernel when the gateway may read it (Linux),
// else from the client, which read it from its own kernel.
func prepareIntentRegister(s *Server, peer Peer, args json.RawMessage) (prepared, error) {
	a, err := decode[IntentArgs](args)
	if err != nil {
		return prepared{}, err
	}
	return immediate(func(*call) (any, error) {
		now := s.cfg.Now()
		who, err := s.cfg.Gateway.Callers.Identify(a.Token, now)
		if err != nil {
			return nil, errors.New("the gateway token is not valid")
		}
		in := intent{token: who.Key, folder: clean(a.Folder, folderLen), reason: clean(a.Reason, reasonLen), label: clean(a.Label, labelLen)}
		if harnessName.MatchString(a.Harness) {
			in.harness = a.Harness
		}
		pid := commandPID(peer.PID, a.Parent)
		in.process, _ = proc.Find(pid)
		argv, seen := argsOf(pid)
		if !seen {
			argv = a.Command
		}
		in.command, in.cut = commandLine(argv)
		in.seen = seen
		id, err := s.intents.add(in, now)
		if err != nil {
			return nil, err
		}
		return IntentResult{ID: id}, nil
	})
}

// harnessName is the form of a harness in a session name and in an intent.
var harnessName = regexp.MustCompile(`^[a-z]{1,16}$`)

// commandPID is the pid of the command: the peer, which becomes the command
// with an exec, or its parent when the peer is a helper that the command
// started, such as vakhter aws credentials. It is 0 when the kernel does not
// tell.
func commandPID(peer int, parent bool) int {
	if peer <= 0 || !parent {
		return max(peer, 0)
	}
	pid, err := proc.Parent(peer)
	if err != nil || pid <= 1 {
		return 0
	}
	return pid
}

// argsOf reads the arguments of a process, when the kernel gives them.
func argsOf(pid int) ([]string, bool) {
	if pid == 0 {
		return nil, false
	}
	argv, err := proc.Args(pid)
	return argv, err == nil && len(argv) > 0
}

// commandLine is the command as the owner knows it. A script runs as its
// interpreter with the script's path after it, so the kernel gives
// ".../Python /opt/homebrew/bin/aws eks get-token"; the owner typed "aws eks
// get-token". The interpreter is dropped and the script is named by its file
// name. It also gives how many characters are missing after commandLen.
func commandLine(argv []string) (line string, cut int) {
	if len(argv) > 1 && interpreter.MatchString(filepath.Base(argv[0])) && !strings.HasPrefix(argv[1], "-") {
		argv = append([]string{filepath.Base(argv[1])}, argv[2:]...)
	}
	line = strings.TrimSpace(strings.Map(func(c rune) rune {
		if c != '\n' && (c == utf8.RuneError || !unicode.IsPrint(c)) {
			return ' '
		}
		return c
	}, strings.ReplaceAll(shellLine(argv), "\r\n", "\n")))
	if r := []rune(line); len(r) > commandLen {
		return string(r[:commandLen]), len(r) - commandLen
	}
	return line, 0
}

// shellLine is argv as a person types it in a shell, with quotes around each
// argument that needs them. Without the quotes, two different commands could
// show as the same line.
func shellLine(argv []string) string {
	out := make([]string, len(argv))
	for i, a := range argv {
		if !plainWord.MatchString(a) {
			a = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		}
		out[i] = a
	}
	return strings.Join(out, " ")
}

// plainWord is an argument that a shell takes as it is.
var plainWord = regexp.MustCompile(`^[A-Za-z0-9_@%+=:,./-]+$`)

// interpreter matches the programs that run a script named by their first
// argument, with or without a version: python3.14, node, ruby, bash.
var interpreter = regexp.MustCompile(`^(?i:python|node|ruby|perl|bun|deno|sh|bash|zsh|dash)[0-9.]*$`)

// clean makes text of a caller safe to show: every character that is not
// printable, a newline too, becomes a space, so the text cannot pass for more
// lines of the request; and it cuts the text to n characters.
func clean(s string, n int) string {
	s = strings.TrimSpace(strings.Map(func(c rune) rune {
		if c == utf8.RuneError || !unicode.IsPrint(c) {
			return ' '
		}
		return c
	}, s))
	if utf8.RuneCountInString(s) > n {
		s = string([]rune(s)[:n-1]) + "…"
	}
	return s
}

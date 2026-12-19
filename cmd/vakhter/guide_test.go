package main

// The guide runner: docs/getting-started.md is the test of the first run.
// It runs each ```sh block of the guide through the journey, in order, and
// matches what the command printed with the ```output block after it, and
// what the phone showed with each ```phone block. A ```yaml block writes a
// file and a ```diff block edits one, as the person does in an editor.
//
// An HTML comment before a block tells the runner what a reader needs no
// word for:
//
//	<!-- journey: skip REASON -->  the block does not run in the test
//	<!-- journey: taps N -->       the phone approves N times while it runs
//	<!-- journey: type TEXT -->    the person types TEXT and Enter
//	<!-- journey: agent -->        each line runs in an agent session
//	<!-- journey: exit N -->       each line exits with N, not 0
//	<!-- journey: file PATH -->    the ```yaml block is the file PATH
//	<!-- journey: edit PATH -->    the ```diff block changes the file PATH
//	<!-- journey: on NAME... -->   the block runs on the machine NAME, a file or
//	                               an edit on each NAME; with no on, the Mac
//	<!-- journey: wait -->         the block runs again until it matches, for
//	                               what the gateway does after the command ends
//
// A ```sh block with no ```output block must print nothing. In a file or an
// edit, each word of Journey.Words is the value of this run.

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

const guidePath = "../../docs/getting-started.md"

// A new user and their agent follow the guide from nothing to calls through
// the gateway. The checks after it are those that a reader cannot see.
func TestGettingStartedGuide(t *testing.T) {
	const (
		githubSecret  = "ghp_journeySecretOfGitHub1"
		exampleSecret = "ex_journeySecretOfExample2"
	)
	guide, err := os.ReadFile(guidePath)
	if err != nil {
		t.Fatal(err)
	}
	j := newJourney(t)
	// What the reader has before the guide starts: the tokens in 1Password,
	// and the APIs that take them.
	j.OP.Set("op://Dev/GitHub/token", githubSecret)
	j.Internet.API("api.github.com", githubSecret)
	j.OP.Set("op://Dev/Example/token", exampleSecret)
	j.Internet.API("api.example.test", exampleSecret)

	if err := runGuide(j, string(guide)); err != nil {
		t.Fatal(err)
	}

	shims := j.Path("~/Library/Application Support/vakhter/shims")
	if path := j.Getenv("PATH"); !strings.HasPrefix(path, j.Path("~/Library/Application Support/vakhter/agent-shims")+":"+shims+":") {
		t.Fatalf("shell-init did not put the shims first on PATH: %s", path)
	}
	// Each API got its secret, and only from the gateway.
	var hosts []string
	for _, c := range j.Internet.Calls() {
		hosts = append(hosts, c.Host)
		if c.Status != 200 {
			t.Errorf("%s%s answered %d to %q", c.Host, c.Path, c.Status, c.Authorization)
		}
	}
	if got := strings.Join(hosts, " "); got != "api.github.com api.github.com api.example.test" {
		t.Errorf("the APIs got calls for %s", got)
	}
	token := j.Getenv("VAKHTER_TOKEN")
	if err := Match(token, "{{token}}"); err != nil {
		t.Fatalf("VAKHTER_TOKEN after shell-init: %v", err)
	}
	logs := map[string]string{"the audit log": j.AuditLog(), "the gateway log": j.GatewayLog()}
	for name, log := range logs {
		for _, secret := range []string{githubSecret, exampleSecret, token} {
			if strings.Contains(log, secret) {
				t.Errorf("%s holds a secret or a token:\n%s", name, log)
			}
		}
		if regexp.MustCompile(placeholders["token"]).MatchString(log) {
			t.Errorf("%s holds a gateway token:\n%s", name, log)
		}
	}
}

// A guide that no longer tells what vakhter does fails: a command with a flag
// that vakhter does not know, and an output that vakhter does not print.
func TestGettingStartedGuideFailsWhenItDrifts(t *testing.T) {
	guide, err := os.ReadFile(guidePath)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ name, old, new, want string }{
		{"a flag", "\nvakhter init\n", "\nvakhter init --starter\n", "exit 1"},
		{"an output", "wrote a starter policy to", "wrote the starter policy to", "output does not match"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if !strings.Contains(string(guide), c.old) {
				t.Fatalf("the guide lacks %q", c.old)
			}
			drifted := strings.Replace(string(guide), c.old, c.new, 1)
			err := runGuide(newJourney(t), drifted)
			if err == nil || !strings.Contains(err.Error(), c.want) || !regexp.MustCompile(`^guide line [0-9]+: vakhter init`).MatchString(err.Error()) {
				t.Fatalf("the drifted guide gave %v, want an error at vakhter init with %q", err, c.want)
			}
		})
	}
}

// guideBlock is one fenced block of the guide, with the directive before it.
type guideBlock struct {
	info string // the info string: sh, output, phone, yaml, diff, ...
	body string
	line int // the line of the opening fence
	do   guideDirective
}

type guideDirective struct {
	skip  bool
	taps  int
	stdin string
	agent bool
	exit  int    // the exit status of each command line
	file  string // the yaml block is this file
	edit  string // the diff block changes this file
	on    string // the names of the machines, with spaces between
	wait  bool
}

var guideDirectiveLine = regexp.MustCompile(`^<!-- journey: (.*) -->$`)

// parseGuide finds the fenced blocks of a Markdown text and the directive
// that each one has.
func parseGuide(md string) ([]guideBlock, error) {
	var blocks []guideBlock
	var next guideDirective
	var hasNext bool
	lines := strings.Split(md, "\n")
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		if m := guideDirectiveLine.FindStringSubmatch(line); m != nil {
			d, err := parseDirective(m[1])
			if err != nil {
				return nil, fmt.Errorf("guide line %d: %w", i+1, err)
			}
			next, hasNext = d, true
			continue
		}
		if !strings.HasPrefix(line, "```") {
			continue
		}
		b := guideBlock{info: strings.TrimSpace(strings.TrimPrefix(line, "```")), line: i + 1}
		var body []string
		for i++; i < len(lines) && lines[i] != "```"; i++ {
			body = append(body, lines[i])
		}
		if i == len(lines) {
			return nil, fmt.Errorf("guide line %d: the block has no closing ```", b.line)
		}
		b.body = strings.Join(body, "\n")
		if hasNext {
			b.do, next, hasNext = next, guideDirective{}, false
		}
		blocks = append(blocks, b)
	}
	return blocks, nil
}

func parseDirective(s string) (guideDirective, error) {
	var d guideDirective
	if strings.HasPrefix(s, "skip ") {
		return guideDirective{skip: true}, nil // the rest is the reason, in any words
	}
	for _, part := range strings.Split(s, ",") {
		word, arg, _ := strings.Cut(strings.TrimSpace(part), " ")
		switch word {
		case "taps":
			n, err := strconv.Atoi(arg)
			if err != nil || n < 1 {
				return d, fmt.Errorf("taps %q: want a count", arg)
			}
			d.taps = n
		case "type":
			d.stdin += arg + "\n"
		case "exit":
			n, err := strconv.Atoi(arg)
			if err != nil {
				return d, fmt.Errorf("exit %q: want a status", arg)
			}
			d.exit = n
		case "agent":
			d.agent = true
		case "file":
			d.file = arg
		case "edit":
			d.edit = arg
		case "on":
			d.on = strings.Join(strings.Fields(arg), " ")
		case "wait":
			d.wait = true
		default:
			return d, fmt.Errorf("no journey directive %q", word)
		}
	}
	return d, nil
}

// runGuide runs the guide on the journey's machine, and says where the guide
// and vakhter first part ways.
func runGuide(j *Journey, md string) error {
	blocks, err := parseGuide(md)
	if err != nil {
		return err
	}
	var words []string
	for w, v := range j.Words {
		words = append(words, w, v)
	}
	fill := strings.NewReplacer(words...)
	for i := 0; i < len(blocks); i++ {
		b := blocks[i]
		on := strings.Fields(b.do.on)
		if len(on) == 0 {
			on = []string{j.machines[0].Name}
		}
		if b.info == "sh" && len(on) > 1 {
			return fmt.Errorf("guide line %d: a sh block runs on one machine, not %d", b.line, len(on))
		}
		j.On(on[0])
		b.body = fill.Replace(b.body)
		switch {
		case b.info == "sh":
			var expect []guideBlock
			for i+1 < len(blocks) && (blocks[i+1].info == "output" || blocks[i+1].info == "phone") {
				i++
				expect = append(expect, blocks[i])
			}
			if b.do.skip {
				continue
			}
			if err := runGuideStep(j, b, expect); err != nil {
				return fmt.Errorf("guide line %d: %w", b.line, err)
			}
		case b.info == "output" || b.info == "phone":
			return fmt.Errorf("guide line %d: an %s block with no sh block before it", b.line, b.info)
		case b.do.file != "":
			for _, m := range on {
				j.On(m)
				j.WriteFile(b.do.file, b.body+"\n")
			}
		case b.do.edit != "":
			var old, new []string
			for _, l := range strings.Split(b.body, "\n") {
				switch {
				case strings.HasPrefix(l, "-"):
					old = append(old, strings.TrimSpace(l[1:]))
				case strings.HasPrefix(l, "+"):
					new = append(new, strings.TrimSpace(l[1:]))
				}
			}
			if len(old) == 0 || len(old) != len(new) {
				return fmt.Errorf("guide line %d: an edit needs a + line for each - line", b.line)
			}
			for _, m := range on {
				j.On(m)
				for k := range old {
					j.Edit(b.do.edit, old[k], new[k])
				}
			}
		case b.do != guideDirective{} && !b.do.skip:
			return fmt.Errorf("guide line %d: a directive on a %s block", b.line, b.info)
		}
	}
	return nil
}

// runGuideStep runs the command lines of one sh block, and matches what they
// and the phone showed.
func runGuideStep(j *Journey, b guideBlock, expect []guideBlock) error {
	var lines []string
	for _, l := range strings.Split(b.body, "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			if b.do.agent {
				if strings.Contains(l, `"`) {
					return fmt.Errorf("%s: an agent line has no double quotes", l)
				}
				l = `claude -p "` + l + `"`
			}
			lines = append(lines, l)
		}
	}
	var phone []string
	want := ""
	for _, e := range expect {
		if e.info == "phone" {
			phone = append(phone, e.body)
		} else {
			want = e.body
		}
	}
	if len(phone) > b.do.taps {
		return fmt.Errorf("%d phone blocks for %d taps", len(phone), b.do.taps)
	}
	if (b.do.taps > 0 || b.do.stdin != "") && len(lines) != 1 {
		return fmt.Errorf("a block with taps or typing has one command, not %d", len(lines))
	}
	if b.do.wait {
		if b.do.taps > 0 || b.do.stdin != "" {
			return errors.New("a block that waits has no taps and no typing")
		}
		var err error
		for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
			if err = runGuideLines(j, b, lines, phone, want); err == nil {
				return nil
			}
		}
		return fmt.Errorf("after 15 s: %w", err)
	}
	return runGuideLines(j, b, lines, phone, want)
}

// runGuideLines runs the command lines of one sh block once.
func runGuideLines(j *Journey, b guideBlock, lines, phone []string, want string) error {
	var out strings.Builder
	for _, l := range lines {
		var r Result
		if b.do.taps > 0 || b.do.stdin != "" {
			p := j.Start(l, b.do.stdin)
			for k := 0; k < b.do.taps; k++ {
				shown := j.Tap()
				if k < len(phone) {
					if err := Match(shown, phone[k]); err != nil {
						return fmt.Errorf("%s: tap %d: %w", l, k+1, err)
					}
				}
			}
			r = p.Wait()
		} else {
			r = j.Run(l)
		}
		if r.Exit != b.do.exit {
			return fmt.Errorf("%s: exit %d:\n%s", l, r.Exit, r.Output)
		}
		if r.Output != "" {
			out.WriteString(strings.TrimRight(r.Output, "\n") + "\n")
		}
	}
	if err := Match(out.String(), want); err != nil {
		return fmt.Errorf("%s: %w", strings.Join(lines, "; "), err)
	}
	return nil
}

// vakhter with no arguments points a new user at doctor and at the guide,
// and the guide is where it says.
func TestVakhterWithNoArgumentsPointsAtDoctorAndTheGuide(t *testing.T) {
	var out strings.Builder
	if err := run(t.Context(), nil, &cli{out: &out}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Run vakhter doctor") || !strings.Contains(out.String(), "docs/getting-started.md") {
		t.Fatalf("vakhter with no arguments says %q", out.String())
	}
	if _, err := os.Stat(guidePath); err != nil {
		t.Fatal(err)
	}
}

package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/glebglazov/vakhter/skills"
)

// skillMark starts the last line of an installed skill. The line holds the
// SHA-256 of the text above it, so a later vakhter knows a file that nobody
// changed, with no list of the old versions. Installed files have these words:
// with other words, vakhter takes each of them for a file of the person.
const skillMark = "<!-- vakhter skill install: sha256 "

func markedSkill(text string) string {
	return fmt.Sprintf("%s\n%s%x -->\n", text, skillMark, sha256.Sum256([]byte(text)))
}

type skillState int

const (
	skillMissing skillState = iota
	skillCurrent
	skillOld   // vakhter wrote it, and this vakhter has another text
	skillOther // a person changed it, or vakhter did not write it
)

func readSkill(file string) (skillState, error) {
	body, err := os.ReadFile(file)
	if errors.Is(err, fs.ErrNotExist) {
		return skillMissing, nil
	} else if err != nil {
		return skillOther, err
	}
	got := string(body)
	// The text with no mark is what another skill installer puts there.
	if got == skills.Vakhter || got == markedSkill(skills.Vakhter) {
		return skillCurrent, nil
	}
	if i := strings.LastIndex(got, "\n"+skillMark); i >= 0 && got == markedSkill(got[:i]) {
		return skillOld, nil
	}
	return skillOther, nil
}

// skillFiles is where the agents of this user look for the skill: the folder
// that many harnesses share, and the one of Claude Code when this user has it.
func skillFiles() ([]string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	parents := []string{filepath.Join(home, ".agents")}
	if claude := filepath.Join(home, ".claude"); isDir(claude) {
		parents = append(parents, claude)
	}
	var files []string
	for _, p := range parents {
		files = append(files, filepath.Join(p, "skills", "vakhter", "SKILL.md"))
	}
	return files, nil
}

func isDir(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.IsDir()
}

// installSkill writes the skill of this program for the agents of this user.
// A file that a person changed stays, and the other folder still gets the
// skill, so that doctor does not name this command again.
func (c *cli) installSkill(args []string) error {
	if len(args) > 0 {
		return errors.New("skill install takes no arguments")
	}
	if isRoot() {
		return errors.New("skill install writes in your own home folder: run it without sudo")
	}
	files, err := skillFiles()
	if err != nil {
		return err
	}
	var kept []string
	done := map[string]bool{}
	for _, file := range files {
		// The folder comes first: a link to it resolves only when it is there.
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			return err
		}
		if done[resolved(file)] {
			continue
		}
		state, err := readSkill(file)
		if err != nil {
			return err
		}
		switch state {
		case skillCurrent:
			fmt.Fprintf(c.out, "%s is up to date\n", file)
		case skillOther:
			kept = append(kept, file)
		default:
			if err := writeSkill(resolved(file)); err != nil {
				return err
			}
			fmt.Fprintf(c.out, "wrote %s\n", file)
		}
		done[resolved(file)] = true
	}
	if len(kept) > 0 {
		return fmt.Errorf("skill install: did not replace %s: a person changed it, or vakhter did not write it. To get the skill of this vakhter, move the file away and run vakhter skill install again", strings.Join(kept, " and "))
	}
	return nil
}

// writeSkill puts the file in place in one step: half a file would look like
// one that a person changed.
func writeSkill(file string) error {
	tmp, err := os.CreateTemp(filepath.Dir(file), ".SKILL-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.WriteString(markedSkill(skills.Vakhter))
	if err := errors.Join(err, tmp.Chmod(0o644), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), file)
}

// checkSkill looks at the installed skill. Only an old one needs a step: a
// person may do without the skill, or keep a text of their own.
func (d *doctor) checkSkill() []finding {
	if isRoot() {
		return []finding{{verdict: skip, detail: "not checked: sudo is not your session"}}
	}
	files, err := skillFiles()
	if err != nil {
		return []finding{{verdict: skip, detail: err.Error()}}
	}
	var out []finding
	seen := map[string]bool{}
	for _, file := range files {
		if seen[resolved(file)] {
			continue
		}
		seen[resolved(file)] = true
		switch state, err := readSkill(file); {
		case err != nil:
			out = append(out, finding{verdict: skip, detail: err.Error()})
		case state == skillCurrent:
			out = append(out, finding{verdict: pass, detail: file})
		case state == skillOld:
			out = append(out, finding{verdict: warn, detail: file + " is from another version of vakhter", fix: "vakhter skill install"})
		case state == skillOther:
			out = append(out, finding{verdict: skip, detail: file + " is not as vakhter wrote it, so its age is not known"})
		}
	}
	if out == nil {
		return []finding{{verdict: skip, detail: "not installed: vakhter skill install teaches your agents to use vakhter"}}
	}
	return out
}

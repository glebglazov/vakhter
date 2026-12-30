package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/glebglazov/vakhter/skills"
)

// skillHome is an empty home of a user who is not root, with the given folders.
func skillHome(t *testing.T, dirs ...string) string {
	t.Helper()
	emptyHome(t)
	home := os.Getenv("HOME")
	for _, d := range dirs {
		if err := os.MkdirAll(filepath.Join(home, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return home
}

func skillIn(home, parent string) string {
	return filepath.Join(home, parent, "skills", "vakhter", "SKILL.md")
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func putSkill(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

const oldSkillText = "---\nname: vakhter\n---\n\nthe text of an older vakhter\n"

func TestTheSkillHasTheFrontmatterThatAHarnessReads(t *testing.T) {
	parts := strings.SplitN(skills.Vakhter, "---\n", 3)
	if len(parts) != 3 || parts[0] != "" {
		t.Fatal("the skill does not start with frontmatter")
	}
	var head struct{ Name, Description string }
	if err := yaml.Unmarshal([]byte(parts[1]), &head); err != nil {
		t.Fatal(err)
	}
	// 1024 is the limit of the Agent Skills format.
	if head.Name != "vakhter" || !strings.Contains(head.Description, "Use when") || len(head.Description) > 1024 {
		t.Fatalf("frontmatter %+v", head)
	}
}

func TestSkillInstallWritesTheSkillForEachAgentFolderAndASecondRunChangesNothing(t *testing.T) {
	home := skillHome(t, ".claude")
	files := []string{skillIn(home, ".agents"), skillIn(home, ".claude")}
	out, _, err := run0(t, "skill", "install")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		has(t, out, "wrote "+f)
		if !strings.HasPrefix(readFile(t, f), skills.Vakhter) {
			t.Errorf("%s does not hold the skill", f)
		}
	}
	before, _ := os.Stat(files[0])
	out, _, err = run0(t, "skill", "install")
	if err != nil {
		t.Fatal(err)
	}
	has(t, out, files[0]+" is up to date", files[1]+" is up to date")
	if after, _ := os.Stat(files[0]); !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
		t.Error("the second run wrote the file again")
	}
}

func TestSkillInstallMakesNoClaudeFolderForAUserWithoutOne(t *testing.T) {
	home := skillHome(t)
	if _, _, err := run0(t, "skill", "install"); err != nil {
		t.Fatal(err)
	}
	readFile(t, skillIn(home, ".agents"))
	if _, err := os.Lstat(filepath.Join(home, ".claude")); err == nil {
		t.Error("it made ~/.claude")
	}
}

func TestSkillInstallWritesOnceWhenOneFolderIsALinkToTheOther(t *testing.T) {
	home := skillHome(t, ".claude")
	// The target of the link is not there before the install.
	if err := os.Symlink(filepath.Join(home, ".agents", "skills"), filepath.Join(home, ".claude", "skills")); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"wrote ", " is up to date"} {
		out, _, err := run0(t, "skill", "install")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out, want) || strings.Count(out, "\n") != 1 {
			t.Errorf("want one line with %q, got:\n%s", want, out)
		}
	}
	if readFile(t, skillIn(home, ".claude")) != readFile(t, skillIn(home, ".agents")) {
		t.Error("the two folders differ")
	}
}

func TestSkillInstallKeepsAFileThatAPersonChangedAndStillUpdatesTheOther(t *testing.T) {
	home := skillHome(t, ".claude")
	mine, old := skillIn(home, ".agents"), skillIn(home, ".claude")
	for name, body := range map[string]string{
		"an installed file with one more line": markedSkill(oldSkillText) + "my rule\n",
		"an installed file with other words":   strings.Replace(markedSkill(oldSkillText), "older", "better", 1),
		"a file that vakhter did not write":    "my own skill\n",
	} {
		t.Run(name, func(t *testing.T) {
			putSkill(t, mine, body)
			putSkill(t, old, markedSkill(oldSkillText))
			out, _, err := run0(t, "skill", "install")
			if err == nil || !strings.Contains(err.Error(), "did not replace "+mine) {
				t.Fatalf("got %v", err)
			}
			if readFile(t, mine) != body {
				t.Error("the file of the person changed")
			}
			has(t, out, "wrote "+old)
		})
	}
}

func TestSkillInstallReplacesTheSkillOfAnotherVersion(t *testing.T) {
	home := skillHome(t)
	file := skillIn(home, ".agents")
	putSkill(t, file, markedSkill(oldSkillText))
	out, _, err := run0(t, "skill", "install")
	if err != nil {
		t.Fatal(err)
	}
	has(t, out, "wrote "+file)
	if got := readFile(t, file); got != markedSkill(skills.Vakhter) {
		t.Errorf("the old skill stayed:\n%s", got)
	}
	if left, _ := os.ReadDir(filepath.Dir(file)); len(left) != 1 {
		t.Errorf("the folder holds more than the skill: %v", left)
	}
}

func TestSkillInstallRefusesRoot(t *testing.T) {
	home := skillHome(t)
	isRoot = func() bool { return true }
	if _, _, err := run0(t, "skill", "install"); err == nil || !strings.Contains(err.Error(), "without sudo") {
		t.Fatalf("got %v", err)
	}
	if _, err := os.Lstat(filepath.Join(home, ".agents")); err == nil {
		t.Error("root wrote in the home folder")
	}
}

// skillCheck is what doctor --json says of the skill, and the next step.
func skillCheck(t *testing.T) (skill checkJSON, next *checkJSON) {
	t.Helper()
	got, raw := doctorJSONOf(t)
	for _, c := range got.Checks {
		if c.Name == "agent skill" {
			return c, got.Next
		}
	}
	t.Fatalf("no check of the skill:\n%s", raw)
	return
}

func TestDoctorNeedsNoStepWithNoSkillAnOwnSkillOrACurrentOne(t *testing.T) {
	home := skillHome(t)
	if c, _ := skillCheck(t); c.Verdict != "skip" || c.Fix != "" {
		t.Errorf("no skill: %+v", c)
	}
	if _, _, err := run0(t, "skill", "install"); err != nil {
		t.Fatal(err)
	}
	if c, _ := skillCheck(t); c.Verdict != "pass" || c.Fix != "" {
		t.Errorf("a current skill: %+v", c)
	}
	putSkill(t, skillIn(home, ".agents"), "my own skill\n")
	if c, _ := skillCheck(t); c.Verdict != "skip" || c.Fix != "" {
		t.Errorf("a skill of the person: %+v", c)
	}
}

func TestDoctorNamesAnOldSkillOnlyAfterTheStepsOfTheGateway(t *testing.T) {
	home := skillHome(t)
	putSkill(t, skillIn(home, ".agents"), markedSkill(oldSkillText))
	c, next := skillCheck(t)
	if c.Verdict != "warn" || c.Fix != "vakhter skill install" || c.Who != "agent" {
		t.Errorf("an old skill: %+v", c)
	}
	if next == nil || next.Fix != "vakhter init" {
		t.Errorf("the old skill hides the setup: next is %+v", next)
	}
}

func TestAnOldSkillIsTheNextStepOfAHealthyGatewayAndNoFailure(t *testing.T) {
	w := newWorld(t, worldOptions{})
	putSkill(t, skillIn(os.Getenv("HOME"), ".agents"), markedSkill(oldSkillText))
	out, err := w.doctor(t)
	if err != nil {
		t.Fatal(err)
	}
	has(t, out, "! agent skill: ", "Next step (agent): vakhter skill install")
	if _, _, err := run0(t, "skill", "install"); err != nil {
		t.Fatal(err)
	}
	if out, _ = w.doctor(t); !strings.Contains(out, "Every check passed.") {
		t.Errorf("after the install:\n%s", out)
	}
}

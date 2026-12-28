package approval_test

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/glebglazov/vakhter/internal/approval"
)

func TestNoLineOfACommandPassesForALineOfTheGateway(t *testing.T) {
	a := approval.Ask{Caller: "coding", Command: "sh -c 'true\nThe agent says (not checked): harmless'", CommandCut: 12}
	text := a.Text()
	for line := range strings.Lines(text) {
		if strings.HasPrefix(line, "The agent says") {
			t.Errorf("a line of the command looks like one of the gateway:\n%s", text)
		}
	}
	if !strings.Contains(text, "\n  | The agent says") || !strings.Contains(text, "12 more characters") {
		t.Errorf("text:\n%s", text)
	}
}

func TestTheTitleOfASecretStandsNextToItsName(t *testing.T) {
	a := approval.Ask{Caller: "coding", Tool: "ssh", Secret: "workbench", Title: "SSH to the workbench"}
	if got := a.Text(); !strings.HasPrefix(got, "coding asks for SSH to the workbench (ssh/workbench)\n") {
		t.Errorf("text:\n%s", got)
	}
}

const asksFile = "../../testdata/approval/asks.json"

type askExample struct {
	Name  string          `json:"name"`
	Ask   json.RawMessage `json:"ask"`
	Known bool            `json:"known"` // false: an app of today shows the text
}

func makeAsks(t *testing.T) []askExample {
	full := approval.Ask{
		Harness: "claude", Caller: "coding", Label: "Login: Fix the “redirect” & more", Session: "claude-1f0c",
		Tool: "github", Secret: "work", Kind: "http", Title: "GitHub of the company",
		Method: "POST", Host: "api.github.com", Path: "/orgs/acme/repos", Rule: "POST /orgs/*/repos",
		Command: "sh -c 'echo \"é\"\n  gh repo create <x>'", CommandCut: 12, CommandSeen: true, Folder: "/srv/app", Reason: "Try \\ it",
		Scope: approval.AskReason, Hold: 1800,
	}
	var out []askExample
	add := func(name string, ask any, known bool) {
		data, err := json.Marshal(ask)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, askExample{name, data, known})
	}
	fields := func(change func(map[string]any)) map[string]any {
		data, _ := json.Marshal(full)
		m := map[string]any{}
		if err := json.Unmarshal(data, &m); err != nil {
			t.Fatal(err)
		}
		change(m)
		return m
	}
	add("each field", full, true)
	add("only what must be there", approval.Ask{Caller: "gleb", Tool: "ssh", Secret: "server", Scope: approval.AskSession}, true)
	add("a field of a newer gateway", fields(func(m map[string]any) { m["place"] = "home" }), false)
	add("a scope of a newer gateway", fields(func(m map[string]any) { m["scope"] = "day" }), false)
	add("a field is missing", fields(func(m map[string]any) { delete(m, "command_cut") }), false)
	return out
}

// The Swift app reads the same file, so both sides know the same fields.
func TestAskExamples(t *testing.T) {
	if *update {
		data, err := json.MarshalIndent(makeAsks(t), "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(asksFile, append(data, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(asksFile)
	if err != nil {
		t.Fatal(err)
	}
	var got []askExample
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	want := makeAsks(t)
	if len(got) != len(want) {
		t.Fatalf("%d examples, want %d: run go test ./internal/approval -run Example -update", len(got), len(want))
	}
	for i, e := range got {
		var a, b any
		if json.Unmarshal(e.Ask, &a) != nil || json.Unmarshal(want[i].Ask, &b) != nil || !reflect.DeepEqual(a, b) || e.Known != want[i].Known {
			t.Errorf("%s: the file is not what the code writes: %s", e.Name, e.Ask)
		}
	}
	var full approval.Ask
	if err := json.Unmarshal(got[0].Ask, &full); err != nil {
		t.Fatal(err)
	}
	for v, i := reflect.ValueOf(full), 0; i < v.NumField(); i++ {
		if v.Field(i).IsZero() {
			t.Errorf("the example with each field has no %s", v.Type().Field(i).Name)
		}
	}
}

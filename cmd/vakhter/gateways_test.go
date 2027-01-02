package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/control"
	"github.com/glebglazov/vakhter/internal/upgrade"
)

func TestCompareGateways(t *testing.T) {
	day := func(d int) time.Time { return time.Date(2026, 12, d, 12, 0, 0, 0, time.UTC) }
	old := control.Program{Commit: "aaaaaaaaaa", Time: day(1)}
	newer := control.Program{Commit: "bbbbbbbbbb", Time: day(2)}
	dirty := control.Program{Commit: "cccccccccc", Time: day(3), Modified: true}
	now := day(10)
	good := control.GatewayState{Program: newer, Policy: 5, PolicyFiles: "p5", Roster: 3, RosterHash: "r3"}
	with := func(change func(*control.GatewayState)) control.GatewayState {
		g := good
		change(&g)
		return g
	}
	upToDate := "up to date (commit bbbbbbb of " + newer.Time.Local().Format(time.DateTime) + ", policy version 5"
	for _, c := range []struct {
		name   string
		states []control.GatewayState
		cli    control.Program
		want   []string // the start of each line
	}{
		{"all new", []control.GatewayState{good, good}, newer, []string{"up to date (commit bbbbbbb", "up to date"}},
		{"an old program", []control.GatewayState{good, with(func(g *control.GatewayState) { g.Program = old })}, old,
			[]string{"up to date", "old program (commit aaaaaaa"}},
		{"the command is newer than every gateway", []control.GatewayState{with(func(g *control.GatewayState) { g.Program = old })}, newer,
			[]string{"old program"}},
		{"changes in no commit make nobody old", []control.GatewayState{with(func(g *control.GatewayState) { g.Program = dirty }), good}, dirty,
			[]string{"a program with changes that are in no commit", "up to date"}},
		{"a build outside git", []control.GatewayState{with(func(g *control.GatewayState) { g.Program = control.Program{} })}, control.Program{},
			[]string{"a program with no commit in it"}},
		{"an old policy", []control.GatewayState{good, with(func(g *control.GatewayState) { g.Policy, g.PolicyFiles = 4, "p4" })}, newer,
			[]string{"up to date", "old policy (version 4, the newest is 5)"}},
		{"a split policy", []control.GatewayState{good, with(func(g *control.GatewayState) { g.PolicyFiles = "other" })}, newer,
			[]string{"another policy with the same version 5", "another policy with the same version 5"}},
		{"changes on one gateway", []control.GatewayState{good, with(func(g *control.GatewayState) { g.PolicyLocal = true })}, newer,
			[]string{"up to date", "policy changes that run only there, on top of version 5; the rest is up to date (commit bbbbbbb"}},
		{"an old roster", []control.GatewayState{good, with(func(g *control.GatewayState) { g.Roster, g.RosterHash = 2, "r2" })}, newer,
			[]string{"up to date", "old roster (version 2, the newest is 3)"}},
		{"a gateway CA that waits", []control.GatewayState{with(func(g *control.GatewayState) { g.CAWaits = new(false) }), with(func(g *control.GatewayState) { g.CAWaits = new(true) }), good}, newer,
			[]string{upToDate + ", no gateway CA waits)", "a new gateway CA waits", upToDate + ")"}},
		{"a root that waits, and a CA that lacks a host", []control.GatewayState{with(func(g *control.GatewayState) { g.RootsWait = true }), with(func(g *control.GatewayState) { g.CALacks = true })}, newer,
			[]string{"the root of an iPhone or iPad waits: run vakhter ca trust there", "calls to new hosts fail until an iPhone or iPad signs its CA"}},
		{"secrets that are not loaded", []control.GatewayState{with(func(g *control.GatewayState) { g.NotLoaded = 1 }), with(func(g *control.GatewayState) { g.NotLoaded = 3 })}, newer,
			[]string{"1 secret is not loaded: run vakhter doctor there", "3 secrets are not loaded: run vakhter doctor there"}},
		{"secrets of a source", []control.GatewayState{
			with(func(g *control.GatewayState) { g.SecretsFrom, g.SecretsSame = "mac", new(true) }),
			with(func(g *control.GatewayState) { g.SecretsFrom, g.SecretsSame = "mac", new(false) }),
			with(func(g *control.GatewayState) { g.SecretsFrom = "mac" })}, newer,
			[]string{upToDate + ", secrets in sync with mac)", "secrets differ from mac: run vakhter secrets load --refresh and vakhter secrets sync on mac", upToDate + ")"}},
		{"lead gateways that differ", []control.GatewayState{
			with(func(g *control.GatewayState) { g.Name, g.SecretsFrom, g.SecretsSame = "laptop", "mac", new(false) }),
			with(func(g *control.GatewayState) { g.Name, g.SecretsFrom, g.SecretsSame = "mac", "laptop", new(false) }),
			with(func(g *control.GatewayState) { g.Name, g.SecretsFrom, g.SecretsSame = "server", "mac", new(false) })}, newer,
			[]string{
				"secrets differ from mac: run vakhter secrets load --refresh and vakhter secrets sync on one of the two;",
				"secrets differ from laptop: run vakhter secrets load --refresh and vakhter secrets sync on one of the two;",
				"secrets differ from mac: run vakhter secrets load --refresh and vakhter secrets sync on mac;"}},
		{"requests on the phone", []control.GatewayState{with(func(g *control.GatewayState) { g.Requests = 1 }), with(func(g *control.GatewayState) { g.Requests = 2 })}, newer,
			[]string{"1 request waits for your approval", "2 requests wait for your approval"}},
		{"many wrong codes", []control.GatewayState{good, with(func(g *control.GatewayState) { g.CompareWarnings = 1 })}, newer,
			[]string{"up to date", "somebody may guess secrets there: run vakhter status there"}},
		{"a policy that waits", []control.GatewayState{good, with(func(g *control.GatewayState) { g.PolicyWaits = true })}, newer,
			[]string{"up to date", "a policy change waits for approval: run vakhter policy approve there"}},
		{"a certificate of the approval page", []control.GatewayState{
			with(func(g *control.GatewayState) { g.PageCertEnds = now.Add(14 * 24 * time.Hour) }),
			with(func(g *control.GatewayState) { g.PageCertEnds = now.Add(9*24*time.Hour + time.Hour) }),
			with(func(g *control.GatewayState) { g.PageCertEnds = now.Add(-time.Hour) })}, newer,
			[]string{"up to date", "the approval certificate ends in 9 days: run sudo vakhter doctor --fix there", "the approval certificate ended: run sudo"}},
		{"two problems", []control.GatewayState{with(func(g *control.GatewayState) { g.NotLoaded, g.PolicyWaits = 2, true })}, newer,
			[]string{"2 secrets are not loaded: run vakhter doctor there; a policy change waits"}},
		{"a problem does not hide what is fine", []control.GatewayState{
			with(func(g *control.GatewayState) { g.CAWaits, g.RootsWait = new(true), true }),
			with(func(g *control.GatewayState) { g.CAWaits, g.Program = new(false), old }),
			with(func(g *control.GatewayState) {
				g.Policy, g.PolicyFiles, g.SecretsFrom, g.SecretsSame = 4, "p4", "mac", new(true)
			})}, newer,
			[]string{
				"a new gateway CA waits, and calls to its new hosts fail: run vakhter ca trust there; the root of an iPhone or iPad waits: run vakhter ca trust there; the rest is " + upToDate + ")",
				"old program (commit aaaaaaa of " + old.Time.Local().Format(time.DateTime) + ", the newest is commit bbbbbbb of " + newer.Time.Local().Format(time.DateTime) + "); the rest is up to date (policy version 5, no gateway CA waits)",
				"old policy (version 4, the newest is 5); the rest is up to date (commit bbbbbbb of " + newer.Time.Local().Format(time.DateTime) + ", secrets in sync with mac)"}},
		{"a release on its way", []control.GatewayState{
			with(func(g *control.GatewayState) { g.Release, g.Upgrade = 4, &upgrade.Result{Release: 3, Roster: 3} }),
			with(func(g *control.GatewayState) { g.Release, g.Upgrade = 3, &upgrade.Result{Release: 3, Roster: 3} }),
			with(func(g *control.GatewayState) { g.Release, g.Upgrade = 4, &upgrade.Result{Release: 4, Roster: 3} })}, newer,
			[]string{"release 4 is not installed yet", "release 4 is not there yet", "up to date"}},
		{"an upgrade that went back to a program that does not tell its release", []control.GatewayState{
			with(func(g *control.GatewayState) { g.Release = 4 }),
			with(func(g *control.GatewayState) {
				g.Upgrade = &upgrade.Result{Release: 4, Roster: 3, Outcome: upgrade.WentBack, Reason: "x"}
			})}, newer,
			[]string{"up to date", "release 4 () did not start, so the old program runs again: x; the rest"}},
		{"an old program does not tell its release", []control.GatewayState{
			with(func(g *control.GatewayState) { g.Release = 4 }),
			with(func(g *control.GatewayState) { g.Program = old })}, newer,
			[]string{"up to date", "old program (" + programLine(old) + ", the newest is " + programLine(newer) + "); the rest"}},
		{"a staged policy that is not valid", []control.GatewayState{with(func(g *control.GatewayState) { g.StagedBroken = true })}, newer,
			[]string{"a policy change was staged there, and vakhter cannot read it"}},
		{"never paired", []control.GatewayState{{Error: "it is not paired", Unpaired: true}}, newer, []string{"it is not paired"}},
		{"no answer", []control.GatewayState{good, {Error: "no answer in 5s"}, {Error: "too old", Old: true}}, newer,
			[]string{"up to date", "unknown: no answer in 5s", "old program: too old"}},
	} {
		got := compareGateways(c.states, c.cli, now)
		for i, want := range c.want {
			if !strings.HasPrefix(got[i].text, want) || got[i].fine != (strings.HasPrefix(want, "up to date")) {
				t.Errorf("%s, gateway %d: %q, want %q", c.name, i, got[i].text, want)
			}
		}
	}
}

// The app has its own words for the same states, in VakhterKit. Both read these
// examples, so neither can call a computer up to date when the other does not.
func TestStatusAndTheAppAgreeOnEachComputer(t *testing.T) {
	var all []struct {
		Name      string             `json:"name"`
		Now       time.Time          `json:"now"`
		Computers []control.AppState `json:"computers"`
		Want      []struct{ CLI, App string }
	}
	b, err := os.ReadFile("../../testdata/status/computers.json")
	if err == nil {
		err = json.Unmarshal(b, &all)
	}
	if err != nil || len(all) < 20 {
		t.Fatalf("%d examples, %v", len(all), err)
	}
	for _, c := range all {
		var states []control.GatewayState
		for _, a := range c.Computers {
			if a.State.NotLoaded != len(a.NotLoaded) {
				t.Errorf("%s: %s names %d secrets and counts %d", c.Name, a.State.Name, len(a.NotLoaded), a.State.NotLoaded)
			}
			states = append(states, a.State)
		}
		for i, line := range compareGateways(states, control.Program{}, c.Now) {
			want := c.Want[i]
			if !strings.HasPrefix(line, want.CLI) {
				t.Errorf("%s, %s: %q, want %q", c.Name, states[i].Name, line, want.CLI)
			}
			if fine := strings.HasPrefix(line, "up to date"); fine != (want.App == "up to date") {
				t.Errorf("%s, %s: status says %q, and the app %q", c.Name, states[i].Name, line, want.App)
			}
		}
	}
}

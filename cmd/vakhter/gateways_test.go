package main

import (
	"strings"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/control"
)

func TestCompareGateways(t *testing.T) {
	day := func(d int) time.Time { return time.Date(2026, 12, d, 12, 0, 0, 0, time.UTC) }
	old := control.Program{Commit: "aaaaaaaaaa", Time: day(1)}
	new := control.Program{Commit: "bbbbbbbbbb", Time: day(2)}
	dirty := control.Program{Commit: "cccccccccc", Time: day(3), Modified: true}
	good := control.GatewayState{Program: new, Policy: 5, PolicyFiles: "p5", Roster: 3, RosterHash: "r3"}
	with := func(change func(*control.GatewayState)) control.GatewayState {
		g := good
		change(&g)
		return g
	}
	for _, c := range []struct {
		name   string
		states []control.GatewayState
		cli    control.Program
		want   []string // the start of each line
	}{
		{"all new", []control.GatewayState{good, good}, new, []string{"up to date (commit bbbbbbb", "up to date"}},
		{"an old program", []control.GatewayState{good, with(func(g *control.GatewayState) { g.Program = old })}, old,
			[]string{"up to date", "old program (commit aaaaaaa"}},
		{"the command is newer than every gateway", []control.GatewayState{with(func(g *control.GatewayState) { g.Program = old })}, new,
			[]string{"old program"}},
		{"changes in no commit make nobody old", []control.GatewayState{with(func(g *control.GatewayState) { g.Program = dirty }), good}, dirty,
			[]string{"a program with changes that are in no commit", "up to date"}},
		{"a build outside git", []control.GatewayState{with(func(g *control.GatewayState) { g.Program = control.Program{} })}, control.Program{},
			[]string{"a program with no commit in it"}},
		{"an old policy", []control.GatewayState{good, with(func(g *control.GatewayState) { g.Policy, g.PolicyFiles = 4, "p4" })}, new,
			[]string{"up to date", "old policy (version 4, the newest is 5)"}},
		{"a split policy", []control.GatewayState{good, with(func(g *control.GatewayState) { g.PolicyFiles = "other" })}, new,
			[]string{"another policy with the same version 5", "another policy with the same version 5"}},
		{"changes on one gateway", []control.GatewayState{good, with(func(g *control.GatewayState) { g.PolicyLocal = true })}, new,
			[]string{"up to date", "policy changes that run only there"}},
		{"an old roster", []control.GatewayState{good, with(func(g *control.GatewayState) { g.Roster, g.RosterHash = 2, "r2" })}, new,
			[]string{"up to date", "old roster (version 2, the newest is 3)"}},
		{"no answer", []control.GatewayState{good, {Error: "no answer in 5s"}, {Error: "too old", Old: true}}, new,
			[]string{"up to date", "unknown: no answer in 5s", "old program: too old"}},
	} {
		got := compareGateways(c.states, c.cli)
		for i, want := range c.want {
			if !strings.HasPrefix(got[i], want) {
				t.Errorf("%s, gateway %d: %q, want %q", c.name, i, got[i], want)
			}
		}
	}
}

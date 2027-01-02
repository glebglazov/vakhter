package main

import (
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/glebglazov/vakhter/internal/control"
	"github.com/glebglazov/vakhter/internal/secrets"
	"github.com/glebglazov/vakhter/internal/upgrade"
)

// upGateway is an upgradeGateway that also has a policy change and secrets to
// wait for, and that answers a batch with done.
func upGateway(t *testing.T, states []control.GatewayState, waiting []string, needs control.NeedsResult, done control.UpResult) *upgradeGateway {
	t.Helper()
	g := newUpgradeGateway(t, states, map[string]upgrade.Result{"mac": {Release: 4, Outcome: upgrade.Installed}})
	g.more = func(r control.Request) any {
		switch r.Op {
		case "status":
			return control.Status{Name: "mac", Roster: &control.RosterStatus{}, Waiting: waiting}
		case "secrets.needs":
			return needs
		}
		var a control.UpArgs
		json.Unmarshal(r.Args, &a)
		if a.Release != nil {
			g.sign(a.Release)
		}
		return done
	}
	return g
}

func (g *upgradeGateway) offered(t *testing.T) control.UpArgs {
	t.Helper()
	all := g.asked("up.offer")
	if len(all) != 1 {
		t.Fatalf("%d offers, want one", len(all))
	}
	var a control.UpArgs
	if err := json.Unmarshal(all[0].Args, &a); err != nil {
		t.Fatal(err)
	}
	return a
}

func TestUpOffersAllThatWaitsInOneBatch(t *testing.T) {
	repo, commits := newRepository(t, "First", "Second")
	no := false
	server := computer("server", commits[0])
	server.NotLoaded, server.OwnerNotLoaded, server.SecretsFrom, server.SecretsSame = 2, 1, "mac", &no
	other := computer("laptop", commits[0])
	other.SecretsFrom, other.SecretsSame = "mac", &no
	g := upGateway(t, []control.GatewayState{computer("mac", commits[0]), server, other}, []string{"+ tool: new"}, twoSources, control.UpResult{
		Policy: &control.StageResult{Applied: true, Version: 7, Loaded: map[string]int{"personal": 3}}, Sent: []string{"server"}, Release: 4,
	})
	asked := fakeOwnerSession(t, map[secrets.Reference]bool{"op://Private/jira/token": true})
	upgradeWait = 1 // server and laptop do not answer in this test
	out, errOut, err := runCLI(g.fakeGateway, "up", "--from", repo, "--no-testflight")

	a := g.offered(t)
	if a.Release == nil || a.Release.Commit != commits[1] || !maps.Equal(a.Behind, map[string]int{"server": 1}) || a.Refresh {
		t.Errorf("offered %+v", a)
	}
	if len(a.Values) != 1 || a.Values[0].Reference != "op://Gateway/gh/token" {
		t.Errorf("offered the values of %d references", len(a.Values))
	}
	for target, f := range a.Release.Files {
		if int64(len(g.files[target])) != f.Size {
			t.Errorf("the gateway lacks the program for %s", target)
		}
	}
	if (*asked)[len(*asked)-1] != "end" {
		t.Error("the 1Password session stays open")
	}
	if err == nil || !strings.Contains(err.Error(), "1 secrets were not read") {
		t.Errorf("a secret was not read, and the command says: %v", err)
	}
	for _, want := range []string{"policy version 7 is signed", "3 secrets loaded", "the secrets go to server", "Release 4 is signed"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	for _, want := range []string{"jira/you", "laptop holds other secrets than mac", "reads source work itself"} {
		if !strings.Contains(errOut, want) {
			t.Errorf("no %q in:\n%s", want, errOut)
		}
	}
	if strings.Contains(out+errOut, "S3CRET") {
		t.Error("a value is printed")
	}
}

func TestUpSaysWhenNothingWaits(t *testing.T) {
	repo, commits := newRepository(t, "First")
	g := upGateway(t, []control.GatewayState{computer("mac", commits[0])}, nil, control.NeedsResult{}, control.UpResult{})
	fakeOwnerSession(t, nil)
	out, _, err := runCLI(g.fakeGateway, "up", "--from", repo)
	if a := g.offered(t); err != nil || a.Release != nil || a.Values != nil || !strings.Contains(out, "nothing waits") {
		t.Errorf("%v %+v\n%s", err, a, out)
	}
}

// Each of these is a reason why "nothing waits" would be wrong, although the
// gateway asked for no approval.
func TestUpDoesNotSayThatNothingWaitsWhen(t *testing.T) {
	no := false
	for name, c := range map[string]struct {
		after func(mac, server *control.GatewayState)
		left  []string
		want  string
	}{
		"a gateway is off":                {func(_, g *control.GatewayState) { *g = control.GatewayState{Name: "server", Error: "no answer in 5s"} }, nil, "server: unknown: no answer in 5s"},
		"a request waits here":            {func(g, _ *control.GatewayState) { g.Requests = 1 }, nil, "mac: 1 request waits"},
		"a secret is missing there":       {func(_, g *control.GatewayState) { g.NotLoaded = 1 }, nil, "server: 1 secret is not loaded"},
		"a policy waits there":            {func(_, g *control.GatewayState) { g.PolicyWaits = true }, nil, "server: a policy change waits"},
		"a gateway has the old policy":    {func(g, _ *control.GatewayState) { g.Policy = 2 }, nil, "server: old policy"},
		"the values differ":               {func(_, g *control.GatewayState) { g.SecretsFrom, g.SecretsSame = "mac", &no }, nil, "server: secrets differ from mac"},
		"nobody could compare the values": {func(_, g *control.GatewayState) { g.SecretsFrom = "mac" }, nil, "server: nobody could compare its secrets with mac"},
		"a send is on its way":            {func(_, _ *control.GatewayState) {}, []string{"server"}, "still on their way to server"},
	} {
		t.Run(name, func(t *testing.T) {
			g := upGateway(t, []control.GatewayState{computer("mac", "aaaaaaaaaa"), computer("server", "aaaaaaaaaa")}, nil, control.NeedsResult{}, control.UpResult{})
			more := g.more
			g.more = func(r control.Request) any {
				switch r.Op {
				case "status":
					return control.Status{Name: "mac", Roster: &control.RosterStatus{}, SendsLeft: c.left}
				case "up.offer": // it became so after the first answers
					c.after(&g.states[0], &g.states[1])
				}
				return more(r)
			}
			fakeOwnerSession(t, nil)
			out, _, err := runCLI(g.fakeGateway, "up", "--no-release")
			if err != nil || strings.Contains(out, "nothing waits") || !strings.Contains(out, c.want) {
				t.Errorf("%v, no %q in:\n%s", err, c.want, out)
			}
		})
	}
}

// A compare of values that differ counts as a wrong code, so up makes one only.
func TestUpComparesValuesThatDifferOnlyOnce(t *testing.T) {
	no := false
	server := computer("server", "")
	server.SecretsFrom, server.SecretsSame = "mac", &no
	g := upGateway(t, []control.GatewayState{computer("mac", ""), server}, nil, control.NeedsResult{}, control.UpResult{})
	fakeOwnerSession(t, nil)
	out, _, err := runCLI(g.fakeGateway, "up", "--no-release")
	compared := 0
	for _, r := range g.asked("gateways") {
		if strings.Contains(string(r.Args), "true") {
			compared++
		}
	}
	if err != nil || compared != 1 || !strings.Contains(out, "server: ") || !strings.Contains(out, "secrets differ from mac") {
		t.Errorf("%v, %d compares\n%s", err, compared, out)
	}
}

// Both lack the secret, so they are the same, and the other one needs it too.
func TestUpCountsWhatAGatewayLacksAlsoWhenItIsTheSame(t *testing.T) {
	yes := true
	server := computer("server", "")
	server.OwnerNotLoaded, server.SecretsFrom, server.SecretsSame = 1, "mac", &yes
	g := upGateway(t, []control.GatewayState{computer("mac", ""), server}, nil, control.NeedsResult{}, control.UpResult{Sent: []string{"server"}})
	fakeOwnerSession(t, nil)
	runCLI(g.fakeGateway, "up", "--no-release")
	if a := g.offered(t); a.Behind["server"] != 1 {
		t.Errorf("offered %+v", a)
	}
}

// One secret that 1Password did not give is one failure, not two.
func TestUpCountsASecretThatWasNotReadOnce(t *testing.T) {
	g := upGateway(t, []control.GatewayState{computer("mac", "")}, []string{"+ tool: new"}, twoSources, control.UpResult{
		Policy: &control.StageResult{Applied: true, Version: 7, Failed: []string{"jira/you (op://Private/jira/token in personal): read by the owner"}},
	})
	fakeOwnerSession(t, map[secrets.Reference]bool{"op://Private/jira/token": true})
	_, errOut, err := runCLI(g.fakeGateway, "up", "--no-release")
	if err == nil || strings.Contains(err.Error(), "did not load") || !strings.Contains(err.Error(), "1 secrets were not read") || strings.Contains(errOut, "not loaded, and not sent") {
		t.Errorf("%v\n%s", err, errOut)
	}
}

// A value that the gateway did not take is named, and the command fails.
func TestUpTellsWhichSecretTheGatewayDidNotTake(t *testing.T) {
	line := "ssh/a (op://Private/a/private_key in personal): the private key is another one"
	for name, done := range map[string]control.UpResult{
		"with a policy": {Policy: &control.StageResult{Applied: true, Version: 7, Failed: []string{line}}},
		"alone":         {Load: &control.LoadResult{Failed: []string{line}}},
	} {
		t.Run(name, func(t *testing.T) {
			g := upGateway(t, []control.GatewayState{computer("mac", "")}, nil, control.NeedsResult{}, done)
			fakeOwnerSession(t, nil)
			out, errOut, err := runCLI(g.fakeGateway, "up", "--no-release")
			if err == nil || !strings.Contains(err.Error(), "1 secrets did not load") || !strings.Contains(errOut, line) || strings.Contains(out, "nothing waits") || strings.Contains(out, "secrets loaded") {
				t.Errorf("%v\n%s%s", err, out, errOut)
			}
		})
	}
}

// A computer with no upgrader must not stop the policy and the secrets.
func TestUpGoesOnWithNoRelease(t *testing.T) {
	for name, args := range map[string][]string{"no upgrader": {"up"}, "--no-release": {"up", "--no-release", "--refresh"}} {
		t.Run(name, func(t *testing.T) {
			state := computer("mac", "")
			state.Upgrade = nil
			g := upGateway(t, []control.GatewayState{state}, nil, twoSources, control.UpResult{Load: &control.LoadResult{Loaded: map[string]int{"personal": 3}}})
			fakeOwnerSession(t, nil)
			if _, _, err := runCLI(g.fakeGateway, args...); err != nil {
				t.Fatal(err)
			}
			if a := g.offered(t); a.Release != nil || len(a.Values) != 2 || a.Refresh != slices.Contains(args, "--refresh") {
				t.Errorf("offered %+v", a)
			}
		})
	}
}

// The gateway did a part, and another one failed: both are told.
func TestUpTellsWhatRanBeforeAFailure(t *testing.T) {
	g := upGateway(t, []control.GatewayState{computer("mac", "")}, nil, control.NeedsResult{}, control.UpResult{
		Policy: &control.StageResult{Applied: true, Version: 7}, Sent: []string{"server"}, Failed: "a new vakhter: the files are gone",
	})
	fakeOwnerSession(t, nil)
	out, _, err := runCLI(g.fakeGateway, "up", "--no-release")
	if err == nil || !strings.Contains(err.Error(), "the files are gone") || !strings.Contains(out, "policy version 7 is signed") || !strings.Contains(out, "the secrets go to server") {
		t.Errorf("%v\n%s", err, out)
	}
}

// A gateway that is no lead refuses each value, so up must read none.
func TestUpReadsNoSecretWhereTheGatewayTakesNone(t *testing.T) {
	g := upGateway(t, []control.GatewayState{computer("mac", "")}, nil, twoSources, control.UpResult{})
	more := g.more
	g.more = func(r control.Request) any {
		if r.Op == "status" {
			return control.Status{Name: "mac", Roster: &control.RosterStatus{}, OwnerLoadRefused: true, SecretsFrom: "laptop"}
		}
		return more(r)
	}
	fakeOwnerSession(t, nil)
	_, errOut, err := runCLI(g.fakeGateway, "up", "--no-release")
	if a := g.offered(t); err != nil || len(a.Values) != 0 || !strings.Contains(errOut, "run vakhter up on laptop") {
		t.Errorf("%v %d values\n%s", err, len(a.Values), errOut)
	}
}

// What fails before the approval asks for none.
func TestUpAsksNothingWhen(t *testing.T) {
	g := upGateway(t, []control.GatewayState{computer("mac", "")}, nil, control.NeedsResult{}, control.UpResult{})
	fakeOwnerSession(t, nil)
	if _, _, err := runCLI(g.fakeGateway, "up", "--from", t.TempDir()); err == nil || !strings.Contains(err.Error(), "nothing is changed") {
		t.Errorf("no repository: %v", err)
	}
	fakeRefuseAgent(t, errors.New("pid 7 is an agent process"))
	if _, _, err := runCLI(g.fakeGateway, "up"); err == nil || !strings.Contains(err.Error(), "not an agent") {
		t.Errorf("an agent: %v", err)
	}
	if len(g.asked("up.offer")) != 0 {
		t.Error("the phone got a request")
	}
}

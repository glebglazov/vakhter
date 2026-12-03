package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/control"
	"github.com/glebglazov/vakhter/internal/secrets"
)

// asked is the requests of one operation that the fake gateway got.
func (g *fakeGateway) asked(op string) []control.Request {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []control.Request
	for _, r := range g.got {
		if r.Op == op {
			out = append(out, r)
		}
	}
	return out
}

var twoSources = control.NeedsResult{Sources: []control.NeedsSource{
	{Source: secrets.Source{Name: "personal", Kind: "1password", Account: "my.1password.com", ReadBy: secrets.ByOwner}, Needs: []control.Need{
		{ID: "github/agent", Reference: "op://Gateway/gh/token"},
		{ID: "github/you", Reference: "op://Gateway/gh/token"}, // shares a reference
		{ID: "jira/you", Reference: "op://Private/jira/token"},
	}},
	{Source: secrets.Source{Name: "work", Kind: "1password", Account: "w.1password.eu", ReadBy: secrets.ByGateway}, Needs: []control.Need{
		{ID: "pagerduty/account", Reference: "op://Backend/pd/password"},
	}},
}}

// ownerGateway asks for a proof on secrets.load and then says that it loaded.
func ownerGateway(t *testing.T, needs control.NeedsResult) *fakeGateway {
	return startFakeGateway(t, func(req control.Request) []control.Reply {
		switch req.Op {
		case "secrets.needs":
			return []control.Reply{result(needs)}
		case "secrets.load":
			return []control.Reply{
				{Challenge: &control.Challenge{Nonce: "n", Text: "Load 4 secrets: personal 3, work 1.", Expires: time.Now().Add(time.Minute)}},
				result(control.LoadResult{Loaded: map[string]int{"personal": 3, "work": 1}}),
			}
		}
		return []control.Reply{{Error: "unexpected " + req.Op}}
	})
}

// fakeOwnerSession replaces the owner's 1Password: it reads each reference once
// at most per call, fails the ones in fail, and records what it was asked.
func fakeOwnerSession(t *testing.T, fail map[secrets.Reference]bool) *[]string {
	t.Helper()
	old := readAsOwner
	var asked []string
	readAsOwner = func(_ context.Context, src secrets.Source, ref secrets.Reference) (string, error) {
		asked = append(asked, src.Name+" "+string(ref))
		if fail[ref] {
			return "", errors.New("1Password is locked")
		}
		return "S3CRET<" + string(ref) + ">", nil
	}
	t.Cleanup(func() { readAsOwner = old })
	return &asked
}

func runCLI(g *fakeGateway, args ...string) (stdout, stderr string, err error) {
	var out, errOut bytes.Buffer
	err = run(context.Background(), append(args, "--socket", g.socket), &cli{out: &out, errOut: &errOut, in: strings.NewReader("")})
	return out.String(), errOut.String(), err
}

func TestSecretsLoadReadsOnlyTheOwnerSourcesOnceEachAndSendsThemWithOneProof(t *testing.T) {
	g := ownerGateway(t, twoSources)
	asked := fakeOwnerSession(t, nil)
	out, errOut, err := runCLI(g, "secrets", "load")
	if err != nil {
		t.Fatalf("%v\n%s\n%s", err, out, errOut)
	}
	if len(*asked) != 2 || (*asked)[0] != "personal op://Gateway/gh/token" || (*asked)[1] != "personal op://Private/jira/token" {
		t.Fatalf("the owner session read %v, want the 2 distinct references of personal", *asked)
	}
	loads := g.asked("secrets.load")
	if len(loads) != 1 {
		t.Fatalf("%d loads, want one proof", len(loads))
	}
	var sent control.LoadArgs
	json.Unmarshal(loads[0].Args, &sent)
	if len(sent.Values) != 2 || sent.Values[0].Source != "personal" || sent.Values[0].Value != "S3CRET<op://Gateway/gh/token>" || sent.Refresh || len(sent.Sources) != 0 {
		t.Fatalf("sent %+v", sent)
	}
	for _, want := range []string{"The gateway needs 4 secrets", "github/agent", "op://Private/jira/token", "which the gateway reads itself", "✓ 4 loaded"} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout lacks %q:\n%s", want, out)
		}
	}
	if !strings.Contains(errOut, "Load 4 secrets: personal 3, work 1.") {
		t.Errorf("the gateway's text of the proof is not shown:\n%s", errOut)
	}
	if strings.Contains(out+errOut, "S3CRET") {
		t.Errorf("a value is printed:\n%s\n%s", out, errOut)
	}
}

func TestSecretsLoadTakesSourceNamesAndRefreshInAnyOrder(t *testing.T) {
	g := ownerGateway(t, twoSources)
	fakeOwnerSession(t, nil)
	if _, _, err := runCLI(g, "secrets", "load", "personal", "--refresh", "work"); err != nil {
		t.Fatal(err)
	}
	for _, op := range []string{"secrets.needs", "secrets.load"} {
		var got struct {
			Sources []string `json:"sources"`
			Refresh bool     `json:"refresh"`
		}
		json.Unmarshal(g.asked(op)[0].Args, &got)
		if len(got.Sources) != 2 || got.Sources[0] != "personal" || got.Sources[1] != "work" || !got.Refresh {
			t.Errorf("%s: %+v", op, got)
		}
	}
}

func TestSecretsLoadSaysSoAndAsksNoProofWhenNothingIsNeeded(t *testing.T) {
	g := ownerGateway(t, control.NeedsResult{})
	fakeOwnerSession(t, nil)
	out, _, err := runCLI(g, "secrets", "load")
	if err != nil || !strings.Contains(out, "every granted secret is loaded already") || len(g.asked("secrets.load")) != 0 {
		t.Fatalf("%q %v", out, err)
	}
}

func TestSecretsLoadSendsWhatItReadAndFailsNamingWhatItCouldNot(t *testing.T) {
	g := ownerGateway(t, twoSources)
	fakeOwnerSession(t, map[secrets.Reference]bool{"op://Private/jira/token": true})
	_, errOut, err := runCLI(g, "secrets", "load")
	if err == nil || !strings.Contains(err.Error(), "1 secrets did not load") {
		t.Fatalf("err = %v", err)
	}
	if !strings.Contains(errOut, "not read: jira/you (op://Private/jira/token in personal): 1Password is locked") {
		t.Errorf("stderr:\n%s", errOut)
	}
	var sent control.LoadArgs
	json.Unmarshal(g.asked("secrets.load")[0].Args, &sent)
	if len(sent.Values) != 1 || sent.Values[0].Reference != "op://Gateway/gh/token" {
		t.Fatalf("sent %+v", sent)
	}
}

func TestSecretsLoadWithNothingReadAsksNoProof(t *testing.T) {
	only := control.NeedsResult{Sources: twoSources.Sources[:1]}
	g := ownerGateway(t, only)
	fakeOwnerSession(t, map[secrets.Reference]bool{"op://Gateway/gh/token": true, "op://Private/jira/token": true})
	if _, _, err := runCLI(g, "secrets", "load"); err == nil || len(g.asked("secrets.load")) != 0 {
		t.Fatalf("err = %v, loads = %d", err, len(g.asked("secrets.load")))
	}
}

// approveGateway approves a policy and says which secrets wait. Both the
// approval and the load ask for a proof, in that order.
func approveGateway(t *testing.T, needs control.NeedsResult) *fakeGateway {
	proof := func(text string) control.Reply {
		return control.Reply{Challenge: &control.Challenge{Nonce: "n", Text: text, Expires: time.Now().Add(time.Minute)}}
	}
	return startFakeGateway(t, func(req control.Request) []control.Reply {
		switch req.Op {
		case "policy.approve":
			return []control.Reply{proof("Approve the policy change."), result(control.StageResult{Applied: true})}
		case "secrets.needs":
			return []control.Reply{result(needs)}
		case "secrets.load":
			return []control.Reply{proof("Load 1 secret: personal 1."), result(control.LoadResult{Loaded: map[string]int{"personal": 1}})}
		}
		return []control.Reply{{Error: "unexpected " + req.Op}}
	})
}

func TestPolicyApproveLoadsTheNewSecretsOfASourceTheOwnerReadsWithASecondProof(t *testing.T) {
	g := approveGateway(t, control.NeedsResult{Sources: twoSources.Sources[:1]})
	fakeOwnerSession(t, nil)
	out, errOut, err := runCLI(g, "policy", "approve")
	if err != nil {
		t.Fatalf("%v\n%s\n%s", err, out, errOut)
	}
	if ops := g.requests(); len(ops) < 3 || !strings.HasPrefix(ops[0], "policy.approve") || !strings.HasPrefix(ops[len(ops)-1], "secrets.load") {
		t.Fatalf("requests: %q", ops)
	}
	if !strings.Contains(out, "the policy is applied") || !strings.Contains(out, "Loading them needs a second proof") || !strings.Contains(out, "✓ 1 loaded") {
		t.Errorf("stdout:\n%s", out)
	}
}

func TestPolicyApproveLoadsNothingWhenNoOwnerSecretWaits(t *testing.T) {
	g := approveGateway(t, control.NeedsResult{Sources: twoSources.Sources[1:]}) // only the gateway's own source lacks a value
	fakeOwnerSession(t, nil)
	if _, _, err := runCLI(g, "policy", "approve"); err != nil || len(g.asked("secrets.load")) != 0 {
		t.Fatalf("err = %v, loads = %d", err, len(g.asked("secrets.load")))
	}
}

func TestPolicyApproveKeepsItsApprovalAndSaysSoWhenTheLoadFails(t *testing.T) {
	g := approveGateway(t, control.NeedsResult{Sources: twoSources.Sources[:1]})
	fakeOwnerSession(t, map[secrets.Reference]bool{"op://Gateway/gh/token": true, "op://Private/jira/token": true})
	out, _, err := runCLI(g, "policy", "approve")
	if err == nil || !strings.Contains(err.Error(), "the policy is approved, but the secrets are not loaded") || !strings.Contains(out, "the policy is applied") {
		t.Fatalf("err = %v\n%s", err, out)
	}
}

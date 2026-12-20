package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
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
	oldEnd := endOwnerSessions
	endOwnerSessions = func(context.Context) { asked = append(asked, "end") }
	t.Cleanup(func() { readAsOwner, endOwnerSessions = old, oldEnd })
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
	if len(*asked) != 3 || (*asked)[0] != "personal op://Gateway/gh/token" || (*asked)[1] != "personal op://Private/jira/token" || (*asked)[2] != "end" {
		t.Fatalf("the owner session read %v, want the 2 distinct references of personal, then its end", *asked)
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

// approveGateway says which secrets of the staged policy the owner must read
// and approves with one proof, whatever values come with it.
func approveGateway(t *testing.T, needs control.NeedsResult) *fakeGateway {
	return startFakeGateway(t, func(req control.Request) []control.Reply {
		switch req.Op {
		case "secrets.needs":
			return []control.Reply{result(needs)}
		case "policy.approve":
			var a control.ApproveArgs
			json.Unmarshal(req.Args, &a)
			res := control.StageResult{Applied: true}
			if len(a.Values) > 0 {
				res.Loaded = map[string]int{"personal": len(a.Values)}
			}
			return []control.Reply{
				{Challenge: &control.Challenge{Nonce: "n", Text: "policy approve: version 1, files 0123456789ab", Expires: time.Now().Add(time.Minute)}},
				result(res),
			}
		}
		return []control.Reply{{Error: "unexpected " + req.Op}}
	})
}

func TestPolicyApproveSendsTheOwnersNewSecretsWithTheApprovalUnderOneProof(t *testing.T) {
	g := approveGateway(t, control.NeedsResult{Sources: twoSources.Sources[:1]})
	fakeOwnerSession(t, nil)
	out, errOut, err := runCLI(g, "policy", "approve")
	if err != nil {
		t.Fatalf("%v\n%s\n%s", err, out, errOut)
	}
	if ops := g.requests(); len(ops) != 2 || !strings.HasPrefix(ops[0], "secrets.needs") || !strings.HasPrefix(ops[1], "policy.approve") {
		t.Fatalf("requests: %q", ops)
	}
	var needs control.NeedsArgs
	json.Unmarshal(g.asked("secrets.needs")[0].Args, &needs)
	var sent control.ApproveArgs
	json.Unmarshal(g.asked("policy.approve")[0].Args, &sent)
	if !needs.Staged || len(sent.Values) != 2 || sent.Values[0].Value != "S3CRET<op://Gateway/gh/token>" {
		t.Fatalf("needs %+v, sent %+v", needs, sent)
	}
	if !strings.Contains(out, "the policy is applied") || !strings.Contains(out, "✓ 2 secrets loaded") || strings.Contains(out+errOut, "second proof") || strings.Contains(out+errOut, "S3CRET") {
		t.Errorf("stdout:\n%s\nstderr:\n%s", out, errOut)
	}
}

func TestPolicyApproveReadsNothingWhenNoOwnerSecretWaits(t *testing.T) {
	g := approveGateway(t, control.NeedsResult{})
	asked := fakeOwnerSession(t, nil)
	if _, _, err := runCLI(g, "policy", "approve"); err != nil || slices.ContainsFunc(*asked, func(a string) bool { return a != "end" }) {
		t.Fatalf("err = %v, reads = %v", err, *asked)
	}
	var sent control.ApproveArgs
	json.Unmarshal(g.asked("policy.approve")[0].Args, &sent)
	if len(sent.Values) != 0 {
		t.Fatalf("sent %+v", sent)
	}
}

func TestPolicyApproveStillApprovesWhenSomeSecretsCannotBeReadAndNamesThem(t *testing.T) {
	g := approveGateway(t, control.NeedsResult{Sources: twoSources.Sources[:1]})
	fakeOwnerSession(t, map[secrets.Reference]bool{"op://Private/jira/token": true})
	out, errOut, err := runCLI(g, "policy", "approve")
	if err == nil || !strings.Contains(err.Error(), "the policy is approved, but 1 secrets are not loaded: run vakhter secrets load") || !strings.Contains(out, "the policy is applied") {
		t.Fatalf("err = %v\n%s", err, out)
	}
	if !strings.Contains(errOut, "not read: jira/you (op://Private/jira/token in personal): 1Password is locked") {
		t.Errorf("stderr:\n%s", errOut)
	}
	var sent control.ApproveArgs
	json.Unmarshal(g.asked("policy.approve")[0].Args, &sent)
	if len(sent.Values) != 1 {
		t.Fatalf("sent %+v", sent)
	}
}

func TestPolicyApproveThatMadeANewCATrustsItAndRemovesTheOldOne(t *testing.T) {
	k := &fakeKeychain{}
	useKeychain(t, k)
	fakeOwnerSession(t, nil)
	g := startFakeGateway(t, func(req control.Request) []control.Reply {
		switch req.Op {
		case "secrets.needs":
			return []control.Reply{result(control.NeedsResult{})}
		case "policy.approve":
			return []control.Reply{
				{Challenge: &control.Challenge{Nonce: "n", Text: "policy approve: version 1, files 0123456789ab", Expires: time.Now().Add(time.Minute)}},
				result(control.StageResult{Applied: true, CA: &control.CARenewResult{CertPath: "/p/ca.pem", NewSHA1: "NEW", OldSHA1: "OLD", OldKept: "/k/old-ca/OLD"}}),
			}
		}
		return []control.Reply{{Error: "unexpected " + req.Op}}
	})
	out, errOut, err := runCLI(g, "policy", "approve")
	if err != nil {
		t.Fatalf("%v\n%s\n%s", err, out, errOut)
	}
	if !slices.Equal(k.trusted, []string{"/p/ca.pem"}) || !slices.Equal(k.removed, []string{"OLD"}) {
		t.Fatalf("keychain %+v", k)
	}
	for _, want := range []string{"the policy is applied", "new gateway CA (SHA-1 NEW)", "old CA removed from the login keychain"} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout lacks %q:\n%s", want, out)
		}
	}
}

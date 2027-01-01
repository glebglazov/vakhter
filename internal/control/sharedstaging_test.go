package control

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/approve"
	"github.com/glebglazov/vakhter/internal/audit"
	"github.com/glebglazov/vakhter/internal/policy"
)

// cut stops what the gateways send to each other, until the returned func runs.
// The phone still reaches both.
func (p *pairedPair) cut() (mend func()) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for name := range p.urls {
		p.urls[name] = "https://127.0.0.1:1"
	}
	return func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.urls["macbook-tds-1"], p.urls["hetzner-workbench"] = p.macURL, p.hzURL
	}
}

// staged is the staged file of r; empty: nothing waits.
func staged(r *rig) string {
	r.srv.mu.Lock()
	defer r.srv.mu.Unlock()
	return string(r.srv.view.Load().stagedFiles["all.yaml"])
}

func (p *pairedPair) waits(doc string) func() bool {
	return func() bool { return staged(p.mac) == doc && staged(p.hz) == doc }
}

func lasting(doc, duration string) string {
	return strings.Replace(doc, "duration: 1h", "duration: "+duration, 1)
}

func TestAPolicyStagedOnOneGatewayIsApprovedOnAnother(t *testing.T) {
	p := newPairedPair(t)
	one := p.mustApprove(1, p.first())
	p.mac.stage(map[string]string{"all.yaml": p.next})
	eventually(t, "the change waits on both", p.waits(p.next))
	shown := p.hz.show()
	if hasCaller(p.hz, "coding") || shown.Version.Runs != 1 || len(shown.Waiting) == 0 {
		t.Fatalf("a staged policy did more than wait: %+v", shown)
	}
	if shown.Staged == nil || shown.Staged.Gateway != "macbook-tds-1" || shown.Staged.Before != 0 || p.mac.show().Staged != nil {
		t.Errorf("staged on %+v, and the Mac says %+v", shown.Staged, p.mac.show().Staged)
	}
	want := "staged change 2 of macbook-tds-1, files " + policy.HashFiles(files(p.next)).Short() + ", from macbook-tds-1"
	if !slices.ContainsFunc(auditLines(t, p.hz.state), func(l map[string]any) bool { return l["op"] == "policy.staged" && l["reason"] == want }) {
		t.Errorf("no %q in %v", want, auditLines(t, p.hz.state))
	}

	mend := p.cut() // the Mac is off
	s := p.hz.open(p.hz.owner, "policy.approve", nil)
	ch := s.challenge()
	got := p.phone.pull(p.hzURL, p.hzKey.Public(), approve.PullRequest{Roster: p.phone.now.Hash()})
	if len(got.Requests) != 1 || got.Requests[0].Policy == nil {
		t.Fatalf("the phone got %+v", got)
	}
	two := p.phone.version(2, got.Requests[0].Policy.Files, one)
	if ans, _ := p.phone.call(p.hzURL, p.hzKey.Public(), approve.AppApprove, approve.Approval{Signed: two, Nonce: ch.Nonce}); ans.Error != "" {
		t.Fatal(ans.Error)
	}
	if res := result[StageResult](t, s); !res.Applied || res.Version != 2 || !hasCaller(p.hz, "coding") {
		t.Fatalf("%+v", res)
	}
	if staged(p.mac) != p.next {
		t.Fatal("the Mac is not off")
	}
	mend()
	eventually(t, "the Mac runs version 2 and nothing waits", func() bool { return hasCaller(p.mac, "coding") && p.waits("")() })
}

func TestTheNewestStagedPolicyWinsOnEachGateway(t *testing.T) {
	p := newPairedPair(t)
	p.mustApprove(1, p.first())
	a, b, c := lasting(p.before, "2h"), lasting(p.before, "3h"), lasting(p.before, "4h")

	// The Mac is off with its change, and the server goes two changes on.
	p.mac.stage(map[string]string{"all.yaml": a})
	eventually(t, "a waits on both", p.waits(a))
	mend := p.cut()
	p.mac.stage(map[string]string{"all.yaml": b})
	p.hz.stage(map[string]string{"all.yaml": b})
	if res := p.hz.stage(map[string]string{"all.yaml": c}); res.Replaced != "" {
		t.Errorf("the server replaced its own change, and says %q", res.Replaced)
	}
	mend()
	eventually(t, "c waits on both", p.waits(c))

	if res := p.mac.stage(map[string]string{"all.yaml": a}); res.Replaced != "hetzner-workbench" {
		t.Errorf("the Mac replaced a change of the server, and says %q", res.Replaced)
	}
	eventually(t, "a waits on both again", p.waits(a))

	// Both stage while neither hears the other: one wins on both.
	mend = p.cut()
	p.mac.stage(map[string]string{"all.yaml": b})
	p.hz.stage(map[string]string{"all.yaml": c})
	mend()
	eventually(t, "the change of the Mac waits on both", p.waits(b))

	// The files that run take the change back, for both.
	p.hz.stage(map[string]string{"all.yaml": p.first()})
	eventually(t, "nothing waits", p.waits(""))
}

func TestAChangeThatIsOverDoesNotComeBackFromAGatewayThatWasOff(t *testing.T) {
	p := newPairedPair(t)
	one := p.mustApprove(1, p.first())
	old := lasting(p.before, "2h")
	p.hz.stage(map[string]string{"all.yaml": old})
	eventually(t, "the old change waits on both", p.waits(old))
	p.mu.Lock() // the server hears nothing, and can still send
	p.urls["hetzner-workbench"] = "https://127.0.0.1:1"
	p.mu.Unlock()
	res, refused := p.approvePolicy(p.next, func(files map[string][]byte) approve.Approval {
		return approve.Approval{Signed: p.phone.version(2, files, one)}
	})
	if refused != "" || res.Version != 2 {
		t.Fatalf("%q %+v", refused, res)
	}
	if staged(p.hz) != old {
		t.Fatal("the server is not off")
	}
	p.hz.srv.forgetTook("macbook-tds-1")
	p.hz.srv.wakeStaging() // as its start does
	p.mu.Lock()
	p.urls["hetzner-workbench"] = p.hzURL
	p.mu.Unlock()
	eventually(t, "nothing waits", p.waits(""))
}

func TestAStagedPolicyFromBeforeAVersionSaysSo(t *testing.T) {
	p := newPairedPair(t)
	one := p.mustApprove(1, p.first())
	old := lasting(p.before, "2h")
	mend := p.cut()
	p.mac.stage(map[string]string{"all.yaml": old})
	p.mac.stage(map[string]string{"all.yaml": lasting(p.before, "3h")})
	p.hz.stage(map[string]string{"all.yaml": p.next})
	two := p.phone.version(2, files(p.next), one)
	if _, _, err := p.hz.srv.takeShared(context.Background(), append(p.hz.srv.shared.Load().chain.Signed(), two), files(p.next)); err != nil {
		t.Fatal(err)
	}
	mend()
	eventually(t, "the change of the Mac waits on the server", p.waits(lasting(p.before, "3h")))
	if on := p.hz.show().Staged; on == nil || on.Before != 2 || on.Gateway != "macbook-tds-1" {
		t.Errorf("%+v", on)
	}
}

func TestABadStagedPolicyChangesNothing(t *testing.T) {
	p := newPairedPair(t)
	p.mustApprove(1, p.first())
	p.mac.stage(map[string]string{"all.yaml": p.next})
	eventually(t, "the change waits on both", p.waits(p.next))
	good := files(lasting(p.before, "2h"))
	mark := func(n uint64, from string, f map[string][]byte) stageMark {
		return stageMark{Number: n, From: from, Files: policy.HashFiles(f)}
	}
	send := func(sp *stagedPolicy, by string) error {
		key := p.macKey
		if by == "other" {
			key = p.hzKey
		}
		payload, _ := json.Marshal(relayMessage{Kind: stagedPolicyKind, From: "macbook-tds-1", To: "hetzner-workbench", Time: time.Now(), Staged: sp})
		return p.hz.srv.StagedPolicy(key.Sign(payload))
	}
	broken := files("tools: [")
	outside := map[string][]byte{"../all.yaml": good["all.yaml"]}
	for name, c := range map[string]struct {
		sp *stagedPolicy
		by string
	}{
		"no policy":            {nil, ""},
		"no number":            {&stagedPolicy{mark(0, "macbook-tds-1", good), good}, ""},
		"no name":              {&stagedPolicy{mark(9, "", good), good}, ""},
		"a name with a line":   {&stagedPolicy{mark(9, "a\nb", good), good}, ""},
		"other files":          {&stagedPolicy{mark(9, "macbook-tds-1", files(p.before)), good}, ""},
		"files that are wrong": {&stagedPolicy{mark(9, "macbook-tds-1", broken), broken}, ""},
		"a file outside":       {&stagedPolicy{mark(9, "macbook-tds-1", outside), outside}, ""},
		"a number too far":     {&stagedPolicy{mark(1<<63, "macbook-tds-1", good), good}, ""},
		"another signature":    {&stagedPolicy{mark(9, "macbook-tds-1", good), good}, "other"},
	} {
		if err := send(c.sp, c.by); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
	if !p.waits(p.next)() {
		t.Error("a bad staged policy changed what waits")
	}
	auditLine(t, p.hz.state, "policy.staged", audit.Refused)
	if err := send(&stagedPolicy{mark(9, "macbook-tds-1", good), good}, ""); err != nil {
		t.Errorf("a good one: %v", err)
	}
}

func TestTheNumberOfAStagedPolicyOutlivesARestart(t *testing.T) {
	p := newPairedPair(t)
	p.mustApprove(1, p.first())
	p.mac.stage(map[string]string{"all.yaml": p.next})
	s := p.mac.srv
	load := func() stageMark {
		t.Helper()
		if err := s.Load(context.Background()); err != nil {
			t.Fatal(err)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.staging.mark
	}
	before := load()
	if before.Number != 2 || before.Base != 1 || before.Files != policy.HashFiles(files(p.next)) {
		t.Fatalf("%+v", before)
	}

	// An older vakhter writes the files and not the number.
	old := lasting(p.before, "2h")
	os.WriteFile(filepath.Join(p.mac.state, "staged", "all.yaml"), []byte(old), 0o600)
	if m := load(); m.Number != 3 || m.From != "macbook-tds-1" {
		t.Errorf("%+v", m)
	}
	eventually(t, "the change of the older vakhter waits on both", p.waits(old))

	// Files that cannot be read do not say that nothing waits.
	os.WriteFile(filepath.Join(p.mac.state, "staged", "all.yaml"), []byte("tools: ["), 0o600)
	load()
	if _, ok := s.toCarry(); ok {
		t.Error("a gateway that cannot read its staged files says that nothing waits")
	}
}

func TestStagesInAnyOrderEndTheSameOnEachGateway(t *testing.T) {
	p := newPairedPair(t)
	p.mustApprove(1, p.first())
	seed := rand.Uint64()
	r := rand.New(rand.NewPCG(seed, 0))
	for round := range 12 {
		mend := p.cut()
		for range 1 + r.IntN(4) {
			g := []*rig{p.mac, p.hz}[r.IntN(2)]
			doc := p.first() // takes the change back
			if n := r.IntN(4); n > 0 {
				doc = lasting(p.before, fmt.Sprintf("%dh", n+1))
			}
			g.stage(map[string]string{"all.yaml": doc})
		}
		mend()
		eventually(t, fmt.Sprintf("seed %d, round %d: both agree", seed, round), func() bool {
			a, _ := p.mac.srv.toCarry()
			b, _ := p.hz.srv.toCarry()
			return a.key() == b.key() && a.Mark == b.Mark && staged(p.mac) == staged(p.hz)
		})
	}
}

// A gateway that lost its state starts to count again, and the others already
// gave it what is newest. So the one that gets an older number answers with its own.
func TestAGatewayThatLostItsStateGetsTheNewestStagedPolicyAgain(t *testing.T) {
	p := newPairedPair(t)
	p.mustApprove(1, p.first())
	p.hz.stage(map[string]string{"all.yaml": p.next})
	eventually(t, "the change waits on both", p.waits(p.next))
	eventually(t, "the server knows that the Mac has it", func() bool {
		p.hz.srv.staging.mu.Lock()
		defer p.hz.srv.staging.mu.Unlock()
		return p.hz.srv.staging.took["macbook-tds-1"] != ""
	})
	time.Sleep(50 * time.Millisecond) // the send of it ends
	s := p.mac.srv
	s.mu.Lock()
	s.staging.mark = stageMark{}
	s.mu.Unlock()
	p.mac.stage(map[string]string{"all.yaml": lasting(p.before, "2h")})
	eventually(t, "the change of the server waits on both again", p.waits(p.next))
}

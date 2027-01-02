package control

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/approve"
	"github.com/glebglazov/vakhter/internal/release"
	"github.com/glebglazov/vakhter/internal/roster"
	"github.com/glebglazov/vakhter/internal/secrets"
)

var githubBot = secrets.ID{Tool: "github", Name: "bot"}

// withBot gives the server a new secret, and says for each other one who loads it.
func (p *trio) withBot() string {
	doc := strings.Replace(p.before, "      you: {", "      bot: {source: personal, reference: op://Private/github-bot/token}\n      you: {", 1)
	doc = strings.Replace(doc, "github/agent: free,", "github/agent: free, github/bot: free,", 1)
	all := ", gateways: [" + strings.Join([]string{leadA, leadB, server}, ", ") + "]}"
	for _, ref := range []string{"github-agent/token", "github-bot/token", "pd/password"} {
		doc = strings.Replace(doc, ref+"}", ref+all, 1)
	}
	return doc
}

// withKey is withBot with the SSH key ssh/a, for each gateway.
func (p *trio) withKey(public, source string) string {
	all := strings.Join([]string{leadA, leadB, server}, ", ")
	doc := strings.Replace(p.withBot(), "callers:\n", "  ssh:\n    kind: ssh\n    secrets:\n      a: {source: "+source+", reference: op://Private/a/private_key, public_key: "+public+", gateways: ["+all+"]}\ncallers:\n", 1)
	return strings.Replace(doc, "github/agent: free,", "github/agent: free, ssh/a: free,", 1)
}

var botValue = LoadValue{Source: "personal", Reference: "op://Private/github-bot/token", Value: "bot-token"}

// offer runs up.offer on a lead and gives the batch that the phone sees.
func (p *trio) offer(name string, args UpArgs) (*session, approve.AppRequest) {
	p.t.Helper()
	r := p.rigs[name]
	s := r.open(r.owner, "up.offer", args)
	ch := s.challenge()
	for _, got := range p.app.pull(p.url(name), p.keys[name].Public(), approve.PullRequest{Roster: p.app.now.Hash()}).Requests {
		if got.Nonce == ch.Nonce {
			if got.Batch == nil || got.Policy != nil || got.Release != nil || got.Send != nil {
				p.t.Fatalf("the phone got %+v", got)
			}
			if !strings.Contains(ch.Text, "Code: "+release.CodeGroups(got.Batch.Code())) || strings.Count(ch.Text, "Code: ") != 1 {
				p.t.Fatalf("the terminal shows another code than the app, or two:\n%s", ch.Text)
			}
			if got.Batch.Policy != nil && !strings.Contains(ch.Text, strings.Join(got.Batch.Policy.Here, "\n")) {
				p.t.Fatalf("the phone says more than the terminal:\n%s", ch.Text)
			}
			return s, got
		}
	}
	p.t.Fatal("the phone got no batch")
	return nil, approve.AppRequest{}
}

// signed is one signature under each part, as the app makes them.
func (p *trio) signed(name string, r approve.AppRequest) approve.BatchApproval {
	out := approve.BatchApproval{Nonce: r.Nonce}
	add := func(s approval.Signed) { out.Parts = append(out.Parts, approve.Approval{Signed: s}) }
	if r.Batch.Release != nil {
		add(signRelease(p.app.approve, 1, r.Batch.Release.Content))
	}
	if r.Batch.Policy != nil {
		add(p.app.version(1, r.Batch.Policy.Files))
	}
	if r.Batch.Send != nil {
		add(p.app.approve.Sign(approval.KindSend, *r.Batch.Send))
	}
	if r.Batch.Load != "" {
		add(p.app.approve.Sign(approval.KindRequest, approval.Request{Gateway: p.keys[name].Public(), Nonce: r.Nonce, Text: r.Batch.Load}))
	}
	return out
}

func (p *trio) post(name string, a approve.BatchApproval) string {
	p.t.Helper()
	ans, status := p.app.call(p.url(name), p.keys[name].Public(), approve.AppApproveBatch, a)
	if status != 200 {
		p.t.Fatalf("the route answers %d", status)
	}
	return ans.Error
}

func (p *trio) holdsBot(name string) bool {
	v, _ := p.rigs[name].held(githubBot)
	return v == "bot-token"
}

func TestOneTouchGivesEachGatewayAllThatWaits(t *testing.T) {
	p := newTrio(t)
	p.up(leadA, leadB, server)
	p.load(leadA, "you-token")
	c, files := build("new", 3000)
	lead := p.rigs[leadA]
	lead.stage(map[string]string{"all.yaml": p.withBot()})
	lead.putRelease(c, files)

	s, r := p.offer(leadA, UpArgs{Release: &c, Values: []LoadValue{botValue}})
	if r.Batch.Release == nil || r.Batch.Policy == nil || r.Batch.Send == nil || r.Batch.Load != "" || r.Batch.AskedBy == "" {
		t.Fatalf("the batch is %+v", r.Batch)
	}
	if got := r.Batch.Send.For(p.keys[server].Public()); !slices.Equal(got, []string{"github/agent", "github/bot", "github/you"}) {
		t.Fatalf("the server gets %v", got)
	}
	if refused := p.post(leadA, p.signed(leadA, r)); refused != "" {
		t.Fatal(refused)
	}
	res := result[UpResult](t, s)
	if res.Policy == nil || !res.Policy.Applied || res.Policy.Version != 1 || res.Policy.Loaded["personal"] != 1 || res.Release != 1 || !slices.Equal(res.Sent, []string{server, leadB}) {
		t.Fatalf("%+v", res)
	}
	for _, name := range []string{leadA, leadB, server} {
		eventually(t, name+" has the policy, the secret and the release", func() bool {
			return p.rigs[name].show().Version.Runs == 1 && p.holdsBot(name) && holds(p.rigs[name], c, files)
		})
	}
	eventually(t, "the send is over", func() bool { return len(lead.status().SendsLeft) == 0 })

	// The second run finds nothing, and asks for nothing.
	again := lead.open(lead.owner, "up.offer", UpArgs{})
	if res := result[UpResult](t, again); res.Policy != nil || res.Sent != nil || res.Release != 0 {
		t.Fatalf("the second run did %+v", res)
	}

	// Each part has its own line in the audit log, and no value is in it.
	log, _ := os.ReadFile(filepath.Join(lead.srv.cfg.State, "audit.log"))
	for _, op := range []string{"up.offer", "policy.approve", "secrets.sync", "release.offer"} {
		if !strings.Contains(string(log), op) {
			t.Errorf("the audit log has no %s", op)
		}
	}
	if strings.Contains(string(log), "bot-token") {
		t.Error("the audit log has a secret")
	}
	var kinds []string
	for _, past := range lead.srv.pastAnswer().Past {
		if past.Outcome == approve.PastApproved && past.By != "" {
			kinds = append(kinds, past.Kind)
		}
	}
	for _, want := range []string{approve.PastPolicy, approve.PastRelease, approve.PastSend} {
		if !slices.Contains(kinds, want) {
			t.Errorf("the history has %v and no %s", kinds, want)
		}
	}
}

func TestABatchWithOneBadPartDoesNothing(t *testing.T) {
	p := newTrio(t)
	p.up(leadA, server)
	p.load(leadA, "you-token")
	c, files := build("new", 3000)
	other, _ := build("other", 3000)
	lead := p.rigs[leadA]
	lead.stage(map[string]string{"all.yaml": p.withBot()})
	lead.putRelease(c, files)
	_, r := p.offer(leadA, UpArgs{Release: &c, Values: []LoadValue{botValue}})
	good := p.signed(leadA, r)
	change := func(f func(a *approve.BatchApproval)) approve.BatchApproval {
		a := approve.BatchApproval{Nonce: good.Nonce, Parts: slices.Clone(good.Parts)}
		f(&a)
		return a
	}
	send := *r.Batch.Send
	send.Ends++
	for name, a := range map[string]approve.BatchApproval{
		"a part is missing": change(func(a *approve.BatchApproval) { a.Parts = a.Parts[:2] }),
		"no part":           change(func(a *approve.BatchApproval) { a.Parts = nil }),
		"a part two times":  change(func(a *approve.BatchApproval) { a.Parts = append(a.Parts, a.Parts[0]) }),
		"another release":   change(func(a *approve.BatchApproval) { a.Parts[0].Signed = signRelease(p.app.approve, 1, other) }),
		"another policy": change(func(a *approve.BatchApproval) {
			a.Parts[1].Signed = p.app.version(1, map[string][]byte{"all.yaml": []byte(p.before)})
		}),
		"another send": change(func(a *approve.BatchApproval) { a.Parts[2].Signed = p.app.approve.Sign(approval.KindSend, send) }),
		"a part it did not ask": change(func(a *approve.BatchApproval) {
			a.Parts = append(a.Parts, approve.Approval{Signed: p.app.approve.Sign(approval.KindRequest, approval.Request{Gateway: p.keys[leadA].Public(), Nonce: r.Nonce, Text: r.Text})})
		}),
		"the key of calls": change(func(a *approve.BatchApproval) { a.Parts[2].Signed = p.app.read.Sign(approval.KindSend, *r.Batch.Send) }),
	} {
		if refused := p.post(leadA, a); refused == "" {
			t.Fatalf("%s: the gateway took it", name)
		}
	}
	// The routes of one approval take no part alone, nor the words of the batch.
	words := p.app.approve.Sign(approval.KindRequest, approval.Request{Gateway: p.keys[leadA].Public(), Nonce: r.Nonce, Text: r.Text})
	for _, one := range append(slices.Clone(good.Parts), approve.Approval{Signed: words}) {
		one.Nonce = r.Nonce
		if refused := p.tryApprove(leadA, r.Nonce, one.Signed); refused == "" {
			t.Fatalf("%s alone approved the batch", one.Signed.Kind)
		}
	}
	if refused := p.tryApprove(leadA, r.Nonce, words); !strings.Contains(refused, "install its new version") {
		t.Errorf("an old app reads %q", refused)
	}
	if v := lead.show().Version.Runs; v != 0 || p.holdsBot(leadA) || lead.srv.releases.held.Load().content.Hash() == c.Hash() {
		t.Error("a part ran")
	}
	if refused := p.post(leadA, good); refused != "" { // it still waits
		t.Fatal(refused)
	}
	if refused := p.post(leadA, good); refused == "" {
		t.Error("one approval worked two times")
	}
}

// Somebody who puts a request beside the one of the owner gets another code.
func TestTwoBatchesWithTheSameWordsHaveTwoCodes(t *testing.T) {
	p := newTrio(t)
	p.up(leadA)
	values := []LoadValue{ownerValues[0], ownerValues[1]}
	_, one := p.offer(leadA, UpArgs{Values: values})
	_, two := p.offer(leadA, UpArgs{Values: values})
	if one.Batch.Load != two.Batch.Load || one.Batch.Code() == two.Batch.Code() {
		t.Fatalf("the codes are %s and %s", one.Batch.Code(), two.Batch.Code())
	}
}

// With no policy change, a lead loads what it lacks and sends it on.
func TestABatchLoadsAfterARestart(t *testing.T) {
	p := newTrio(t)
	p.up(leadA, server)
	values := []LoadValue{ownerValues[0], ownerValues[1]}
	s, r := p.offer(leadA, UpArgs{Values: values, Behind: map[string]int{server: 2}})
	if r.Batch.Load == "" || r.Batch.Send == nil || r.Batch.Policy != nil || strings.Contains(r.Text, ownerValues[0].Value) {
		t.Fatalf("the batch is %+v", r.Batch)
	}
	if refused := p.post(leadA, p.signed(leadA, r)); refused != "" {
		t.Fatal(refused)
	}
	if res := result[UpResult](t, s); res.Load == nil || res.Load.Loaded["personal"] != 2 || !slices.Equal(res.Sent, []string{server}) {
		t.Fatalf("%+v", res)
	}
	p.has(server, ownerValues[1].Value)
}

// A send that the owner approved already, for a gateway that is off, asks no
// second time. A refresh does.
func TestABatchDoesNotAskAgainForASendOnItsWay(t *testing.T) {
	p := newTrio(t)
	p.up(leadA, leadB)
	p.load(leadA, "you-token")
	s, r := p.offer(leadA, UpArgs{Behind: map[string]int{server: 2}})
	p.post(leadA, p.signed(leadA, r))
	result[UpResult](t, s)
	lead := p.rigs[leadA]
	if left := lead.status().SendsLeft; !slices.Equal(left, []string{server}) {
		t.Fatalf("status names %v", left)
	}
	if res := result[UpResult](t, lead.open(lead.owner, "up.offer", UpArgs{Behind: map[string]int{server: 2}})); res.Sent != nil {
		t.Fatalf("%+v", res)
	}
	values := []LoadValue{ownerValues[0], {Source: "personal", Reference: ownerValues[1].Reference, Value: "rotated"}}
	s, r = p.offer(leadA, UpArgs{Values: values, Refresh: true})
	if refused := p.post(leadA, p.signed(leadA, r)); refused != "" {
		t.Fatal(refused)
	}
	if res := result[UpResult](t, s); !slices.Equal(res.Sent, []string{server, leadB}) {
		t.Fatalf("%+v", res)
	}
	p.has(leadB, "rotated")
	p.up(server)
	p.has(server, "rotated")
}

// The server asked the lead already. One touch is for that too.
func TestABatchAnswersARequestThatWaits(t *testing.T) {
	p := newTrio(t)
	p.up(leadA)
	p.load(leadA, "you-token")
	p.up(server)
	p.send(leadA)
	s, r := p.offer(leadA, UpArgs{Behind: map[string]int{server: 2}})
	if refused := p.post(leadA, p.signed(leadA, r)); refused != "" {
		t.Fatal(refused)
	}
	result[UpResult](t, s)
	p.has(server, "you-token")
	eventually(t, "the older request went away", func() bool { return len(p.sends(leadA)) == 0 })
}

// A batch names no secret that the lead will not have: it brings a send whole
// or not at all.
func TestABatchLeavesOutASecretWithNoValue(t *testing.T) {
	p := newTrio(t)
	p.up(leadA, server)
	p.load(leadA, "you-token")
	p.rigs[leadA].stage(map[string]string{"all.yaml": p.withBot()})
	s, r := p.offer(leadA, UpArgs{Behind: map[string]int{server: 2}})
	if got := r.Batch.Send.For(p.keys[server].Public()); !slices.Equal(got, []string{"github/agent", "github/you"}) {
		t.Fatalf("the send names %v", got)
	}
	if refused := p.post(leadA, p.signed(leadA, r)); refused != "" {
		t.Fatal(refused)
	}
	result[UpResult](t, s)
	p.has(server, "you-token")
	eventually(t, "the server runs the policy and lacks the new secret", func() bool {
		g := p.rigs[server].srv.gatewayState()
		return g.Policy == 1 && g.OwnerNotLoaded == 1
	})
	// The server still lacks it, and so does the lead: no approval can help.
	lead := p.rigs[leadA]
	if res := result[UpResult](t, lead.open(lead.owner, "up.offer", UpArgs{Behind: map[string]int{server: 1}})); res.Sent != nil {
		t.Fatalf("it asked again, and sent %+v", res)
	}
}

// What ran before a part that fails has its result.
func TestABatchTellsWhatItDidBeforeAPartFailed(t *testing.T) {
	p := newTrio(t)
	p.up(leadA, server)
	p.load(leadA, "you-token")
	c, files := build("new", 3000)
	lead := p.rigs[leadA]
	lead.stage(map[string]string{"all.yaml": p.withBot()})
	lead.putRelease(c, files)
	s, r := p.offer(leadA, UpArgs{Release: &c, Values: []LoadValue{botValue}})
	for _, f := range c.Files {
		if err := os.Remove(lead.srv.releases.files.Path(f)); err != nil {
			t.Fatal(err)
		}
	}
	if refused := p.post(leadA, p.signed(leadA, r)); refused != "" {
		t.Fatal(refused)
	}
	res := result[UpResult](t, s)
	if res.Policy == nil || !slices.Equal(res.Sent, []string{server, leadB}) || res.Release != 0 || !strings.Contains(res.Failed, "a new vakhter") {
		t.Fatalf("%+v", res)
	}
}

// The server lacks a secret that the lead has, and the lead lacks one that the
// server has. Their numbers are the same, so only the request of the server tells.
func TestABatchAnswersARequestThatTheNumbersHide(t *testing.T) {
	p := newTrio(t)
	p.up(leadA, server)
	p.load(leadA, "you-token")
	p.rigs[leadA].stage(map[string]string{"all.yaml": p.withBot()})
	s, r := p.offer(leadA, UpArgs{Behind: map[string]int{server: 2}})
	p.post(leadA, p.signed(leadA, r))
	result[UpResult](t, s)
	p.has(server, "you-token")
	eventually(t, "the server has the policy", func() bool { return p.rigs[server].srv.gatewayState().Policy == 1 })
	srv := p.rigs[server].srv // another lead gives it the new secret
	srv.mu.Lock()
	srv.cur.Vault = maps.Clone(srv.cur.Vault)
	srv.cur.Vault[githubBot] = secrets.NewSecret("bot-token")
	srv.mu.Unlock()
	p.put(server, "")
	p.send(leadA)
	if n := p.rigs[leadA].srv.gatewayState().Requests; n != 1 {
		t.Fatalf("%d requests wait on the lead", n)
	}
	s, r = p.offer(leadA, UpArgs{Behind: map[string]int{server: 1}})
	if refused := p.post(leadA, p.signed(leadA, r)); refused != "" {
		t.Fatal(refused)
	}
	result[UpResult](t, s)
	p.has(server, "you-token")
	eventually(t, "no request waits", func() bool { return p.rigs[leadA].srv.gatewayState().Requests == 0 })
}

// A key that is not the key of its public_key is named before the approval. It
// stops no other secret, and no gateway gets it.
func TestABatchNamesAValueThatThePolicyCannotUse(t *testing.T) {
	p := newTrio(t)
	p.up(leadA, server)
	p.load(leadA, "you-token")
	public, good := sshKeyPair(t, 1)
	_, wrong := sshKeyPair(t, 2)
	doc := strings.Replace(p.withBot(), "callers:\n", "  ssh:\n    kind: ssh\n    secrets:\n      a: {source: personal, reference: op://Private/a/private_key, public_key: "+public+", gateways: ["+leadA+", "+server+"]}\ncallers:\n", 1)
	doc = strings.Replace(doc, "github/agent: free,", "github/agent: free, ssh/a: free,", 1)
	lead := p.rigs[leadA]
	lead.stage(map[string]string{"all.yaml": doc})
	key := func(value string) LoadValue {
		return LoadValue{Source: "personal", Reference: "op://Private/a/private_key", Value: value}
	}
	rejected := func(lines []string) bool {
		return len(lines) == 1 && strings.HasPrefix(lines[0], "ssh/a (") && !strings.Contains(lines[0], strings.Split(wrong, "\n")[1][:16])
	}

	s, r := p.offer(leadA, UpArgs{Values: []LoadValue{botValue, key(wrong)}})
	if here := strings.Join(r.Batch.Policy.Here, "\n"); !strings.Contains(here, "! not in this approval: ssh/a (") || strings.Contains(here, "stops") {
		t.Fatalf("the approval says\n%s", here)
	}
	if got := r.Batch.Send.For(p.keys[server].Public()); !slices.Equal(got, []string{"github/agent", "github/bot", "github/you"}) {
		t.Fatalf("the send names %v", got)
	}
	if refused := p.post(leadA, p.signed(leadA, r)); refused != "" {
		t.Fatal(refused)
	}
	if res := result[UpResult](t, s); res.Policy.Loaded["personal"] != 1 || !rejected(res.Policy.Failed) {
		t.Fatalf("%+v", res.Policy)
	}
	eventually(t, "the server has the other secret", func() bool { return p.holdsBot(server) })

	// With no other thing that waits, the phone gets nothing.
	if res := result[UpResult](t, lead.open(lead.owner, "up.offer", UpArgs{Values: []LoadValue{key(wrong)}, Behind: map[string]int{server: 1}})); res.Load == nil || len(res.Load.Loaded) != 0 || !rejected(res.Load.Failed) || res.Sent != nil {
		t.Fatalf("%+v", res)
	}

	s, r = p.offer(leadA, UpArgs{Values: []LoadValue{key(good)}, Behind: map[string]int{server: 1}})
	if refused := p.post(leadA, p.signed(leadA, r)); refused != "" {
		t.Fatal(refused)
	}
	result[UpResult](t, s)
	eventually(t, "the server has the key", func() bool {
		v, _ := p.rigs[server].held(secrets.ID{Tool: "ssh", Name: "a"})
		return v == good
	})

	// A refresh that reads a wrong key keeps the good one, and tells it.
	values := []LoadValue{ownerValues[0], ownerValues[1], botValue, key(wrong)}
	s, r = p.offer(leadA, UpArgs{Values: values, Refresh: true})
	if !strings.Contains(r.Batch.Load, "\n! a wrong value was read, so the one that works stays: ssh/a (") {
		t.Fatalf("the approval says %q", r.Batch.Load)
	}
	if refused := p.post(leadA, p.signed(leadA, r)); refused != "" {
		t.Fatal(refused)
	}
	if res := result[UpResult](t, s); res.Load.Loaded["personal"] != 3 || !rejected(res.Load.Failed) {
		t.Fatalf("%+v", res.Load)
	}
	if v, _ := lead.held(secrets.ID{Tool: "ssh", Name: "a"}); v != good {
		t.Fatal("the good key is gone")
	}
}

// A new public_key for a key that each gateway holds: one touch brings the new one.
func TestABatchBringsARotatedKey(t *testing.T) {
	p := newTrio(t)
	p.up(leadA, leadB, server)
	p.load(leadA, "you-token")
	oldPublic, oldKey := sshKeyPair(t, 1)
	newPublic, newKey := sshKeyPair(t, 2)
	with := func(public string) string {
		doc := strings.Replace(p.withBot(), "callers:\n", "  ssh:\n    kind: ssh\n    secrets:\n      a: {source: personal, reference: op://Private/a/private_key, public_key: "+public+", gateways: ["+leadA+", "+leadB+", "+server+"]}\ncallers:\n", 1)
		return strings.Replace(doc, "github/agent: free,", "github/agent: free, ssh/a: free,", 1)
	}
	lead := p.rigs[leadA]
	holds := func(name, want string) func() bool {
		return func() bool { v, _ := p.rigs[name].held(secrets.ID{Tool: "ssh", Name: "a"}); return v == want }
	}
	var before []approval.Signed
	for i, c := range []struct{ public, key string }{{oldPublic, oldKey}, {newPublic, newKey}} {
		lead.stage(map[string]string{"all.yaml": with(c.public)})
		needs := result[NeedsResult](t, lead.open(lead.owner, "secrets.needs", NeedsArgs{Staged: true}))
		asked := false
		for _, n := range needs.Sources[0].Needs {
			asked = asked || n.ID == "ssh/a"
		}
		if !asked {
			t.Fatalf("round %d: the lead does not ask for the key: %+v", i, needs)
		}
		values := []LoadValue{{Source: "personal", Reference: "op://Private/a/private_key", Value: c.key}}
		if i == 0 {
			values = append(values, botValue)
		}
		s, r := p.offer(leadA, UpArgs{Values: values})
		if r.Batch.Send == nil || !slices.Contains(r.Batch.Send.For(p.keys[server].Public()), "ssh/a") {
			t.Fatalf("round %d: the send is %+v", i, r.Batch.Send)
		}
		a := p.signed(leadA, r)
		for j := range a.Parts {
			if a.Parts[j].Signed.Kind == approval.KindPolicy {
				a.Parts[j].Signed = p.app.version(uint64(i+1), r.Batch.Policy.Files, before...)
				before = append(before, a.Parts[j].Signed)
			}
		}
		if refused := p.post(leadA, a); refused != "" {
			t.Fatal(refused)
		}
		if res := result[UpResult](t, s); len(res.Policy.Failed) != 0 {
			t.Fatalf("round %d: %+v", i, res.Policy)
		}
		eventually(t, "each one has the key", func() bool { return holds(leadA, c.key)() && holds(leadB, c.key)() && holds(server, c.key)() })
		eventually(t, "no request and no secret is open", func() bool {
			for _, name := range []string{leadA, leadB, server} {
				if g := p.rigs[name].srv.gatewayState(); g.Requests+g.NotLoaded > 0 || g.Policy != uint64(i+1) {
					return false
				}
			}
			return true
		})
	}
}

// The policy has a gateway that no phone knows. It gets no secret, so the lead
// must name it.
func TestAGatewayThatWasNeverPairedIsInTheList(t *testing.T) {
	p := newTrio(t)
	p.app.versions = nil
	p.app.sign(roster.Gateway{Name: leadA, Key: p.keys[leadA].Public()}, roster.Gateway{Name: leadB, Key: p.keys[leadB].Public()})
	p.up(leadA, leadB)
	got := gatewaysSeenFrom(t, p.rigs[leadA])
	if g := got[server]; len(got) != 3 || !g.Unpaired || !strings.Contains(g.Error, "run sudo vakhter setup there") || got[leadB].Error != "" {
		t.Fatalf("%+v", got)
	}
}

// A source that the gateway reads itself and that gives no value is told too.
func TestABatchTellsWhatTheGatewayCouldNotRead(t *testing.T) {
	p := newTrio(t)
	p.up(leadA)
	p.load(leadA, "you-token")
	lead := p.rigs[leadA]
	lead.srv.cfg.Resolve = func(context.Context, secrets.Location) (string, error) { return "", errors.New("no such item") }
	doc := strings.Replace(p.withBot(), "      account: {", "      other: {source: work, reference: op://Backend/pd/other, gateways: ["+leadA+"]}\n      account: {", 1)
	lead.stage(map[string]string{"all.yaml": strings.Replace(doc, "github/agent: free,", "github/agent: free, pagerduty/other: free,", 1)})
	s, r := p.offer(leadA, UpArgs{Values: []LoadValue{botValue}})
	if refused := p.post(leadA, p.signed(leadA, r)); refused != "" {
		t.Fatal(refused)
	}
	if res := result[UpResult](t, s); len(res.Policy.Failed) != 1 || !strings.HasPrefix(res.Policy.Failed[0], "pagerduty/other (") {
		t.Fatalf("%+v", res.Policy)
	}
}

// The policy has a new public_key, and 1Password still has the old key. The
// approval takes the key that works away, so it must say that.
func TestABatchSaysThatAKeyStops(t *testing.T) {
	p := newTrio(t)
	p.up(leadA)
	p.load(leadA, "you-token")
	oldPublic, oldKey := sshKeyPair(t, 1)
	newPublic, newKey := sshKeyPair(t, 2)
	with := func(public string) map[string]string {
		doc := strings.Replace(p.withBot(), "callers:\n", "  ssh:\n    kind: ssh\n    secrets:\n      a: {source: personal, reference: op://Private/a/private_key, public_key: "+public+", gateways: ["+leadA+"]}\ncallers:\n", 1)
		return map[string]string{"all.yaml": strings.Replace(doc, "github/agent: free,", "github/agent: free, ssh/a: free,", 1)}
	}
	key := func(value string) []LoadValue {
		return []LoadValue{{Source: "personal", Reference: "op://Private/a/private_key", Value: value}}
	}
	lead := p.rigs[leadA]
	lead.stage(with(oldPublic))
	s, r := p.offer(leadA, UpArgs{Values: append(key(oldKey), botValue)})
	if refused := p.post(leadA, p.signed(leadA, r)); refused != "" {
		t.Fatal(refused)
	}
	result[UpResult](t, s)
	lead.stage(with(newPublic))
	const stops = "! ssh/a stops when you approve this, on each computer"
	for name, c := range map[string]struct {
		values []LoadValue
		stops  bool
	}{"the old key": {key(oldKey), true}, "no key": {nil, true}, "the new key": {key(newKey), false}} {
		_, r := p.offer(leadA, UpArgs{Values: c.values})
		if here := strings.Join(r.Batch.Policy.Here, "\n"); strings.Contains(here, stops) != c.stops {
			t.Errorf("%s: the approval says\n%s", name, here)
		}
	}
}

// The lead lost a secret of a send that it did not bring yet, so that send can
// never arrive. A new one brings the rest.
func TestABatchReplacesASendThatCannotArrive(t *testing.T) {
	p := newTrio(t)
	p.up(leadA)
	p.load(leadA, "you-token")
	behind := UpArgs{Behind: map[string]int{server: 2}}
	s, r := p.offer(leadA, behind)
	p.post(leadA, p.signed(leadA, r))
	result[UpResult](t, s)
	p.put(leadA, "")
	s, r = p.offer(leadA, behind)
	if got := r.Batch.Send.For(p.keys[server].Public()); !slices.Equal(got, []string{"github/agent"}) {
		t.Fatalf("the send names %v", got)
	}
	if refused := p.post(leadA, p.signed(leadA, r)); refused != "" {
		t.Fatal(refused)
	}
	result[UpResult](t, s)
	p.up(server)
	eventually(t, "the server has the rest", func() bool {
		v, _ := p.rigs[server].held(secrets.ID{Tool: "github", Name: "agent"})
		return v == ownerValues[0].Value
	})
}

// Only another gateway holds the key that the new policy cannot use.
func TestABatchSaysThatAKeyOfAnotherGatewayStops(t *testing.T) {
	p := newTrio(t)
	oldPublic, _ := sshKeyPair(t, 1)
	newPublic, _ := sshKeyPair(t, 2)
	with := func(public string) map[string]string {
		return map[string]string{"all.yaml": p.withKey(public, "personal")}
	}
	p.up(leadA)
	lead := p.rigs[leadA]
	lead.stage(with(oldPublic))
	s, r := p.offer(leadA, UpArgs{})
	if refused := p.post(leadA, p.signed(leadA, r)); refused != "" {
		t.Fatal(refused)
	}
	result[UpResult](t, s)
	lead.stage(with(newPublic))
	_, r = p.offer(leadA, UpArgs{})
	if here := strings.Join(r.Batch.Policy.Here, "\n"); !strings.Contains(here, "! if another computer has ssh/a, it stops there when you approve this") {
		t.Errorf("the approval says\n%s", here)
	}
}

// The gateway reads the source of the key itself, so it takes the new key with
// the new policy. It says before that the old one goes.
func TestABatchReadsARotatedKeyAgain(t *testing.T) {
	p := newTrio(t)
	p.up(leadA)
	p.load(leadA, "you-token")
	oldPublic, oldKey := sshKeyPair(t, 1)
	newPublic, newKey := sshKeyPair(t, 2)
	lead := p.rigs[leadA]
	stored := oldKey
	resolve := lead.srv.cfg.Resolve
	lead.srv.cfg.Resolve = func(ctx context.Context, at secrets.Location) (string, error) {
		if at.Reference == "op://Private/a/private_key" {
			return stored, nil
		}
		return resolve(ctx, at)
	}
	var before []approval.Signed
	for i, c := range []struct{ public, key string }{{oldPublic, oldKey}, {newPublic, newKey}} {
		stored = c.key
		lead.stage(map[string]string{"all.yaml": p.withKey(c.public, "work")})
		args := UpArgs{}
		if i == 0 {
			args.Values = []LoadValue{botValue}
		}
		s, r := p.offer(leadA, args)
		if here := strings.Join(r.Batch.Policy.Here, "\n"); strings.Contains(here, "! the gateway reads ssh/a again") != (i == 1) {
			t.Errorf("round %d: the approval says\n%s", i, here)
		}
		a := p.signed(leadA, r)
		for j := range a.Parts {
			if a.Parts[j].Signed.Kind == approval.KindPolicy {
				a.Parts[j].Signed = p.app.version(uint64(i+1), r.Batch.Policy.Files, before...)
				before = append(before, a.Parts[j].Signed)
			}
		}
		if refused := p.post(leadA, a); refused != "" {
			t.Fatal(refused)
		}
		if res := result[UpResult](t, s); len(res.Policy.Failed) != 0 {
			t.Fatalf("round %d: %+v", i, res.Policy)
		}
		if v, _ := lead.held(secrets.ID{Tool: "ssh", Name: "a"}); v != c.key {
			t.Fatalf("round %d: the gateway does not hold the key of the policy", i)
		}
	}

	// A refresh that reads a wrong key keeps the good one.
	stored = oldKey
	s := lead.open(lead.owner, "secrets.load", LoadArgs{Sources: []string{"work"}, Refresh: true})
	ch, key := s.challenge(), p.keys[leadA].Public()
	signed := p.app.approve.Sign(approval.KindRequest, approval.Request{Gateway: key, Nonce: ch.Nonce, Text: ch.Text})
	if ans, status := p.app.call(lead.srvURL(p), key, approve.AppApprove, signed); status != 200 || ans.Error != "" {
		t.Fatalf("approve the load: %d %+v", status, ans)
	}
	if res := result[LoadResult](t, s); len(res.Failed) != 1 || !strings.HasPrefix(res.Failed[0], "ssh/a (") {
		t.Fatalf("%+v", res)
	}
	if v, _ := lead.held(secrets.ID{Tool: "ssh", Name: "a"}); v != newKey {
		t.Fatal("the good key is gone")
	}
}

// Nothing but a send waits, and the one value that was read is wrong.
func TestABatchNamesAWrongValueBesideASend(t *testing.T) {
	p := newTrio(t)
	p.up(leadA)
	p.load(leadA, "you-token")
	public, _ := sshKeyPair(t, 1)
	_, wrong := sshKeyPair(t, 2)
	p.rigs[leadA].stage(map[string]string{"all.yaml": p.withKey(public, "personal")})
	s, r := p.offer(leadA, UpArgs{Values: []LoadValue{botValue}})
	if refused := p.post(leadA, p.signed(leadA, r)); refused != "" {
		t.Fatal(refused)
	}
	result[UpResult](t, s)
	p.put(leadA, "") // so the send that is on its way does not cover it
	lead := p.rigs[leadA]
	s = lead.open(lead.owner, "up.offer", UpArgs{
		Values: []LoadValue{{Source: "personal", Reference: "op://Private/a/private_key", Value: wrong}}, Behind: map[string]int{server: 4}})
	if text := s.challenge().Text; !strings.Contains(text, "\n! not in this approval: ssh/a (") || !strings.Contains(text, "secrets for") {
		t.Fatalf("the terminal says\n%s", text)
	}
}

// The policy took a secret of the send away from the server. The lead still
// brings that send, so it asks for no other one.
func TestABatchCountsASendThatNamesMore(t *testing.T) {
	p := newTrio(t)
	p.up(leadA)
	p.load(leadA, "you-token")
	s, r := p.offer(leadA, UpArgs{Behind: map[string]int{server: 2}})
	p.post(leadA, p.signed(leadA, r))
	result[UpResult](t, s)
	srv := p.rigs[leadA].srv
	key := p.keys[server].Public()
	if !srv.onTheWay(server, approval.Receiver{Gateway: key, Secrets: []string{"github/agent"}}) {
		t.Error("it asks again for a send that arrives")
	}
	p.put(leadA, "")
	if srv.onTheWay(server, approval.Receiver{Gateway: key, Secrets: []string{"github/agent"}}) {
		t.Error("it waits for a send that cannot arrive")
	}
}

// The key is for the server alone, which reads its source itself.
func TestABatchSaysThatAKeyForAnotherGatewayIsReadAgain(t *testing.T) {
	p := newTrio(t)
	oldPublic, _ := sshKeyPair(t, 1)
	newPublic, _ := sshKeyPair(t, 2)
	all := "public_key: %s, gateways: [" + strings.Join([]string{leadA, leadB, server}, ", ") + "]"
	with := func(public string) map[string]string {
		doc := p.withKey(public, "work")
		only := strings.Replace(doc, fmt.Sprintf(all, public), "public_key: "+public+", gateways: ["+server+"]", 1)
		if only == doc {
			t.Fatal("the key is still for each gateway")
		}
		return map[string]string{"all.yaml": only}
	}
	p.up(leadA)
	lead := p.rigs[leadA]
	lead.stage(with(oldPublic))
	s, r := p.offer(leadA, UpArgs{})
	if refused := p.post(leadA, p.signed(leadA, r)); refused != "" {
		t.Fatal(refused)
	}
	result[UpResult](t, s)
	lead.stage(with(newPublic))
	_, r = p.offer(leadA, UpArgs{})
	if here := strings.Join(r.Batch.Policy.Here, "\n"); !strings.Contains(here, "! if another computer has ssh/a, it reads it again") {
		t.Errorf("the approval says\n%s", here)
	}
}

// A new program cannot read what was staged before it. That change is not done,
// until a new stage replaces it, also one that changes nothing.
func TestTheStateTellsOfAStagedPolicyThatIsNotValid(t *testing.T) {
	p := newTrio(t)
	p.up(leadA)
	lead := p.rigs[leadA]
	srv, files := lead.srv, map[string]string{"all.yaml": p.withBot()}
	lead.stage(files)
	s, r := p.offer(leadA, UpArgs{})
	if refused := p.post(leadA, p.signed(leadA, r)); refused != "" {
		t.Fatal(refused)
	}
	result[UpResult](t, s)
	if err := replaceFolder(srv.stagedDir(), map[string][]byte{"all.yaml": []byte("no: policy")}); err != nil {
		t.Fatal(err)
	}
	if err := srv.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	if g := srv.gatewayState(); !g.StagedBroken || g.PolicyWaits {
		t.Fatalf("%+v", g)
	}
	lead.stage(files)
	if g := srv.gatewayState(); g.StagedBroken {
		t.Fatal("the new stage did not replace it")
	}
	if files, err := readFolder(srv.stagedDir()); err != nil || len(files) > 0 {
		t.Fatalf("%v %v", files, err)
	}
}

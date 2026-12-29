package control

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/approval/approvaltest"
	"github.com/glebglazov/vakhter/internal/approve"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
	"github.com/glebglazov/vakhter/internal/release"
	"github.com/glebglazov/vakhter/internal/upgrade"
)

// build is a release with a program for each of two computers. The one for Linux
// has size bytes, and the other one is small.
func build(name string, size int) (release.Content, map[release.Target][]byte) {
	files := map[release.Target][]byte{}
	c := release.Content{Commit: strings.Repeat("ab", 20), Time: 1798500000, Changes: []string{name}, Files: map[release.Target]release.File{}}
	for _, t := range []release.Target{"darwin/arm64", "linux/amd64"} {
		data := []byte(name + string(t))
		if t == "linux/amd64" {
			data = bytes.Repeat(data, size/len(data)+1)
		}
		h := sha256.Sum256(data)
		files[t] = data
		c.Files[t] = release.File{Hash: approval.Hash(h[:]), Size: int64(len(data))}
	}
	return c, files
}

// putRelease brings the files as a command does: it goes on from each answer.
func (r *rig) putRelease(c release.Content, files map[release.Target][]byte) {
	r.t.Helper()
	for t, data := range files {
		for has := int64(0); has < int64(len(data)); {
			end := min(has+release.MaxPart, int64(len(data)))
			now := result[ReleasePutResult](r.t, r.open(r.owner, "release.put", ReleasePutArgs{c, t, has, data[has:end]})).Has
			if now <= has {
				r.t.Fatalf("%s: stays at %d", t, now)
			}
			has = now
		}
	}
}

func signRelease(by approvaltest.Key, n uint64, c release.Content, prev ...approval.Signed) approval.Signed {
	b := release.Body{Number: n, Content: c.Hash()}
	for _, p := range prev {
		b.Prev = append(b.Prev, p.Hash())
	}
	return by.Sign(approval.KindRelease, b)
}

// offerRelease puts the files on the Mac, offers the release there, and gives
// what the phone sees.
func (p *pairedPair) offerRelease(c release.Content, files map[release.Target][]byte) (*session, approve.AppRequest) {
	p.t.Helper()
	p.mac.putRelease(c, files)
	s := p.mac.open(p.mac.owner, "release.offer", c)
	ch := s.challenge()
	got := p.phone.pull(p.macURL, p.macKey.Public(), approve.PullRequest{Roster: p.phone.now.Hash()})
	if len(got.Requests) != 1 || got.Requests[0].Nonce != ch.Nonce || got.Requests[0].Release == nil {
		p.t.Fatalf("the phone got %+v", got)
	}
	return s, got.Requests[0]
}

func (p *pairedPair) approveWith(a approve.Approval) string {
	p.t.Helper()
	ans, _ := p.phone.call(p.macURL, p.macKey.Public(), approve.AppApprove, a)
	return ans.Error
}

func (p *pairedPair) mustRelease(n uint64, c release.Content, files map[release.Target][]byte, prev ...approval.Signed) approval.Signed {
	p.t.Helper()
	s, req := p.offerRelease(c, files)
	signed := signRelease(p.phone.approve, n, c, prev...)
	if refused := p.approveWith(approve.Approval{Signed: signed, Nonce: req.Nonce}); refused != "" {
		p.t.Fatal(refused)
	}
	if got := result[ReleaseOfferResult](p.t, s); got.Number != n {
		p.t.Fatalf("release %d, want %d", got.Number, n)
	}
	return signed
}

// holds says whether r has release c, and each of its files, byte for byte.
func holds(r *rig, c release.Content, files map[release.Target][]byte) bool {
	if r.srv.releases.held.Load().content.Hash() != c.Hash() {
		return false
	}
	for t, data := range files {
		if got, err := os.ReadFile(r.srv.releases.files.Path(c.Files[t])); err != nil || !bytes.Equal(got, data) {
			return false
		}
	}
	return true
}

func TestOneTouchOnThePhoneGivesEachGatewayTheRelease(t *testing.T) {
	p := newPairedPair(t)
	c, files := build("one", release.MaxPart+1000) // two parts
	s, req := p.offerRelease(c, files)
	if req.Release.Content.Code() != c.Code() || len(req.Release.Chain) != 0 || !strings.Contains(req.Text, c.Code()) {
		t.Errorf("the phone shows %+v", req)
	}
	one := signRelease(p.phone.approve, 1, c)
	if refused := p.approveWith(approve.Approval{Signed: one, Nonce: req.Nonce}); refused != "" {
		t.Fatal(refused)
	}
	result[ReleaseOfferResult](t, s)
	eventually(t, "hetzner-workbench has the release", func() bool { return holds(p.hz, c, files) })
	if !holds(p.mac, c, files) {
		t.Error("the Mac lost its files")
	}

	// The next one comes after it, and the files of the old one go.
	c2, files2 := build("two", 100)
	p.mustRelease(2, c2, files2, one)
	eventually(t, "hetzner-workbench has release 2", func() bool { return holds(p.hz, c2, files2) })
	for _, r := range []*rig{p.mac, p.hz} {
		if _, err := os.Stat(r.srv.releases.files.Path(c.Files["linux/amd64"])); !os.IsNotExist(err) {
			t.Errorf("a file of release 1 stays: %v", err)
		}
		past := r.srv.pastAnswer().Past
		if len(past) == 0 || past[0].Kind != approve.PastRelease || past[0].By != "iphone" || past[0].Outcome != approve.PastApproved {
			t.Errorf("the history: %+v", past)
		}
	}

	// All of it is there after a start.
	p.hz.srv.releases.held.Store(nil)
	p.hz.srv.loadRelease()
	if !holds(p.hz, c2, files2) || len(p.hz.srv.releases.held.Load().chain) != 2 {
		t.Error("a start loses the release")
	}
}

func TestOnlyASignatureUnderTheReleaseApprovesIt(t *testing.T) {
	p := newPairedPair(t)
	c, files := build("one", 100)
	other, _ := build("other", 100)
	s, req := p.offerRelease(c, files)
	stranger := approvaltest.NewKey(t)
	for want, signed := range map[string]approval.Signed{
		"cannot approve a release":    p.phone.approve.Sign(approval.KindRequest, approval.Request{Gateway: p.macKey.Public(), Nonce: req.Nonce, Text: req.Text}),
		"not that of release 1":       signRelease(p.phone.approve, 1, other),
		"not an approver":             signRelease(stranger, 1, c),
		"without the versions before": signRelease(p.phone.approve, 2, c, signRelease(stranger, 1, other)),
	} {
		if refused := p.approveWith(approve.Approval{Signed: signed, Nonce: req.Nonce}); !strings.Contains(refused, want) {
			t.Errorf("%q, want %q", refused, want)
		}
	}
	s.conn.Close()
	if len(p.mac.srv.releases.held.Load().chain) != 0 {
		t.Error("a refused release is kept")
	}
}

func TestAnOfferNeedsEachFile(t *testing.T) {
	p := newPairedPair(t)
	c, files := build("one", 100)
	delete(files, "linux/amd64")
	p.mac.putRelease(c, files)
	if why := p.mac.open(p.mac.owner, "release.offer", c).errorText(); !strings.Contains(why, "send them again") {
		t.Error(why)
	}
	alone := newRig(t, defaultFiles())
	if why := alone.open(alone.owner, "release.offer", c).errorText(); !strings.Contains(why, "not on its roster") {
		t.Error(why)
	}
}

func TestAGatewayTakesOnlyTheFilesOfTheNewestRelease(t *testing.T) {
	p := newPairedPair(t)
	p.hz.srv.cfg.Party.Origin = "" // it sends nothing now
	c, files := build("one", 100)
	send := func(msg relayMessage) (map[release.Target]int64, error) {
		msg.From, msg.To, msg.Time = "macbook-tds-1", "hetzner-workbench", time.Now()
		take := p.hz.srv.TakeRelease
		if msg.Kind = releaseKind; msg.Part != nil {
			msg.Kind, take = releasePartKind, p.hz.srv.TakeReleasePart
		}
		payload, _ := json.Marshal(msg)
		signed, err := take(p.macKey.Sign(payload))
		if err != nil {
			return nil, err
		}
		var answer relayMessage
		data, err := signed.Open(p.hzKey.Public())
		if err != nil || json.Unmarshal(data, &answer) != nil {
			t.Fatalf("the answer: %v", err)
		}
		return answer.Lacks, nil
	}
	part := func(data []byte) relayMessage { return relayMessage{Part: &releasePart{"linux/amd64", 0, data}} }
	if _, err := send(part(files["linux/amd64"])); err == nil || !strings.Contains(err.Error(), "the newest release does not have") {
		t.Fatalf("a file with no release: %v", err)
	}
	if _, err := send(relayMessage{Release: &release.Bundle{Releases: []approval.Signed{signRelease(approvaltest.NewKey(t), 1, c)}, Content: c}}); err == nil {
		t.Fatal("it took the release of a stranger from the Mac")
	}
	lacks, err := send(relayMessage{Release: &release.Bundle{Releases: []approval.Signed{signRelease(p.phone.approve, 1, c)}, Content: c}})
	if err != nil || len(lacks) != 2 {
		t.Fatalf("lacks %v: %v", lacks, err)
	}
	evil := bytes.Repeat([]byte("x"), len(files["linux/amd64"]))
	if _, err := send(part(evil)); err == nil || !strings.Contains(err.Error(), "are not the file") {
		t.Fatalf("other bytes: %v", err)
	}
	if lacks, err := send(part(files["linux/amd64"])); err != nil || len(lacks) != 0 {
		t.Fatalf("lacks %v: %v", lacks, err)
	}
	stranger, _ := gatewaykey.LoadOrCreate(t.TempDir() + "/key")
	payload, _ := json.Marshal(relayMessage{Kind: releaseKind, From: "macbook-tds-1", To: "hetzner-workbench", Time: time.Now(), Release: &release.Bundle{}})
	if _, err := p.hz.srv.TakeRelease(stranger.Sign(payload)); err == nil {
		t.Error("it took a message with another gateway key")
	}
}

func TestAGatewayThatJoinsLaterGetsTheRelease(t *testing.T) {
	p := &pairedPair{signedPair: newSignedPair(t)}
	short := func(c *Config) { c.PullWait = 300 * time.Millisecond }
	p.mac, p.macURL = p.startWithApps("macbook-tds-1", short)
	p.phone = newApp(p.signedPair)
	p.phone.sign(p.listed("macbook-tds-1"))
	p.phone.pairWith(p.mac, p.macURL)
	c, files := build("one", 100)
	p.mustRelease(1, c, files)

	p.hz, p.hzURL = p.startWithApps("hetzner-workbench", short)
	p.phone.sign(p.listed("macbook-tds-1"), p.listed("hetzner-workbench"))
	p.phone.pairWith(p.hz, p.hzURL)
	eventually(t, "hetzner-workbench has the release", func() bool { return holds(p.hz, c, files) })
}

func TestOneReleaseRepairsASplit(t *testing.T) {
	p := newPairedPair(t)
	c1, files1 := build("one", 100)
	one := p.mustRelease(1, c1, files1)
	eventually(t, "hetzner-workbench has release 1", func() bool { return holds(p.hz, c1, files1) })

	// The iPad signed another release 2 on hetzner-workbench at the same time.
	other, _ := build("other", 100)
	stray := signRelease(p.phone.approve, 2, other, one)
	next, _, err := p.hz.srv.checkRelease([]approval.Signed{one, stray}, other)
	if err != nil {
		t.Fatal(err)
	}
	p.hz.srv.releases.held.Store(next) // it sends nothing yet, or the Mac would take it
	c2, files2 := build("two", 100)
	two := p.mustRelease(2, c2, files2, one)
	p.hz.srv.wakeRelease()
	eventually(t, "the Mac knows of the other release", func() bool { return p.mac.srv.releases.stray.Load() != nil })

	c3, files3 := build("three", 100)
	s, req := p.offerRelease(c3, files3)
	if got := req.Release.Stray; len(got) != 2 || got[1].Hash() != stray.Hash() {
		t.Fatalf("the phone got the other releases %+v", got)
	}
	a := approve.Approval{Signed: signRelease(p.phone.approve, 3, c3, two, stray), Nonce: req.Nonce, Before: []approval.Signed{one, two, stray}}
	if refused := p.approveWith(a); refused != "" {
		t.Fatal(refused)
	}
	result[ReleaseOfferResult](t, s)
	for _, r := range []*rig{p.mac, p.hz} {
		eventually(t, "each gateway has release 3", func() bool { return holds(r, c3, files3) })
	}
	if again := p.mac.srv.releaseOffer(c1); again.Stray != nil {
		t.Error("the split stays after its repair")
	}
}

func TestAnAppSeesWhatAGatewayRunsAndHowTheReleaseEnded(t *testing.T) {
	p := newPairedPair(t)
	pull := func() *approve.ProgramState {
		return p.phone.pull(p.macURL, p.macKey.Public(), approve.PullRequest{}).Program
	}
	p.mac.srv.cfg.Program = Program{Commit: "abc", Time: time.Unix(1798500000, 0), Modified: true}
	if got := pull(); got == nil || got.Commit != "abc" || got.Time != 1798500000 || !got.Modified || got.Release != 0 || got.Upgrade != nil {
		t.Errorf("with no upgrader: %+v", got)
	}
	dir := t.TempDir()
	p.mac.srv.cfg.Upgrade = dir
	c, files := build("one", 100)
	p.mustRelease(1, c, files)
	if err := os.WriteFile(filepath.Join(dir, "result.json"), []byte(`{"release":1,"outcome":"went-back","reason":"no answer","roster":1}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := pull(); got.Release != 1 || got.Upgrade == nil || got.Upgrade.Outcome != upgrade.WentBack || got.Upgrade.Reason != "no answer" {
		t.Errorf("after release 1: %+v", got)
	}
}

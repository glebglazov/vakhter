package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/approve"
	"github.com/glebglazov/vakhter/internal/audit"
	"github.com/glebglazov/vakhter/internal/chain"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/release"
	"github.com/glebglazov/vakhter/internal/textdiff"
)

// One touch on an iPhone or iPad approves a new vakhter for every computer. The
// gateway of the Mac that built it asks for the signature, and the gateways
// carry the signed release and its files to each other. A gateway only keeps
// them: it installs nothing, and it trusts no other gateway for a release.

const (
	releaseKind     = "vakhter/release/1"
	releaseHasKind  = "vakhter/release-lacks/1"
	releasePartKind = "vakhter/release-part/1"
)

// releasePart is bytes of one file of the newest release.
type releasePart struct {
	Target release.Target `json:"target"`
	Offset int64          `json:"offset"`
	Data   []byte         `json:"data"`
}

// heldRelease is the releases that this gateway took, and the content of the
// newest one.
type heldRelease struct {
	chain   release.Chain
	content release.Content // no files: no release yet
}

type releases struct {
	mu    sync.Mutex // one change of held at a time
	held  atomic.Pointer[heldRelease]
	files *release.Store
	stray atomic.Pointer[release.Chain] // of another gateway, that split from held
	carry chan struct{}                 // wakes carryRelease
}

func (s *Server) releaseDir() string { return filepath.Join(s.cfg.State, "release") }

func (s *Server) releasePath() string { return filepath.Join(s.releaseDir(), "release.json") }

// loadRelease reads the releases. The gateway acts on none of them, so a file
// that does not read starts an empty chain and does not stop the gateway.
func (s *Server) loadRelease() {
	s.releases.carry = make(chan struct{}, 1)
	s.releases.files = release.OpenStore(filepath.Join(s.releaseDir(), "files"))
	s.releases.held.Store(&heldRelease{})
	// The upgrader watches this folder, and nobody can watch one that is not there.
	if err := os.MkdirAll(filepath.Join(s.releaseDir(), "files"), 0o700); err != nil {
		s.logf("releases: %v", err)
	}
	var file release.Bundle
	err := readJSON(s.releasePath(), &file)
	if err != nil || len(file.Releases) == 0 {
		if err != nil {
			s.logf("the releases start again: %v", err)
		}
		return
	}
	c, err := release.Open(file.Releases)
	if err == nil {
		err = release.Fits(c, file.Content)
	}
	if err != nil {
		s.logf("the releases start again: %s: %v", s.releasePath(), err)
		return
	}
	s.releases.held.Store(&heldRelease{c, file.Content})
}

// checkRelease gives what this gateway holds with the offered releases. took is
// false when it has them already.
func (s *Server) checkRelease(offered []approval.Signed, content release.Content) (next *heldRelease, took bool, err error) {
	if !s.appsReady() {
		return nil, false, errors.New("this gateway is not on a roster, so it takes no release")
	}
	c, took, err := release.Take(s.releases.held.Load().chain, offered, s.rosterNow())
	if err != nil || !took {
		return nil, false, err
	}
	return &heldRelease{c, content}, true, release.Fits(c, content)
}

// takeRelease keeps the offered releases, and wakes who carries them on. It
// gives the newest one, and false when this gateway had it.
func (s *Server) takeRelease(offered []approval.Signed, content release.Content) (release.Release, bool, error) {
	s.releases.mu.Lock()
	defer s.releases.mu.Unlock()
	next, took, err := s.checkRelease(offered, content)
	if err != nil || !took {
		return release.Release{}, false, err
	}
	if err := os.MkdirAll(s.releaseDir(), 0o700); err != nil {
		return release.Release{}, false, err
	}
	if err := writeJSON(s.releasePath(), release.Bundle{Releases: next.chain.Signed(), Content: content}); err != nil {
		return release.Release{}, false, err
	}
	s.releases.held.Store(next)
	s.cleanReleaseFiles()
	s.wakeRelease()
	r, _ := next.chain.Newest()
	return r, true, nil
}

func (s *Server) wakeRelease() {
	select {
	case s.releases.carry <- struct{}{}:
	default:
	}
}

// cleanReleaseFiles removes the files that no release here needs: not the one
// that is kept, not one that waits for an approval, and not those of more.
func (s *Server) cleanReleaseFiles(more ...release.Content) {
	keep := append(more, s.releases.held.Load().content)
	s.pmu.Lock()
	for _, p := range s.pending {
		if p.release != nil {
			keep = append(keep, p.release.Content)
		}
		if p.batch != nil && p.batch.Release != nil {
			keep = append(keep, p.batch.Release.Content)
		}
	}
	s.pmu.Unlock()
	if err := s.releases.files.Keep(keep...); err != nil {
		s.logf("release: remove old files: %v", err)
	}
}

// lacks gives the files of content that are not whole here, each with the
// number of bytes that are.
func (s *Server) lacks(content release.Content) (map[release.Target]int64, error) {
	out := map[release.Target]int64{}
	for t, f := range content.Files {
		has, err := s.releases.files.Has(f)
		if err != nil {
			return nil, err
		}
		if has < f.Size {
			out[t] = has
		}
	}
	return out, nil
}

// release.put needs no proof: the files only wait for a release that names them,
// and a gateway installs nothing. The content comes with each part, so the
// gateway removes the files of an offer that nobody signed.
func prepareReleasePut(s *Server, _ Peer, args json.RawMessage) (prepared, error) {
	a, err := decode[ReleasePutArgs](args)
	if err != nil {
		return prepared{}, err
	}
	if err := a.Content.Check(); err != nil {
		return prepared{}, err
	}
	f, ok := a.Content.Files[a.Target]
	if !ok {
		return prepared{}, fmt.Errorf("the release has no file for %.40q", string(a.Target))
	}
	return immediate(func(*call) (any, error) {
		if a.Offset == 0 {
			s.cleanReleaseFiles(a.Content)
		}
		has, err := s.releases.files.Put(f, a.Offset, a.Data)
		return ReleasePutResult{Has: has}, err
	})
}

// release.offer needs the signature of an iPhone or iPad under the release. No
// other proof counts, also not an app that approves the text.
func prepareReleaseOffer(s *Server, _ Peer, args json.RawMessage) (prepared, error) {
	content, err := decode[release.Content](args)
	if err != nil {
		return prepared{}, err
	}
	return s.releaseApproval(content)
}

func (s *Server) releaseApproval(content release.Content) (prepared, error) {
	if err := content.Check(); err != nil {
		return prepared{}, err
	}
	if !s.appsReady() {
		return prepared{}, errors.New("only the vakhter app approves a release, and this gateway is not on its roster")
	}
	whole := func() error {
		lacks, err := s.lacks(content)
		if err == nil && len(lacks) > 0 {
			err = errors.New("the files of the release are not all here: send them again")
		}
		return err
	}
	if err := whole(); err != nil {
		return prepared{}, err
	}
	offer := s.releaseOffer(content)
	return prepared{text: releaseText(content), release: offer, run: func(c *call) (any, error) {
		if err := whole(); err != nil {
			return nil, err
		}
		r, took, err := s.takeRelease(c.proof.versions, content)
		if err != nil {
			return nil, err
		}
		if !took {
			return nil, errors.New("this gateway has the release already")
		}
		c.entry.Reason = fmt.Sprintf("release %d, code %s, approved by %s", r.Number, content.Code(), c.proof.by)
		return ReleaseOfferResult{Number: r.Number}, nil
	}}, nil
}

func (s *Server) releaseOffer(content release.Content) *approve.ReleaseOffer {
	held := s.releases.held.Load().chain
	out := &approve.ReleaseOffer{Content: content, Chain: held.Signed()}
	if stray := s.releases.stray.Load(); stray != nil {
		if newest, ok := stray.Newest(); ok && !held.Knows(newest.Hash) {
			out.Stray = stray.Signed()
		}
	}
	return out
}

// releaseText is the release in words. The first line goes into a notice.
func releaseText(c release.Content) string {
	lines := []string{
		"Install a new vakhter on every computer", "",
		"Code: " + c.Code(),
		"Commit: " + c.Commit[:12] + " of " + time.Unix(c.Time, 0).UTC().Format("2006-01-02 15:04") + " UTC",
	}
	if len(c.Changes) > 0 {
		lines = append(lines, "", "Changes:")
		for _, s := range c.Changes {
			lines = append(lines, "- "+textdiff.Escape(s))
		}
	}
	return strings.Join(lines, "\n")
}

// approveRelease is the proof of an app for the release that waits. The
// operation takes the release once more when it runs, for another one can come
// in between.
func (s *Server) approveRelease(nonce string, offered []approval.Signed) (string, error) {
	reason := ""
	err := s.markProven(nonce, policy.App, func(p *pendingOp) error {
		if p.release == nil {
			return errors.New("the operation is not a release")
		}
		var err error
		p.given, reason, err = s.releaseProof(offered, p.release)
		return err
	})
	return reason, err
}

// releaseProof checks what an app signed for a release that waits, and says it
// in words.
func (s *Server) releaseProof(offered []approval.Signed, offer *approve.ReleaseOffer) (given, string, error) {
	next, took, err := s.checkRelease(offered, offer.Content)
	if err == nil && !took {
		err = errors.New("this gateway has the release already")
	}
	if err != nil {
		return given{}, "", err
	}
	r, _ := next.chain.Newest()
	return given{versions: offered, by: s.signerName(r.Signed.By)}, fmt.Sprintf("release %d", r.Number), nil
}

// TakeRelease takes the releases that another gateway carries, and answers with
// the files that are not whole here. The approval page posts it.
func (s *Server) TakeRelease(signed gatewaykey.Signed) (gatewaykey.Signed, error) {
	msg, err := s.openRelay(signed, releaseKind, anyGateway)
	if err == nil && msg.Release == nil {
		err = fmt.Errorf("a release message from %s with no release", msg.From)
	}
	if err != nil {
		return gatewaykey.Signed{}, s.refusedRelease(err)
	}
	r, took, err := s.takeRelease(msg.Release.Releases, msg.Release.Content)
	if errors.Is(err, chain.ErrSplit) { // an iPhone or iPad signed it, or the error is another one
		if stray, err := release.Open(msg.Release.Releases); err == nil {
			s.releases.stray.Store(&stray)
		}
	}
	if err != nil {
		return gatewaykey.Signed{}, s.refusedRelease(fmt.Errorf("%w (from %s)", err, msg.From))
	}
	if took {
		s.cfg.Audit.Write(audit.Entry{
			Time: s.cfg.Now(), Op: "release.signed", Outcome: audit.Done,
			Reason: fmt.Sprintf("release %d, code %s, from %s", r.Number, msg.Release.Content.Code(), msg.From),
		})
		s.remember(approve.Past{
			ID: r.Hash.String(), Kind: approve.PastRelease, Text: releaseText(msg.Release.Content),
			Outcome: approve.PastApproved, By: s.signerName(r.Signed.By),
		})
	}
	// The sender can have an older release, whose files nobody needs here.
	lacks := map[release.Target]int64{}
	if held := s.releases.held.Load().content; held.Hash() == msg.Release.Content.Hash() {
		if lacks, err = s.lacks(held); err != nil {
			return gatewaykey.Signed{}, s.refusedRelease(err)
		}
	}
	return s.answerLacks(msg.From, lacks)
}

func (s *Server) refusedRelease(err error) error {
	s.cfg.Audit.Write(audit.Entry{Time: s.cfg.Now(), Op: "release.signed", Outcome: audit.Refused, Reason: err.Error()})
	s.logf("release: %v", err)
	return err
}

func (s *Server) answerLacks(to string, lacks map[release.Target]int64) (gatewaykey.Signed, error) {
	payload, err := json.Marshal(relayMessage{Kind: releaseHasKind, From: s.cfg.Name, To: to, Time: s.cfg.Now(), Lacks: lacks})
	if err != nil {
		return gatewaykey.Signed{}, err
	}
	return s.key.Sign(payload), nil
}

// TakeReleasePart takes bytes of a file of the newest release, and of no other,
// so nobody can fill the disk. It answers with how much of the file is here.
func (s *Server) TakeReleasePart(signed gatewaykey.Signed) (gatewaykey.Signed, error) {
	msg, err := s.openRelay(signed, releasePartKind, anyGateway)
	if err == nil && msg.Part == nil {
		err = fmt.Errorf("a release part from %s with no part", msg.From)
	}
	if err != nil {
		return gatewaykey.Signed{}, s.refusedRelease(err)
	}
	f, ok := s.releases.held.Load().content.Files[msg.Part.Target]
	if !ok {
		return gatewaykey.Signed{}, s.refusedRelease(fmt.Errorf("a file for %.40q from %s, which the newest release does not have", string(msg.Part.Target), msg.From))
	}
	has, err := s.releases.files.Put(f, msg.Part.Offset, msg.Part.Data)
	if err != nil {
		return gatewaykey.Signed{}, s.refusedRelease(fmt.Errorf("%w (from %s)", err, msg.From))
	}
	lacks := map[release.Target]int64{}
	if has < f.Size {
		lacks[msg.Part.Target] = has
	} else {
		s.wakeRelease() // this gateway can send the file on now
	}
	return s.answerLacks(msg.From, lacks)
}

func anyGateway(_, _ policy.Member) bool { return true }

// carryRelease sends the newest release and its files to each other gateway
// until each one has them all.
func (s *Server) carryRelease(ctx context.Context) {
	took := map[string]approval.Hash{} // by gateway: the release that it has with its files
	s.carryLoop(ctx, s.releases.carry, func() bool {
		held := s.releases.held.Load()
		newest, ok := held.chain.Newest()
		if !ok || s.cfg.Name == "" || s.cfg.Party.Origin == "" {
			return true
		}
		all := true
		for _, g := range s.otherGateways() {
			if took[g.Name] == newest.Hash {
				continue
			}
			whole, err := s.sendRelease(ctx, g, held)
			if err != nil {
				s.logf("release: send release %d to %s: %v", newest.Number, g.Name, err)
				all = false
			} else if whole {
				took[g.Name] = newest.Hash
			}
		}
		return all
	})
}

// sendRelease says whether the gateway to has all files now. It is false with no
// error when this gateway lacks one itself: the last part of it wakes the loop.
func (s *Server) sendRelease(ctx context.Context, to gateway, held *heldRelease) (whole bool, err error) {
	lacks, err := s.askRelease(ctx, to, "/relay/release", relayMessage{Kind: releaseKind, Release: &release.Bundle{Releases: held.chain.Signed(), Content: held.content}})
	if err != nil {
		return false, err
	}
	mine, err := s.lacks(held.content)
	if err != nil {
		return false, err
	}
	whole = true
	for _, t := range held.content.Targets() {
		if _, ok := lacks[t]; !ok {
			continue
		}
		if _, ok := mine[t]; ok {
			whole = false
			continue
		}
		if err := s.sendFile(ctx, to, t, held.content.Files[t], lacks[t]); err != nil {
			return false, err
		}
	}
	return whole, nil
}

func (s *Server) sendFile(ctx context.Context, to gateway, t release.Target, f release.File, has int64) error {
	for {
		if has < 0 || has >= f.Size {
			return fmt.Errorf("it says that it has %d bytes of the file for %s", has, t)
		}
		data, err := s.releases.files.Part(f, has)
		if err != nil {
			return err
		}
		lacks, err := s.askRelease(ctx, to, "/relay/release-part", relayMessage{Kind: releasePartKind, Part: &releasePart{t, has, data}})
		if err != nil {
			return err
		}
		now, more := lacks[t]
		if !more {
			return nil
		}
		if now <= has { // also ends a loop with a gateway that keeps nothing
			return fmt.Errorf("it did not keep a part of the file for %s", t)
		}
		has = now
	}
}

// askRelease posts msg to a page of the gateway to, and reads which files that
// one lacks.
func (s *Server) askRelease(ctx context.Context, to gateway, path string, msg relayMessage) (map[release.Target]int64, error) {
	msg.From, msg.To, msg.Time = s.cfg.Name, to.Name, s.cfg.Now()
	payload, err := json.Marshal(msg)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, relayTimeout)
	defer cancel()
	res, err := s.callGateway(ctx, to.Name, path, s.key.Sign(payload))
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, fmt.Errorf("the vakhter on %s is too old for this: upgrade it", to.Name)
	default:
		return nil, fmt.Errorf("%s refused it (HTTP %d); its log says why", to.Name, res.StatusCode)
	}
	var signed gatewaykey.Signed
	if err := decodeAnswer(res.Body, &signed); err != nil {
		return nil, err
	}
	answer, err := s.openRelay(signed, releaseHasKind, anyGateway)
	if err != nil {
		return nil, err
	}
	if answer.From != to.Name {
		return nil, fmt.Errorf("%s answered for %s", answer.From, to.Name)
	}
	return answer.Lacks, nil
}

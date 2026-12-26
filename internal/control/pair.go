package control

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/url"
	"time"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/audit"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
	"github.com/glebglazov/vakhter/internal/roster"
)

// To pair, the gateway shows an invite at its terminal, an iPhone or iPad
// answers with a roster that lists the gateway, and the owner types the digits
// that the phone shows. Whoever reads the terminal has the secret of the invite
// and could answer first. Two things stop that: the gateway takes one answer
// and signs which one it took, so the phone that came second shows no digits,
// and the roster counts only after the digits.

type pairing struct {
	invite  approval.Invite
	expires time.Time
	replace bool
	offer   *heldRoster   // the answer that came
	offered chan struct{} // closed when offer is set
}

var errNoPairing = errors.New("no pairing waits: it is unknown, done or expired")

// startPairing opens an invite in place of an open one. replace lets the answer
// throw away the roster that the gateway has, for an owner who lost every phone
// on it. The caller makes sure that root asks.
func (s *Server) startPairing(replace bool) (*pairing, error) {
	page, err := url.Parse(s.cfg.Party.Origin)
	if err != nil || page.Host == "" || s.cfg.Name == "" {
		return nil, errors.New("this gateway has no approval page, so no phone can reach it")
	}
	p := &pairing{
		invite:  approval.Invite{Host: page.Host, Key: s.key.Public()},
		expires: s.cfg.Now().Add(s.cfg.EnrollWait), replace: replace, offered: make(chan struct{}),
	}
	if _, err := rand.Read(p.invite.Secret[:]); err != nil {
		return nil, err
	}
	s.rosters.mu.Lock()
	defer s.rosters.mu.Unlock()
	if s.rosters.held.Load() != nil && !replace {
		return nil, errors.New("this gateway is paired already")
	}
	s.rosters.pair = p
	return p, nil
}

// endPairing closes p, so that no answer to it counts any more.
func (s *Server) endPairing(p *pairing) {
	s.rosters.mu.Lock()
	defer s.rosters.mu.Unlock()
	if s.rosters.pair == p {
		s.rosters.pair = nil
	}
}

// Welcome takes the answer to the open invite and holds it for the digits. It
// signs which roster it took. An answer without the secret leaves the invite
// open, or anybody on the tailnet could end it.
func (s *Server) Welcome(w approval.Welcome) (gatewaykey.Signed, error) {
	entry := audit.Entry{Time: s.cfg.Now(), Op: "pair.welcome"}
	r, err := s.takeWelcome(w)
	if err != nil {
		entry.Outcome, entry.Reason = audit.Refused, err.Error()
		s.cfg.Audit.Write(entry)
		s.logf("pair: %v", err)
		return gatewaykey.Signed{}, err
	}
	entry.Outcome, entry.Reason = audit.Done, describeRoster(r)+", waits for its digits"
	s.cfg.Audit.Write(entry)
	return s.signAnswer(approval.Answer{Nonce: r.Hash().String()})
}

func (s *Server) takeWelcome(w approval.Welcome) (roster.Roster, error) {
	s.rosters.mu.Lock()
	defer s.rosters.mu.Unlock()
	p := s.rosters.pair
	switch {
	case p == nil || !s.cfg.Now().Before(p.expires):
		return roster.Roster{}, errNoPairing
	case !p.invite.Fits(w):
		return roster.Roster{}, errors.New("an answer to the invite from somebody who did not see it")
	case p.offer != nil:
		return roster.Roster{}, errors.New("the invite has an answer already")
	}
	r, err := roster.Open(w.Roster)
	if err != nil {
		return roster.Roster{}, err
	}
	if !r.Lists(s.cfg.Name, s.key.Public()) {
		return roster.Roster{}, errors.New("the roster of the answer does not list this gateway with its key")
	}
	if p.offer, err = holdRoster(w.Roster, r); err != nil {
		return roster.Roster{}, err
	}
	close(p.offered)
	return r, nil
}

// confirmPairing keeps the roster of the answer when digits are its digits. It
// gives one try: a wrong one ends the pairing, and nothing is kept.
func (s *Server) confirmPairing(p *pairing, digits string) (roster.Roster, error) {
	entry := audit.Entry{Time: s.cfg.Now(), Op: "pair.confirm"}
	r, err := s.keepPaired(p, digits)
	if err != nil {
		entry.Outcome, entry.Reason = audit.Refused, err.Error()
	} else {
		entry.Outcome, entry.Reason = audit.Done, describeRoster(r)
	}
	s.cfg.Audit.Write(entry)
	return r, err
}

func (s *Server) keepPaired(p *pairing, digits string) (roster.Roster, error) {
	s.rosters.mu.Lock()
	defer s.rosters.mu.Unlock()
	if s.rosters.pair != p || !s.cfg.Now().Before(p.expires) {
		return roster.Roster{}, errNoPairing
	}
	if p.offer == nil {
		return roster.Roster{}, errors.New("no phone answered the invite yet")
	}
	s.rosters.pair = nil
	if subtle.ConstantTimeCompare([]byte(digits), []byte(p.offer.now.Hash().Digits())) != 1 {
		return roster.Roster{}, errors.New("these are not the digits of the roster that came; nothing is kept")
	}
	if err := s.keepRoster(p.offer); err != nil {
		return roster.Roster{}, err
	}
	return p.offer.now, nil
}

// signAnswer signs an answer for an app with the gateway key.
func (s *Server) signAnswer(a approval.Answer) (gatewaykey.Signed, error) {
	a.Kind = approval.AnswerKind
	payload, err := json.Marshal(a)
	if err != nil {
		return gatewaykey.Signed{}, err
	}
	return s.key.Sign(payload), nil
}

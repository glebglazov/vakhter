package control

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/audit"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/secrets"
)

// A lead gateway sends the owner secrets of every other gateway. The owner
// signs a Send in the app, which names the secrets, the gateways that get them
// and an end time. It names no lead gateway, so it is not tied to one ask. The
// lead keeps the signed Send and tries until each gateway took it or its time
// is over. The values still go only to an open ask of the receiver, sealed to
// the key of that ask: for a receiver that did not ask, the lead first tells it
// to. The receiver checks the signature itself and takes each Send once.

const (
	// leadAskWait is below relayTimeout, so a lead gateway that is off does
	// not keep an ask away from the next one for long.
	leadAskWait = 10 * time.Second
	// nudgedAskWait is how long an ask stays open that a lead told this gateway
	// to make. The lead has the approval already, so the values come at once.
	nudgedAskWait = time.Minute
)

// askKept is how long a lead keeps the request of an ask that the asker does
// not repeat. The asker repeats it each RelayRetry, so a request goes away when
// its asker got the secrets in another way.
func (s *Server) askKept() time.Duration { return 4 * s.cfg.RelayRetry }

// askOfGateway is the newest ask of one gateway, on the lead.
type askOfGateway struct {
	nonce string
	key   *[32]byte
	seen  time.Time
}

// sendRequest is a Send that waits for the signature of the owner.
type sendRequest struct {
	p      *pendingOp
	asker  string        // the gateway whose ask made it; empty: the owner ran secrets sync
	closed chan struct{} // closed when another request or a signature covers it
}

// signedSend is a Send with the signature of the owner, on the lead.
type signedSend struct {
	Signed approval.Signed `json:"signed"`
	Left   []string        `json:"left"` // the gateways that did not take it yet
	send   approval.Send   // what Signed says
}

// sendsFile outlives a restart. It has names of secrets and no value.
type sendsFile struct {
	Approved []*signedSend `json:"approved,omitempty"`
	// Taken are the IDs that this gateway took as a receiver, until when each
	// one must stay refused.
	Taken map[string]time.Time `json:"taken,omitempty"`
	// Ages are of the values that this gateway got last. A lead that was asleep
	// can bring the value of before a rotation.
	Ages map[string]valueAge `json:"ages,omitempty"`
}

// valueAge says how old the value of one secret is. It goes with the value from
// gateway to gateway, so it does not depend on which send brought it.
type valueAge struct {
	Loaded int64 `json:"loaded"` // when the owner loaded it on a lead, in Unix milliseconds
	Here   int64 `json:"here"`   // when it came to this gateway
}

func (s *Server) sendsPath() string { return filepath.Join(s.cfg.State, "sends.json") }

func (s *Server) loadSends() error {
	var file sendsFile
	if err := readJSON(s.sendsPath(), &file); err != nil {
		return err
	}
	for _, a := range file.Approved {
		if err := a.Signed.Read(approval.KindSend, &a.send); err != nil {
			return fmt.Errorf("%s: %w", s.sendsPath(), err)
		}
	}
	if file.Taken == nil {
		file.Taken = map[string]time.Time{}
	}
	if file.Ages == nil {
		file.Ages = map[string]valueAge{}
	}
	s.rmu.Lock()
	defer s.rmu.Unlock()
	s.relay.sendsFile = file
	return nil
}

// isLead says if the running policy makes this gateway a lead.
func (s *Server) isLead() bool {
	me, ok := s.self()
	return ok && me.Role == policy.RoleLead
}

// policySends says if the running policy lets from send its owner secrets to
// the gateway to. openRelay asks it, after it found both on the roster.
func (s *Server) policySends(from, to policy.Member) bool {
	return s.view.Load().approved.SendsTo(from.Name, to.Name)
}

// senders names the gateways that send this one its owner secrets, sorted.
func (s *Server) senders() []string {
	return s.linked(func(o string) bool { return s.view.Load().approved.SendsTo(o, s.cfg.Name) })
}

// receivers names the gateways that this one sends owner secrets to, sorted.
func (s *Server) receivers() []string {
	return s.linked(func(o string) bool { return s.view.Load().approved.SendsTo(s.cfg.Name, o) })
}

func (s *Server) linked(is func(other string) bool) []string {
	if s.cfg.Name == "" {
		return nil
	}
	var out []string
	for _, g := range s.otherGateways() {
		if is(g.Name) {
			out = append(out, g.Name)
		}
	}
	slices.Sort(out)
	return out
}

func secretNames(values []HandoffValue) []string {
	var out []string
	for _, v := range values {
		out = append(out, v.ID)
	}
	slices.Sort(out)
	return out
}

func only(values []HandoffValue, names []string) []HandoffValue {
	return slices.DeleteFunc(slices.Clone(values), func(v HandoffValue) bool { return !slices.Contains(names, v.ID) })
}

func isSubset(part, whole []string) bool {
	return !slices.ContainsFunc(part, func(n string) bool { return !slices.Contains(whole, n) })
}

func namesAny(names, of []string) bool {
	return slices.ContainsFunc(names, func(n string) bool { return slices.Contains(of, n) })
}

// leadAsk takes an ask on a lead. The same ask comes again and again while it is
// open, which keeps its request, and makes it again after a restart of this lead.
func (s *Server) leadAsk(msg relayMessage) error {
	s.rmu.Lock()
	old, ok := s.relay.asked[msg.From]
	s.rmu.Unlock()
	again := ok && old.nonce == msg.Nonce
	entry := audit.Entry{Time: s.cfg.Now(), Op: "relay.ask"}
	reason, err := s.takeLeadAsk(msg, again)
	switch {
	case errors.Is(err, errNotSigned):
		return err
	case err != nil:
		entry.Outcome, entry.Reason = audit.Refused, err.Error()
		s.logf("relay: %v", err)
	case again:
		return nil
	default:
		entry.Outcome, entry.Reason = audit.Done, reason
	}
	s.cfg.Audit.Write(entry)
	return err
}

// errNotSigned is a normal answer, so no log has it: the gateway then asks again.
var errNotSigned = errors.New("the owner signed no send for this ask yet")

func (s *Server) takeLeadAsk(msg relayMessage, again bool) (string, error) {
	if !again {
		if err := s.firstUse(msg); err != nil {
			return "", err
		}
	}
	if len(msg.Key) != 32 {
		return "", fmt.Errorf("an ask from %s with no ask key", msg.From)
	}
	if !s.appsReady() {
		return "", fmt.Errorf("%s asks for its owner secrets, and only the vakhter app approves a send of a lead gateway: this gateway is not paired with it", msg.From)
	}
	to, ok := s.gateway(msg.From)
	if !ok {
		return "", fmt.Errorf("%s is not in the gateways any more", msg.From)
	}
	if !s.rosterNow().Lists(msg.From, to.Key) {
		return "", fmt.Errorf("%s asks for its owner secrets, and it is not paired with the vakhter app: run sudo vakhter setup there", msg.From)
	}
	values, lacks := s.relaySet(msg.From)
	if msg.Send == "" {
		values = only(values, msg.Want)
	}
	if len(values) == 0 {
		return "", fmt.Errorf("%s asks for its owner secrets, and this gateway holds none of them: run vakhter secrets load here", msg.From)
	}
	names := secretNames(values)
	s.rmu.Lock()
	defer s.rmu.Unlock()
	covers := func(a *signedSend) bool {
		if msg.Send != "" {
			return a.send.ID == msg.Send
		}
		return isSubset(names, a.send.For(to.Key))
	}
	// The receiver refuses what a phone signed that is no approver any more.
	approver := func(a *signedSend) bool {
		_, ok := s.rosterNow().Approver(a.Signed.By)
		return ok
	}
	signed := slices.ContainsFunc(s.relay.Approved, func(a *signedSend) bool {
		return slices.Contains(a.Left, msg.From) && a.send.Check(s.cfg.Now()) == nil && approver(a) && covers(a) && !namesAny(a.send.For(to.Key), lacks)
	})
	if msg.Signed && !signed {
		return "", errNotSigned
	}
	if msg.Send != "" && !signed {
		return "", fmt.Errorf("%s asks for a send that this gateway does not have", msg.From)
	}
	s.relay.asked[msg.From] = askOfGateway{nonce: msg.Nonce, key: (*[32]byte)(msg.Key), seen: s.cfg.Now()}
	if signed {
		s.wakeDeliver()
		return msg.From + " asks for secrets that the owner approved already", nil
	}
	if !slices.ContainsFunc(s.relay.requests, func(r *sendRequest) bool { return isSubset(names, r.p.send.For(to.Key)) }) {
		if _, err := s.openSend([]approval.Receiver{{Gateway: to.Key, Secrets: names}}, msg.From); err != nil {
			return "", err
		}
	}
	return fmt.Sprintf("%s asks for %s", msg.From, describeValues(values)), nil
}

func (s *Server) newSend(to []approval.Receiver) (approval.Send, error) {
	id := make([]byte, 16)
	_, err := rand.Read(id)
	return approval.Send{ID: base64.RawURLEncoding.EncodeToString(id), Ends: s.cfg.Now().Add(approval.SendGood).Unix(), To: to}, err
}

// openSend asks the owner to sign a Send, in one request. It closes the requests
// that the new one covers. The caller holds rmu.
func (s *Server) openSend(to []approval.Receiver, asker string) (*sendRequest, error) {
	send, err := s.newSend(to)
	if err != nil {
		return nil, err
	}
	p, err := s.addPending(&pendingOp{text: s.sendWords(send), send: &send, accepts: []policy.ProofKind{policy.App}}, relayWait)
	if err != nil {
		return nil, err
	}
	s.closeCovered(send)
	r := &sendRequest{p: p, asker: asker, closed: make(chan struct{})}
	s.relay.requests = append(s.relay.requests, r)
	s.dispatch(p)
	go s.awaitSend(r)
	return r, nil
}

// closeCovered ends the requests that send covers. The caller holds rmu.
func (s *Server) closeCovered(send approval.Send) {
	s.relay.requests = slices.DeleteFunc(s.relay.requests, func(r *sendRequest) bool {
		covered := coveredBy(*r.p.send, send)
		if covered {
			close(r.closed)
		}
		return covered
	})
}

func coveredBy(old, next approval.Send) bool {
	return !slices.ContainsFunc(old.To, func(r approval.Receiver) bool { return !isSubset(r.Secrets, next.For(r.Gateway)) })
}

// sendWords is the Send in words, for a notice, the history and the terminal.
// The app writes its own.
func (s *Server) sendWords(send approval.Send) string {
	var names, lines []string
	for _, r := range send.To {
		name := s.nameOf(r)
		names = append(names, name)
		lines = append(lines, name+": "+strings.Join(r.Secrets, ", "))
	}
	return fmt.Sprintf("Send secrets to %s.\n\n%s\n\nGood until %s.", strings.Join(names, ", "), strings.Join(lines, "\n"), time.Unix(send.Ends, 0).UTC().Format("2006-01-02 15:04 UTC"))
}

func (s *Server) nameOf(r approval.Receiver) string {
	for _, g := range s.gateways() {
		if g.Key.Equal(r.Gateway) {
			return g.Name
		}
	}
	return "a gateway that is not listed"
}

// awaitSend waits for the signature, and ends the request when nobody needs it.
func (s *Server) awaitSend(r *sendRequest) {
	defer func() {
		s.rmu.Lock()
		s.relay.requests = slices.DeleteFunc(s.relay.requests, func(o *sendRequest) bool { return o == r })
		s.rmu.Unlock()
		s.dropPending(r.p)
	}()
	look := time.NewTicker(s.cfg.RelayRetry)
	defer look.Stop()
	for {
		select {
		case <-r.p.proven:
			s.keepSigned(*r.p.given.signed, *r.p.send)
			return
		case <-r.closed:
			return
		case <-look.C:
			if s.cfg.Now().Before(r.p.expires) && (r.asker == "" || s.stillAsks(r.asker)) {
				continue
			}
			select {
			case <-r.p.proven: // it came in the same moment
				s.keepSigned(*r.p.given.signed, *r.p.send)
			default:
			}
			return
		}
	}
}

func (s *Server) stillAsks(name string) bool {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	a, ok := s.relay.asked[name]
	return ok && s.cfg.Now().Sub(a.seen) < s.askKept()
}

// approveSend is the signature of the owner under the Send that waits.
func (s *Server) approveSend(nonce string, signed approval.Signed) (string, error) {
	reason := ""
	err := s.markProven(nonce, policy.App, func(p *pendingOp) error {
		if p.send == nil {
			return errors.New("the operation is not a send of secrets")
		}
		var err error
		p.given, reason, err = s.sendProof(signed, p.send)
		return err
	})
	return reason, err
}

// sendProof checks what an app signed for a Send that waits, and says it in
// words.
func (s *Server) sendProof(signed approval.Signed, want *approval.Send) (given, string, error) {
	who, ok := s.rosterNow().Approver(signed.By)
	if !ok {
		return given{}, "", errors.New("the signer is not an approver on the roster")
	}
	if err := signed.Check(who.Approve); err != nil {
		return given{}, "", err
	}
	var send approval.Send
	if err := signed.Read(approval.KindSend, &send); err != nil {
		return given{}, "", err
	}
	switch {
	case !reflect.DeepEqual(send, *want):
		return given{}, "", errors.New("the app signed another send than the one that waits")
	case !s.appsReady():
		return given{}, "", errors.New("this gateway is not on the roster any more")
	}
	return given{by: who.Name, signed: &signed}, "approved by " + who.Name, nil
}

// keepSigned keeps a signed Send, and wakes who delivers it. An older one loses
// each receiver that the new one covers.
func (s *Server) keepSigned(signed approval.Signed, send approval.Send) {
	next := &signedSend{Signed: signed, send: send}
	for _, to := range send.To {
		next.Left = append(next.Left, s.nameOf(to))
	}
	s.rmu.Lock()
	defer s.rmu.Unlock()
	for _, old := range s.relay.Approved {
		for _, to := range old.send.To {
			if isSubset(to.Secrets, send.For(to.Gateway)) {
				old.took(s.nameOf(to))
			}
		}
	}
	s.relay.Approved = append(s.relay.Approved, next)
	s.saveSends()
	s.wakeDeliver()
}

// sendsLeft names the gateways that did not take a signed Send yet, sorted.
func (s *Server) sendsLeft() []string {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	var out []string
	for _, a := range s.relay.Approved {
		if a.send.Check(s.cfg.Now()) == nil {
			out = append(out, a.Left...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (a *signedSend) took(name string) {
	a.Left = slices.DeleteFunc(a.Left, func(n string) bool { return n == name })
}

// saveSends writes what outlives a restart, without what is over. With no file,
// a lead asks the owner again after a restart, so it goes on. The caller holds
// rmu.
func (s *Server) saveSends() {
	if err := s.writeSends(); err != nil {
		s.logf("relay: keep the sends: %v", err)
	}
}

func (s *Server) writeSends() error {
	now := s.cfg.Now()
	s.relay.Approved = slices.DeleteFunc(s.relay.Approved, func(a *signedSend) bool { return len(a.Left) == 0 || a.send.Check(now) != nil })
	for id, until := range s.relay.Taken {
		if !now.Before(until) {
			delete(s.relay.Taken, id)
		}
	}
	return writeJSON(s.sendsPath(), s.relay.sendsFile)
}

func (s *Server) wakeDeliver() {
	select {
	case s.relay.deliver <- struct{}{}:
	default:
	}
}

// deliverLoop runs for as long as ctx. It brings each signed Send to each of its
// gateways, and waits longer after each try that left one. A signature, a new
// ask and a start make it try at once.
func (s *Server) deliverLoop(ctx context.Context) {
	retry := s.cfg.RelayRetry
	for {
		var again <-chan time.Time
		if s.deliverAll(ctx) {
			retry = s.cfg.RelayRetry
		} else {
			again, retry = time.After(retry), min(retry*2, relayMaxRetry)
		}
		select {
		case <-ctx.Done():
			return
		case <-again:
		case <-s.relay.deliver:
		}
	}
}

// deliverAll says if no gateway is left.
func (s *Server) deliverAll(ctx context.Context) bool {
	type delivery struct {
		a  *signedSend
		to string
	}
	isLead := s.isLead()
	receivers := s.receivers()
	var all []delivery
	s.rmu.Lock()
	for _, a := range s.relay.Approved {
		if a.send.Check(s.cfg.Now()) != nil {
			a.Left = nil
		}
		a.Left = slices.DeleteFunc(a.Left, func(to string) bool { return !isLead || !slices.Contains(receivers, to) })
		for _, to := range a.Left {
			all = append(all, delivery{a, to})
		}
	}
	s.rmu.Unlock()
	var wg sync.WaitGroup
	for _, d := range all {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.deliverTo(ctx, d.a, d.to); err != nil {
				s.logf("relay: send to %s: %v", d.to, err)
			}
		}()
	}
	wg.Wait()
	s.rmu.Lock()
	defer s.rmu.Unlock()
	if len(all) > 0 {
		s.saveSends()
	}
	return !slices.ContainsFunc(s.relay.Approved, func(a *signedSend) bool { return len(a.Left) > 0 })
}

// deliverTo sends the values for the ask that the receiver has open. With no ask
// there, it tells the receiver to make one, which wakes deliverLoop again.
func (s *Server) deliverTo(ctx context.Context, a *signedSend, to string) error {
	g, ok := s.gateway(to)
	if !ok {
		return errors.New("it is not in the gateways any more")
	}
	held, lacks := s.relaySet(to)
	values := only(held, a.send.For(g.Key))
	if len(values) == 0 {
		return errors.New("this gateway holds none of its secrets: run vakhter secrets load here")
	}
	if namesAny(a.send.For(g.Key), lacks) {
		// The receiver takes a send once, so a part of it would use it up.
		return errors.New("this gateway does not hold each secret of the send: run vakhter secrets load here")
	}
	s.rmu.Lock()
	ask, ok := s.relay.asked[to]
	s.rmu.Unlock()
	if !ok || s.cfg.Now().Sub(ask.seen) >= s.askKept()/2 {
		ctx, cancel := context.WithTimeout(ctx, relayTimeout)
		defer cancel()
		return s.tellToAsk(ctx, to, a.send.ID)
	}
	sealed, err := sealValues(values, ask.key)
	if err != nil {
		return err
	}
	entry := audit.Entry{Time: s.cfg.Now(), Op: "secrets.send"}
	defer func() { s.cfg.Audit.Write(entry) }()
	err = s.postSigned(ctx, to, "/relay/values", relayMessage{Kind: relayValuesKind, Nonce: ask.nonce, Sealed: sealed, Approval: &a.Signed})
	s.rmu.Lock()
	defer s.rmu.Unlock()
	if s.relay.asked[to].nonce == ask.nonce {
		delete(s.relay.asked, to) // the receiver takes one answer for an ask
	}
	if err != nil {
		entry.Outcome, entry.Reason = audit.Error, err.Error()
		return err
	}
	entry.Outcome, entry.Reason = audit.Done, fmt.Sprintf("sent %s to %s", describeValues(values), to)
	a.took(to)
	return nil
}

// tellToAsk makes the gateway to ask for a Send that the owner signed. send is
// empty for a source that the policy names with secrets_from.
func (s *Server) tellToAsk(ctx context.Context, to, send string) error {
	nonce, err := newNonce()
	if err != nil {
		return err
	}
	return s.postSigned(ctx, to, "/relay/sync", relayMessage{Kind: relaySyncKind, Nonce: nonce, Send: send})
}

// postSigned signs m for the gateway to and posts it there.
func (s *Server) postSigned(ctx context.Context, to, path string, m relayMessage) error {
	m.From, m.To, m.Time = s.cfg.Name, to, s.cfg.Now()
	payload, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return s.postRelay(ctx, to, path, s.key.Sign(payload))
}

// leadSync is secrets sync on a lead: one request for every other gateway, also
// for one that is off.
func (s *Server) leadSync() (SyncResult, error) {
	res := SyncResult{Lead: true}
	var to []approval.Receiver
	for _, name := range s.receivers() {
		if g, _ := s.gateway(name); !s.rosterNow().Lists(name, g.Key) {
			// The app signs for no gateway that it does not know.
			res.Failed = append(res.Failed, name+": it is not paired with the vakhter app: run sudo vakhter setup there")
			continue
		}
		values := s.relayValues(name)
		if len(values) == 0 {
			res.Failed = append(res.Failed, name+": this gateway holds none of its secrets: run vakhter secrets load here")
			continue
		}
		g, ok := s.gateway(name)
		if !ok {
			continue
		}
		to = append(to, approval.Receiver{Gateway: g.Key, Secrets: secretNames(values)})
		res.Waiting = append(res.Waiting, name)
	}
	if len(to) == 0 {
		return res, nil
	}
	s.rmu.Lock()
	defer s.rmu.Unlock()
	// A second sync with nothing new sends no second notice.
	if slices.ContainsFunc(s.relay.requests, func(r *sendRequest) bool { return coveredBy(approval.Send{To: to}, *r.p.send) }) {
		return res, nil
	}
	_, err := s.openSend(to, "")
	return res, err
}

// errTaken: nothing is wrong, and the lead must not try again.
var errTaken = errors.New("this gateway took the send already")

// checkSend is the receiver side. The owner signed a Send that names this
// gateway and each secret that came, its time is not over, and this gateway did
// not take it before. Who brings it does not count here: openRelay lets only a
// lead. The values are not a part of what the owner signs.
func (s *Server) checkSend(signed *approval.Signed, values []HandoffValue) (approval.Send, error) {
	var send approval.Send
	if signed == nil {
		return send, errors.New("the send has no approval of the vakhter app")
	}
	if !s.appsReady() {
		return send, errors.New("this gateway is not paired with the vakhter app, so it cannot check the approval")
	}
	who, ok := s.rosterNow().Approver(signed.By)
	if !ok {
		return send, errors.New("the signer of the approval is not an approver on the roster of this gateway")
	}
	if err := signed.Check(who.Approve); err != nil {
		return send, err
	}
	if err := signed.Read(approval.KindSend, &send); err != nil {
		return send, err
	}
	if err := send.Check(s.cfg.Now()); err != nil {
		return send, err
	}
	s.rmu.Lock()
	_, taken := s.relay.Taken[send.ID]
	s.rmu.Unlock()
	mine := send.For(s.key.Public())
	switch {
	case len(mine) == 0:
		return send, errors.New("the owner approved this send for other gateways")
	case !isSubset(secretNames(values), mine):
		return send, errors.New("the owner approved other secrets than what came")
	case taken:
		return send, errTaken
	}
	return send, nil
}

// notOlder leaves out each value that is older than the one that this gateway got
// last. When it lost that one in a restart, the owner can still approve an older
// value, because a gateway with no value is worse. An approval from before the
// newer value came does not count for this. The caller holds s.mu.
func (s *Server) notOlder(send approval.Send, values []HandoffValue) []HandoffValue {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	limit := s.cfg.Now().Add(relaySkew).UnixMilli()
	made := time.Unix(send.Ends, 0).Add(-approval.SendGood).UnixMilli()
	return slices.DeleteFunc(values, func(v HandoffValue) bool {
		age := s.relay.Ages[v.ID]
		if age.Loaded > limit || age.Here > limit {
			return false // the clock was wrong then, so the age says nothing
		}
		id, err := secrets.ParseID(v.ID)
		_, held := s.cur.Vault[id]
		return err == nil && v.Loaded < age.Loaded && (held || made < age.Here)
	})
}

// noteLoad remembers when the owner read these values. The caller holds s.mu.
func (s *Server) noteLoad(given map[secrets.ID]secrets.Secret, read time.Time) {
	if len(given) == 0 || len(s.view.Load().approved.Leads()) == 0 {
		return
	}
	s.rmu.Lock()
	defer s.rmu.Unlock()
	for id := range given {
		s.relay.Ages[id.String()] = valueAge{Loaded: read.UnixMilli(), Here: s.cfg.Now().UnixMilli()}
	}
	s.saveSends()
}

// take remembers that this gateway took the send, before it uses the values. A
// gateway that cannot remember it takes nothing, or the send would work twice.
func (s *Server) take(send approval.Send, values []HandoffValue) error {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	if _, ok := s.relay.Taken[send.ID]; ok {
		return errTaken
	}
	// Longer than the send is good, for a clock that goes back.
	s.relay.Taken[send.ID] = time.Unix(send.Ends, 0).Add(approval.SendGood)
	before := maps.Clone(s.relay.Ages)
	now := s.cfg.Now().UnixMilli()
	for _, v := range values {
		s.relay.Ages[v.ID] = valueAge{Loaded: min(v.Loaded, now), Here: now}
	}
	if err := s.writeSends(); err != nil {
		delete(s.relay.Taken, send.ID)
		s.relay.Ages = before
		return err
	}
	return nil
}

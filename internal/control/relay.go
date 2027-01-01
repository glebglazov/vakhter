package control

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/audit"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
	"github.com/glebglazov/vakhter/internal/phoneroot"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/release"
	"github.com/glebglazov/vakhter/internal/secrets"
	"golang.org/x/crypto/nacl/box"
)

// A gateway whose entry in the policy has secrets_from never needs the owner
// to type the 1Password password on it. It asks the gateway that it names,
// the source, for its owner secrets. The source holds them already (see
// policy.Holds), asks the owner on its own page with its own text, and after
// the proof sends the values to the asker's approval page. Each message is
// signed with the sender's gateway key, which the policy on both sides lists,
// so a process that only shares a gateway's tailnet address can neither ask
// nor send. Each ask carries the public half of a new ask key, and the source
// seals the values to it, so they are readable only by the process that made
// that ask, whatever ends the TLS connection. The values pass only through
// memory: never a disk, a log, an error or the audit log, which holds counts.
//
// With lead gateways, each of them is a source of every other gateway.
// leadsend.go has what is different there.

const (
	relayAskKind    = "vakhter/relay-ask/2"
	relayValuesKind = "vakhter/relay-values/2"
	// relaySkew is how far the time of a message may be from this gateway's
	// clock. With the nonce, it keeps an old message from working again.
	relaySkew = 5 * time.Minute
	// relayWait is how long the source waits for the proof of a send, and how
	// long the asker keeps the nonce of its ask open. A reboot at night may
	// wait for the owner to wake up and see the notice.
	relayWait = time.Hour
	// relayQuiet is how long the asker tries the source before it tells the
	// phones that the source does not answer and that a load on the asker
	// itself is the way, when its policy allows that.
	relayQuiet    = 2 * time.Minute
	relayMaxRetry = 10 * time.Minute
	relayTimeout  = 30 * time.Second
)

// relayMessage is what one gateway signs for another.
type relayMessage struct {
	Kind   string    `json:"kind"`
	From   string    `json:"from"`
	To     string    `json:"to"`
	Nonce  string    `json:"nonce"` // the asker's, so a send answers one ask
	Time   time.Time `json:"time"`
	Key    []byte    `json:"key,omitempty"`    // an ask: the public half of its ask key
	Sealed []byte    `json:"sealed,omitempty"` // a send: the values, sealed to the ask key
	// Approval is what the app of the owner signed for this send. The asker
	// checks it itself before a value takes the place of a held one.
	Approval *approval.Signed `json:"approval,omitempty"`
	// Want are the secrets that the asker lacks. An older source does not read
	// it, and sends all.
	Want []string `json:"want,omitempty"`
	// Send is the ID of a send that the owner signed: a lead tells its receiver
	// to ask for it, and the receiver does.
	Send string `json:"send,omitempty"`
	// Signed: the ask is only for a send that the owner signed already, so the
	// lead makes no request for it.
	Signed  bool            `json:"signed,omitempty"`
	Notice  *notice         `json:"notice,omitempty"`
	Policy  *signedPolicy   `json:"policy,omitempty"`
	Staged  *stagedPolicy   `json:"staged,omitempty"`
	State   *GatewayState   `json:"state,omitempty"`
	Compare *secretsCompare `json:"compare,omitempty"`
	// Secrets: a person wants to know if the secrets are those of the source. It
	// goes with a state ask, and then with the compare ask that it starts.
	Secrets bool              `json:"secrets,omitempty"`
	Release *release.Bundle   `json:"release,omitempty"`
	Part    *releasePart      `json:"part,omitempty"`
	CAs     *phoneroot.Bundle `json:"cas,omitempty"`
	// Lacks is the answer to release and part: the files that are not whole, each with
	// the number of bytes that are there.
	Lacks map[release.Target]int64 `json:"lacks,omitempty"`
}

// openAsk is an ask of this gateway that waits for its send. The private half
// of its ask key lives only here, and goes when the ask closes.
type openAsk struct {
	until    time.Time
	pub, key *[32]byte
	to       string // the gateway that got it
	send     string // the send that it is for; empty: for what this gateway lacks
	signed   bool   // relayMessage.Signed, for its first post
}

// sealValues seals the values of a send to the public half of an ask key, as
// an anonymous sealed box: X25519 with a key pair made for this one box, and
// XSalsa20-Poly1305. The plain JSON is zeroed after.
func sealValues(values []HandoffValue, to *[32]byte) ([]byte, error) {
	plain, err := json.Marshal(values)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	return box.SealAnonymous(nil, plain, to, rand.Reader)
}

// openValues opens what sealValues sealed, with the ask key of the open ask.
func openValues(sealed []byte, ask openAsk) ([]HandoffValue, error) {
	plain, ok := box.OpenAnonymous(nil, sealed, ask.pub, ask.key)
	if !ok {
		return nil, errors.New("values that the ask key of this ask does not open")
	}
	defer clear(plain)
	var values []HandoffValue
	if err := json.Unmarshal(plain, &values); err != nil {
		return nil, errors.New("sealed values that are not JSON")
	}
	return values, nil
}

// relaySend is the one send that waits for a proof on the source, for one
// asker. The proof is for one ask, so a new ask of the same asker replaces the
// send. Who takes a send out of relayState.sends also drops p.
type relaySend struct {
	p        *pendingOp
	nonce    string
	to       *[32]byte     // the public half of the ask key
	replaced chan struct{} // closed when a new ask takes its place
}

// sendChallenge is the challenge of the operation that answers one ask. Both
// gateways make it from the ask, so the approval of the owner is good for this
// ask and its key, and for no other. It is a hash, so an asker cannot choose
// the nonce of an operation on the source.
func sendChallenge(nonce string, key *[32]byte) []byte {
	sum := sha256.Sum256(append([]byte("vakhter/relay-send/1\n"+nonce+"\n"), key[:]...))
	return sum[:]
}

// sendText is what the owner approves for a send. The asker makes it again
// from the values that came, and compares.
func sendText(values []HandoffValue, to string) string {
	return fmt.Sprintf("Send %s to %s.\n\nAsked by the gateway %s, signed with its key.", describeValues(values), to, to)
}

func describeValues(values []HandoffValue) string {
	counts := map[string]int{}
	for _, v := range values {
		counts[v.Source]++
	}
	return describeCounts(len(values), counts)
}

// relayState is the relay side of the gateway. rmu guards it.
type relayState struct {
	sends map[string]*relaySend // on the source, by asker
	// On a lead: the newest ask of each gateway, what waits for the owner, and a
	// wake of deliverLoop.
	asked    map[string]askOfGateway
	requests []*sendRequest
	deliver  chan struct{}
	sendsFile
	asks map[string]openAsk // on the asker: open asks, by nonce
	// compareKeys are on the source, by their public half.
	compareKeys map[[32]byte]openAsk
	seen        map[string]time.Time // on a notice hub: used nonces, until when a message with them is too old
}

// openRelay checks a message of another gateway: it is for this gateway, of
// kind, recent, from a gateway of the running policy that may send it as allowed says, and
// signed with that gateway's key. The reason of a refusal goes to the log, and
// the sender sees only 403.
func (s *Server) openRelay(signed gatewaykey.Signed, kind string, allowed func(from, me policy.Member) bool) (relayMessage, error) {
	// Anybody on the tailnet can send a message. Before the signature is good,
	// only the name of the sender is read, and it is short in the log.
	var sender struct {
		From string `json:"from"`
	}
	if err := json.Unmarshal(signed.Payload, &sender); err != nil {
		return relayMessage{}, errors.New("a relay message that is not JSON")
	}
	me, ok := s.self()
	if !ok {
		return relayMessage{}, fmt.Errorf("this gateway %q is not in the gateways of the policy", s.cfg.Name)
	}
	from, ok := s.gateway(sender.From)
	if !ok {
		return relayMessage{}, fmt.Errorf("a relay message from %.64q, which is not in the gateways of the policy", sender.From)
	}
	if _, err := signed.Open(from.Key); err != nil {
		return relayMessage{}, fmt.Errorf("a relay message from %s: %w", from.Name, err)
	}
	var claim relayMessage
	if err := json.Unmarshal(signed.Payload, &claim); err != nil || claim.From != from.Name {
		return relayMessage{}, fmt.Errorf("a relay message from %s that this vakhter cannot read", from.Name)
	}
	now := s.cfg.Now()
	switch {
	case claim.Kind != kind:
		return relayMessage{}, fmt.Errorf("a relay message from %s of kind %q where %q goes", from.Name, claim.Kind, kind)
	case claim.To != me.Name:
		return relayMessage{}, fmt.Errorf("a relay message from %s for %q", from.Name, claim.To)
	case claim.Time.Before(now.Add(-relaySkew)) || claim.Time.After(now.Add(relaySkew)):
		return relayMessage{}, fmt.Errorf("a relay message from %s with the time %s, too far from now", from.Name, claim.Time.Format(time.RFC3339))
	case !allowed(from.links, me):
		return relayMessage{}, fmt.Errorf("the policy does not let %s send %s to %s", from.Name, kind, me.Name)
	}
	return claim, nil
}

// firstUse refuses a message whose nonce this gateway saw before. A nonce
// stays in the list until the time of its message is too old for openRelay.
func (s *Server) firstUse(msg relayMessage) error {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	now := s.cfg.Now()
	for nonce, until := range s.relay.seen {
		if !now.Before(until) {
			delete(s.relay.seen, nonce)
		}
	}
	if _, ok := s.relay.seen[msg.Nonce]; ok || msg.Nonce == "" {
		return fmt.Errorf("a message from %s with a nonce that was used already", msg.From)
	}
	s.relay.seen[msg.Nonce] = msg.Time.Add(relaySkew)
	return nil
}

// RelayAsk is the source side of an ask: after the checks it makes one
// operation that waits for a proof, with this gateway's own text, and tells
// the phones.
func (s *Server) RelayAsk(signed gatewaykey.Signed) error {
	msg, err := s.openRelay(signed, relayAskKind, func(from, me policy.Member) bool { return s.policySends(me, from) })
	if err == nil && s.isLead() {
		return s.leadAsk(msg)
	}
	entry := audit.Entry{Time: s.cfg.Now(), Op: "relay.ask"}
	defer func() { s.cfg.Audit.Write(entry) }()
	if err == nil {
		// A recorded ask, sent again, would only open the same notice again.
		err = s.firstUse(msg)
	}
	if err != nil {
		entry.Outcome, entry.Reason = audit.Refused, err.Error()
		s.logf("relay: %v", err)
		return err
	}
	if len(msg.Key) != 32 {
		err := fmt.Errorf("an ask from %s with no ask key", msg.From)
		entry.Outcome, entry.Reason = audit.Refused, err.Error()
		s.logf("relay: %v", err)
		return err
	}
	to := (*[32]byte)(msg.Key)
	values := s.relayValues(msg.From)
	if len(values) == 0 {
		err := fmt.Errorf("%s asks for its owner secrets, and this gateway holds none of them: run vakhter secrets load here", msg.From)
		entry.Outcome, entry.Reason = audit.Error, err.Error()
		s.logf("relay: %v", err)
		return err
	}
	entry.Outcome, entry.Reason = audit.Done, fmt.Sprintf("%s asks for %s", msg.From, describeValues(values))

	accepts := s.accepts()
	if len(accepts) == 0 {
		return errors.New("no proof can be given: " + s.noProofReason())
	}
	s.rmu.Lock()
	defer s.rmu.Unlock()
	if old, ok := s.relay.sends[msg.From]; ok {
		close(old.replaced)
		s.dropPending(old.p)
	}
	rs := &relaySend{
		p:     s.openPending(&pendingOp{challenge: sendChallenge(msg.Nonce, to), text: sendText(values, msg.From), accepts: accepts}, relayWait),
		nonce: msg.Nonce, to: to, replaced: make(chan struct{}),
	}
	s.relay.sends[msg.From] = rs
	s.dispatch(rs.p)
	go s.finishSend(msg.From, rs)
	return nil
}

// relayValues are the held values of the owner secrets of the gateway to,
// sorted by secret. A lead also gets those that it holds only to send on.
func (s *Server) relayValues(to string) []HandoffValue {
	values, _ := s.relaySet(to)
	return values
}

// relaySet also names the ones that this gateway lacks.
func (s *Server) relaySet(to string) (held []HandoffValue, lacks []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []HandoffValue
	s.rmu.Lock()
	defer s.rmu.Unlock()
	for id, loc := range s.view.Load().approved.Holds(to).GrantedLocations() {
		if loc.Source.ReadBy != secrets.ByOwner {
			continue
		}
		held, ok := s.cur.Vault[id]
		if !ok {
			lacks = append(lacks, id.String())
			continue
		}
		out = append(out, HandoffValue{ID: id.String(), Source: loc.Source.Name, Reference: loc.Reference, Value: held.Value(), Loaded: s.relay.Ages[id.String()].Loaded})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, lacks
}

// finishSend waits for the proof of one send, then sends the values that the
// gateway holds at that moment, with the approval of the app.
func (s *Server) finishSend(to string, rs *relaySend) {
	defer func() {
		s.rmu.Lock()
		defer s.rmu.Unlock()
		if s.relay.sends[to] == rs {
			delete(s.relay.sends, to)
			s.dropPending(rs.p)
		}
	}()
	timer := time.NewTimer(relayWait)
	defer timer.Stop()
	select {
	case <-rs.p.proven:
	case <-rs.replaced:
		return
	case <-timer.C:
		return
	}
	entry := audit.Entry{Time: s.cfg.Now(), Op: "secrets.send"}
	defer func() { s.cfg.Audit.Write(entry) }()
	values := s.relayValues(to)
	sealed, err := sealValues(values, rs.to)
	if err == nil {
		err = s.postSigned(context.Background(), to, "/relay/values", relayMessage{Kind: relayValuesKind, Nonce: rs.nonce, Sealed: sealed, Approval: rs.p.given.signed})
	}
	if err != nil {
		entry.Outcome, entry.Reason = audit.Error, err.Error()
		s.logf("relay: send to %s: %v", to, err)
		return
	}
	entry.Outcome, entry.Reason = audit.Done, fmt.Sprintf("sent %s to %s", describeValues(values), to)
}

// postRelay sends a message that proves itself by its signature to the approval page of the gateway to,
// over TLS to its tailnet name: only that gateway has the key of the name's
// certificate.
func (s *Server) postRelay(ctx context.Context, to, path string, m any) error {
	res, err := s.callGateway(ctx, to, path, m)
	if err != nil {
		return err
	}
	res.Body.Close()
	if res.StatusCode == http.StatusNotFound {
		return fmt.Errorf("the vakhter on %s is too old for this: upgrade it", to)
	}
	if res.StatusCode != http.StatusNoContent {
		return fmt.Errorf("%s refused it (HTTP %d); its log says why", to, res.StatusCode)
	}
	return nil
}

// callGateway posts m to a path of the gateway to. The caller closes the body.
func (s *Server) callGateway(ctx context.Context, to, path string, m any) (*http.Response, error) {
	base, err := s.gatewayURL(to)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	return s.cfg.RelayClient.Do(req)
}

// RelayValues is the asker side: it takes the values of a send that answers
// an open ask of this gateway, with the rules of a handoff. A value that the
// owner rotated on the source takes the place of the held one only when this
// gateway itself finds the approval of the owner good. Without it, for example
// from a source that approves with a passkey, the values only fill what is
// missing. From a lead, no value counts without the approval.
func (s *Server) RelayValues(signed gatewaykey.Signed) error {
	entry := audit.Entry{Time: s.cfg.Now(), Op: "relay.take"}
	defer func() { s.cfg.Audit.Write(entry) }()
	msg, err := s.openRelay(signed, relayValuesKind, s.policySends)
	var values []HandoffValue
	var unapproved error
	var send *approval.Send // from a lead
	if err == nil {
		s.rmu.Lock()
		ask, open := s.relay.asks[msg.Nonce]
		delete(s.relay.asks, msg.Nonce)
		s.rmu.Unlock()
		if !open || !s.cfg.Now().Before(ask.until) {
			err = fmt.Errorf("values from %s that answer no open ask of this gateway", msg.From)
		} else {
			values, err = openValues(msg.Sealed, ask)
			clear(ask.key[:])
			from, _ := s.gateway(msg.From)
			if err != nil {
				err = fmt.Errorf("%s from %s", err, msg.From)
			} else if from.links.Role == policy.RoleLead {
				var got approval.Send
				got, err = s.checkSend(msg.Approval, values)
				send = &got
			} else {
				unapproved = s.checkSendApproval(msg, ask, values)
			}
		}
	}
	if errors.Is(err, errTaken) {
		entry.Outcome, entry.Reason = audit.Done, err.Error()
		return nil
	}
	if err != nil {
		entry.Outcome, entry.Reason = audit.Refused, err.Error()
		s.logf("relay: %v", err)
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	running := s.view.Load()
	if send != nil {
		if values = s.notOlder(*send, values); len(values) == 0 {
			entry.Outcome, entry.Reason = audit.Done, fmt.Sprintf("took nothing from %s: this gateway had newer values already", msg.From)
			return nil // so the lead does not try again
		}
	}
	plan, res := s.takeOwnerValues(running, values, unapproved == nil)
	entry.Outcome, entry.Reason = audit.Done, fmt.Sprintf("received %d secrets from %s, refused %d", res.Accepted, msg.From, res.Refused)
	if unapproved != nil && res.Refused > 0 {
		entry.Reason += "; it replaces no secret, because " + unapproved.Error()
		s.logf("relay: the send of %s replaces no secret: %v", msg.From, unapproved)
	}
	if send != nil && res.Refused > 0 {
		// The policy of the two gateways differs, for example because the newest
		// one is not here yet. The lead tries again, so the send stays whole.
		err := fmt.Errorf("a send of %s has %d secrets that the policy here does not let in; took none", msg.From, res.Refused)
		entry.Outcome, entry.Reason = audit.Refused, err.Error()
		s.logf("relay: %v", err)
		return err
	}
	if res.Accepted == 0 {
		return nil
	}
	next := *running
	state, err := s.build(context.Background(), &next, plan)
	if err != nil {
		entry.Outcome, entry.Reason = audit.Error, err.Error()
		return err
	}
	if send != nil {
		if err := s.take(*send, values); err != nil {
			entry.Outcome, entry.Reason = audit.Error, err.Error()
			return err
		}
	}
	replaced := 0
	for id, v := range plan.given {
		if held, ok := s.cur.Vault[id]; ok && held.Value() != v.Value() {
			replaced++
		}
	}
	s.commit(&next, state)
	if replaced > 0 {
		entry.Reason += fmt.Sprintf(", replaced %d", replaced)
		go s.noticeReplaced(replaced, msg.From)
	}
	return nil
}

// checkSendApproval says why the owner did not approve this send, or nil. The
// approval must be of an approver on the roster of this gateway, for an
// operation of the sender, for this ask, and with the words of what came. The
// values are not a part of what the owner signs.
func (s *Server) checkSendApproval(msg relayMessage, ask openAsk, values []HandoffValue) error {
	if msg.Approval == nil {
		return errors.New("the send has no approval of the vakhter app")
	}
	if !s.appsReady() {
		return errors.New("this gateway is not paired with the vakhter app, so it cannot check the approval")
	}
	who, ok := s.rosterNow().Approver(msg.Approval.By)
	if !ok {
		return errors.New("the signer of the approval is not an approver on the roster of this gateway")
	}
	if err := msg.Approval.Check(who.Approve); err != nil {
		return err
	}
	var r approval.Request
	if err := msg.Approval.Read(approval.KindRequest, &r); err != nil {
		return err
	}
	from, _ := s.gateway(msg.From)
	switch {
	case !r.Gateway.Equal(from.Key):
		return errors.New("the approval is for an operation of another gateway")
	case r.Nonce != base64.RawURLEncoding.EncodeToString(sendChallenge(msg.Nonce, ask.pub)):
		return errors.New("the approval is not for this ask")
	case r.Text != sendText(values, s.cfg.Name):
		return fmt.Errorf("the owner approved other words than what came: %q", cut(firstLine(strings.TrimSpace(r.Text)), noticeBodyLimit))
	}
	return nil
}

// ask sends one ask to the gateway to, with a new nonce and a new ask key that
// stay open for relayWait. want are the secrets that this gateway lacks, and
// send is for a send that the owner signed. The source answers only the newest
// ask, so an ask that arrives closes the older ones.
func (s *Server) ask(ctx context.Context, to string, want []string, send string, signed bool) error {
	s.askMu.Lock()
	defer s.askMu.Unlock()
	nonce, err := newNonce()
	if err != nil {
		return err
	}
	pub, key, err := box.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	wait := relayWait
	if send != "" {
		wait = nudgedAskWait
	}
	ask := openAsk{until: s.cfg.Now().Add(wait), pub: pub, key: key, to: to, send: send, signed: signed}
	s.rmu.Lock()
	s.relay.asks[nonce] = ask
	s.rmu.Unlock()
	if err := s.postAsk(ctx, nonce, ask, want); err != nil {
		s.rmu.Lock()
		delete(s.relay.asks, nonce)
		s.rmu.Unlock()
		return err
	}
	s.rmu.Lock()
	defer s.rmu.Unlock()
	for old, ask := range s.relay.asks {
		if old != nonce {
			clear(ask.key[:])
			delete(s.relay.asks, old)
		}
	}
	return nil
}

func (s *Server) postAsk(ctx context.Context, nonce string, ask openAsk, want []string) error {
	return s.postSigned(ctx, ask.to, "/relay/ask", relayMessage{Kind: relayAskKind, Nonce: nonce, Key: ask.pub[:], Want: want, Send: ask.send, Signed: ask.signed})
}

// askAny asks the senders in turn until one takes the ask. A sender that is off,
// or that lacks the secrets too, leaves it to the next one. With several leads,
// it first looks for the one that has a send which the owner signed already.
// Otherwise another lead would ask the owner again.
func (s *Server) askAny(ctx context.Context, senders, want []string) error {
	wait := relayTimeout
	one := func(to string, signed bool) error {
		ctx, cancel := context.WithTimeout(ctx, wait)
		defer cancel()
		return s.ask(ctx, to, want, "", signed)
	}
	var all error
	if len(senders) > 1 {
		wait = leadAskWait
		var on []string
		for _, to := range senders {
			err := one(to, true)
			switch {
			case err == nil:
				return nil
			case errors.Is(err, context.DeadlineExceeded): // do not wait for it twice
				s.logf("relay: ask %s: %v", to, err)
				all = errors.Join(all, err)
			default:
				on = append(on, to)
			}
		}
		senders = on
	}
	for _, to := range senders {
		err := one(to, false)
		if err == nil {
			return nil
		}
		s.logf("relay: ask %s: %v", to, err)
		all = errors.Join(all, err)
	}
	return all
}

// relayMissing names the granted owner secrets of the running policy that this
// gateway does not hold, sorted.
func (s *Server) relayMissing() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for id, loc := range s.view.Load().approved.GrantedLocations() {
		if _, held := s.cur.Vault[id]; !held && loc.Source.ReadBy == secrets.ByOwner {
			out = append(out, id.String())
		}
	}
	sort.Strings(out)
	return out
}

// askLoop runs for as long as ctx: while an owner secret is missing, some
// gateway sends it here and no ask is open, it asks, and tries again with a
// longer wait each time nobody takes the ask. After relayQuiet of no answer it
// tells the phones once.
func (s *Server) askLoop(ctx context.Context) {
	retry := s.cfg.RelayRetry
	var quietSince time.Time
	told := false
	for {
		wait := s.cfg.RelayRetry
		senders := s.senders()
		var missing []string
		if len(senders) > 0 {
			missing = s.relayMissing()
		}
		switch {
		case len(missing) == 0:
			quietSince, told, retry = time.Time{}, false, s.cfg.RelayRetry
		case s.askOpen(ctx, missing):
		default:
			if err := s.askAny(ctx, senders, missing); err != nil {
				if quietSince.IsZero() {
					quietSince = s.cfg.Now()
				}
				if !told && s.cfg.Now().Sub(quietSince) >= relayQuiet {
					s.noticeQuiet(senders)
					told = true
				}
				wait, retry = retry, min(retry*2, relayMaxRetry)
			} else {
				quietSince, told, retry = time.Time{}, false, s.cfg.RelayRetry
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// askOpen reports whether an ask waits for its answer, and forgets the ones
// whose time is over. It repeats an ask to a lead, so that the lead keeps its
// request, and so that this gateway goes to the next lead when that one is off.
func (s *Server) askOpen(ctx context.Context, missing []string) bool {
	s.rmu.Lock()
	now := s.cfg.Now()
	var nonce string
	var open openAsk
	for n, ask := range s.relay.asks {
		if now.Before(ask.until) {
			nonce, open = n, ask
		} else {
			clear(ask.key[:])
			delete(s.relay.asks, n)
		}
	}
	s.rmu.Unlock()
	if nonce == "" {
		return false
	}
	if to, _ := s.gateway(open.to); to.links.Role != policy.RoleLead || open.send != "" {
		return true
	}
	open.signed = false // the lead may have lost what the owner signed
	ctx, cancel := context.WithTimeout(ctx, leadAskWait)
	defer cancel()
	err := s.postAsk(ctx, nonce, open, missing)
	if err == nil {
		return true
	}
	s.logf("relay: %s does not keep the ask: %v", open.to, err)
	s.rmu.Lock()
	defer s.rmu.Unlock()
	if ask, ok := s.relay.asks[nonce]; ok {
		clear(ask.key[:])
		delete(s.relay.asks, nonce)
	}
	return false
}

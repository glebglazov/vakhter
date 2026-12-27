package control

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"time"

	"github.com/glebglazov/vakhter/internal/audit"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
	"github.com/glebglazov/vakhter/internal/policy"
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
	relayQuiet      = 2 * time.Minute
	relayFirstRetry = 30 * time.Second
	relayMaxRetry   = 10 * time.Minute
	relayTimeout    = 30 * time.Second
)

// relayMessage is what one gateway signs for another.
type relayMessage struct {
	Kind   string        `json:"kind"`
	From   string        `json:"from"`
	To     string        `json:"to"`
	Nonce  string        `json:"nonce"` // the asker's, so a send answers one ask
	Time   time.Time     `json:"time"`
	Key    []byte        `json:"key,omitempty"`    // an ask: the public half of its ask key
	Sealed []byte        `json:"sealed,omitempty"` // a send: the values, sealed to the ask key
	Notice *notice       `json:"notice,omitempty"`
	Policy *signedPolicy `json:"policy,omitempty"`
	State  *GatewayState `json:"state,omitempty"`
}

// openAsk is an ask of this gateway that waits for its send. The private half
// of its ask key lives only here, and goes when the ask closes.
type openAsk struct {
	until    time.Time
	pub, key *[32]byte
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
// asker. A new ask from the same asker moves it to the new nonce and ask key.
type relaySend struct {
	p     *pendingOp
	nonce string
	to    *[32]byte // the public half of the ask key
}

// relayState is the relay side of the gateway. rmu guards it.
type relayState struct {
	sends map[string]*relaySend // on the source, by asker
	asks  map[string]openAsk    // on the asker: open asks, by nonce
	seen  map[string]time.Time  // on a notice hub: used nonces, until when a message with them is too old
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
	entry := audit.Entry{Time: s.cfg.Now(), Op: "relay.ask"}
	defer func() { s.cfg.Audit.Write(entry) }()
	msg, err := s.openRelay(signed, relayAskKind, func(from, me policy.Member) bool { return from.SecretsFrom == me.Name })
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
	values, counts := s.relayValues(msg.From)
	if len(values) == 0 {
		err := fmt.Errorf("%s asks for its owner secrets, and this gateway holds none of them: run vakhter secrets load here", msg.From)
		entry.Outcome, entry.Reason = audit.Error, err.Error()
		s.logf("relay: %v", err)
		return err
	}
	entry.Outcome, entry.Reason = audit.Done, fmt.Sprintf("%s asks for %s", msg.From, describeCounts(len(values), counts))

	s.rmu.Lock()
	if rs, ok := s.relay.sends[msg.From]; ok {
		rs.nonce, rs.to = msg.Nonce, to
		s.rmu.Unlock()
		return nil
	}
	accepts := s.accepts()
	if len(accepts) == 0 {
		s.rmu.Unlock()
		return errors.New("no proof can be given: " + s.noProofReason())
	}
	text := fmt.Sprintf("Send %s to %s.\n\nAsked by the gateway %s, signed with its key.", describeCounts(len(values), counts), msg.From, msg.From)
	p, err := s.newPending(text, accepts, relayWait)
	if err != nil {
		s.rmu.Unlock()
		return err
	}
	rs := &relaySend{p: p, nonce: msg.Nonce, to: to}
	s.relay.sends[msg.From] = rs
	s.rmu.Unlock()
	s.dispatch(p)
	go s.finishSend(msg.From, rs)
	return nil
}

// relayValues are the held values of the owner secrets of the gateway to,
// sorted by secret, with their count by source.
func (s *Server) relayValues(to string) ([]HandoffValue, map[string]int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []HandoffValue
	counts := map[string]int{}
	for id, loc := range s.view.Load().approved.OnGateway(to).GrantedLocations() {
		held, ok := s.cur.Vault[id]
		if !ok || loc.Source.ReadBy != secrets.ByOwner {
			continue
		}
		out = append(out, HandoffValue{ID: id.String(), Source: loc.Source.Name, Reference: loc.Reference, Value: held.Value()})
		counts[loc.Source.Name]++
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, counts
}

// finishSend waits for the proof of one send, then sends the values that the
// gateway holds at that moment.
func (s *Server) finishSend(to string, rs *relaySend) {
	defer func() {
		s.rmu.Lock()
		if s.relay.sends[to] == rs {
			delete(s.relay.sends, to)
		}
		s.rmu.Unlock()
		s.dropPending(rs.p)
	}()
	timer := time.NewTimer(relayWait)
	defer timer.Stop()
	select {
	case <-rs.p.proven:
	case <-timer.C:
		return
	}
	entry := audit.Entry{Time: s.cfg.Now(), Op: "secrets.send"}
	defer func() { s.cfg.Audit.Write(entry) }()
	s.rmu.Lock()
	nonce, askKey := rs.nonce, rs.to
	s.rmu.Unlock()
	values, counts := s.relayValues(to)
	sealed, err := sealValues(values, askKey)
	var payload []byte
	if err == nil {
		payload, err = json.Marshal(relayMessage{Kind: relayValuesKind, From: s.cfg.Name, To: to, Nonce: nonce, Time: s.cfg.Now(), Sealed: sealed})
	}
	if err == nil {
		err = s.postRelay(context.Background(), to, "/relay/values", s.key.Sign(payload))
	}
	if err != nil {
		entry.Outcome, entry.Reason = audit.Error, err.Error()
		s.logf("relay: send to %s: %v", to, err)
		return
	}
	entry.Outcome, entry.Reason = audit.Done, fmt.Sprintf("sent %s to %s", describeCounts(len(values), counts), to)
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
// an open ask of this gateway, with the rules of a handoff, and replaces what
// it holds, so a value that the owner rotated on the source arrives too.
func (s *Server) RelayValues(signed gatewaykey.Signed) error {
	entry := audit.Entry{Time: s.cfg.Now(), Op: "relay.take"}
	defer func() { s.cfg.Audit.Write(entry) }()
	msg, err := s.openRelay(signed, relayValuesKind, func(from, me policy.Member) bool { return me.SecretsFrom == from.Name })
	var values []HandoffValue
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
			if err != nil {
				err = fmt.Errorf("%s from %s", err, msg.From)
			}
		}
	}
	if err != nil {
		entry.Outcome, entry.Reason = audit.Refused, err.Error()
		s.logf("relay: %v", err)
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	running := s.view.Load()
	plan, res := s.takeOwnerValues(running, values, true)
	entry.Outcome, entry.Reason = audit.Done, fmt.Sprintf("received %d secrets from %s, refused %d", res.Accepted, msg.From, res.Refused)
	if res.Accepted == 0 {
		return nil
	}
	next := *running
	state, err := s.build(context.Background(), &next, plan)
	if err != nil {
		entry.Outcome, entry.Reason = audit.Error, err.Error()
		return err
	}
	s.commit(&next, state)
	return nil
}

// ask sends one ask to the source, with a new nonce and a new ask key that
// stay open for relayWait.
func (s *Server) ask(ctx context.Context, me policy.Member) error {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	nonce := base64.RawURLEncoding.EncodeToString(raw)
	pub, key, err := box.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(relayMessage{Kind: relayAskKind, From: me.Name, To: me.SecretsFrom, Nonce: nonce, Time: s.cfg.Now(), Key: pub[:]})
	if err != nil {
		return err
	}
	s.rmu.Lock()
	s.relay.asks[nonce] = openAsk{until: s.cfg.Now().Add(relayWait), pub: pub, key: key}
	s.rmu.Unlock()
	if err := s.postRelay(ctx, me.SecretsFrom, "/relay/ask", s.key.Sign(payload)); err != nil {
		s.rmu.Lock()
		delete(s.relay.asks, nonce)
		s.rmu.Unlock()
		return err
	}
	return nil
}

// relayMissing counts the granted owner secrets of the running policy that
// this gateway does not hold.
func (s *Server) relayMissing() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for id, loc := range s.view.Load().approved.GrantedLocations() {
		if _, held := s.cur.Vault[id]; !held && loc.Source.ReadBy == secrets.ByOwner {
			n++
		}
	}
	return n
}

// askLoop runs on a gateway with secrets_from for as long as ctx: while an
// owner secret is missing and no ask is open, it asks the source, and tries
// again with a longer wait each time the source does not answer. After
// relayQuiet of no answer it tells the phones once.
func (s *Server) askLoop(ctx context.Context) {
	retry := relayFirstRetry
	var quietSince time.Time
	told := false
	for {
		wait := relayFirstRetry
		me, ok := s.self()
		switch {
		case !ok || me.SecretsFrom == "" || s.relayMissing() == 0:
			quietSince, told, retry = time.Time{}, false, relayFirstRetry
		case s.askOpen():
		default:
			if err := s.ask(ctx, me); err != nil {
				s.logf("relay: ask %s: %v", me.SecretsFrom, err)
				if quietSince.IsZero() {
					quietSince = s.cfg.Now()
				}
				if !told && s.cfg.Now().Sub(quietSince) >= relayQuiet {
					s.noticeQuiet(me)
					told = true
				}
				wait, retry = retry, min(retry*2, relayMaxRetry)
			} else {
				quietSince, told, retry = time.Time{}, false, relayFirstRetry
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
// whose time is over.
func (s *Server) askOpen() bool {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	now := s.cfg.Now()
	open := false
	for nonce, ask := range s.relay.asks {
		if now.Before(ask.until) {
			open = true
		} else {
			clear(ask.key[:])
			delete(s.relay.asks, nonce)
		}
	}
	return open
}

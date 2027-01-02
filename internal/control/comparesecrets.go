package control

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"time"

	"github.com/glebglazov/vakhter/internal/audit"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/secrets"
	"golang.org/x/crypto/nacl/box"
)

// A receiving gateway keeps an old value after the owner rotated a secret on
// its source, and neither misses a secret. So the receiver asks its source if
// both hold the same values. It sends no value: it sends one code over all of
// them together. It first asks the source for a compare key, which is good for
// one code, and seals the code to it. Thus only the process of the source reads
// the code, whatever ends the TLS connection.

const (
	compareAskKind = "vakhter/secrets-compare-ask/1"
	compareKind    = "vakhter/secrets-compare/1"
	comparePath    = "/relay/compare"
	// compareWait is below stateWait: another gateway can wait for the state
	// of this one while this one waits for its source.
	compareWait = 2 * time.Second
)

// compareKeyWait is how long the source keeps a compare key. A test makes it short.
var compareKeyWait = time.Minute

// secretsCompare is what the two send each other. An ask with no Key gets a
// new Key. An ask with that Key and Sealed gets Same.
type secretsCompare struct {
	Key    []byte `json:"key,omitempty"`    // the public half of the compare key
	Sealed []byte `json:"sealed,omitempty"` // a secretsCode, sealed to Key
	// Same is nil when the source cannot tell: one of the two lacks a secret.
	Same *bool `json:"same,omitempty"`
}

// secretsCode is one HMAC over all values together. Its key is the nonce of
// the ask, so two codes do not show if a value changed between them.
type secretsCode struct {
	Secrets map[string]secrets.Reference `json:"secrets"` // by tool/secret: what Code covers
	Code    []byte                       `json:"code"`
}

func codeOf(nonce string, values []HandoffValue) (secretsCode, error) {
	out := secretsCode{Secrets: map[string]secrets.Reference{}}
	plain := slices.Clone(values)
	for i := range plain {
		plain[i].Source = "" // the owner can rename a source, and the value stays
		plain[i].Loaded = 0
		out.Secrets[plain[i].ID] = plain[i].Reference
	}
	b, err := json.Marshal(plain)
	if err != nil {
		return secretsCode{}, err
	}
	defer clear(b)
	mac := hmac.New(sha256.New, []byte("vakhter/secrets-code/1\n"+nonce))
	mac.Write(b)
	out.Code = mac.Sum(nil)
	return out, nil
}

// compareWithSource gives a source of this gateway, and if both hold the same
// owner secrets. nil: not known. With more than one, it gives one that holds
// others, and else one that could say.
func (s *Server) compareWithSource(ctx context.Context) (source string, same *bool) {
	senders := s.senders()
	if len(senders) == 0 {
		return "", nil
	}
	ctx, cancel := context.WithTimeout(ctx, compareWait)
	defer cancel()
	type result struct {
		from string
		same *bool
		none bool
	}
	// relayValues waits for a slow read of secrets, and the state must not.
	got := make(chan result, len(senders))
	for _, from := range senders {
		go func() {
			same, err := s.askCompare(ctx, from)
			if err != nil && !errors.Is(err, errNoneHeld) {
				s.logf("compare the secrets with %s: %v", from, err)
			}
			got <- result{from, same, errors.Is(err, errNoneHeld)}
		}()
	}
	source = senders[0]
	for range senders {
		select {
		case r := <-got:
			if r.none {
				return "", nil
			}
			if r.same != nil && (same == nil || !*r.same) {
				source, same = r.from, r.same
			}
		case <-ctx.Done():
			return source, same
		}
	}
	return source, same
}

var errNoneHeld = errors.New("this gateway holds no secret of a source")

func (s *Server) askCompare(ctx context.Context, from string) (*bool, error) {
	values := s.relayValues(s.cfg.Name)
	if len(values) == 0 {
		return nil, errNoneHeld
	}
	ask := func(nonce string, c secretsCompare) (secretsCompare, error) {
		msg, err := s.askGateway(ctx, comparePath, relayMessage{Kind: compareAskKind, To: from, Nonce: nonce, Secrets: true, Compare: &c}, compareKind)
		if err != nil {
			return secretsCompare{}, err
		}
		if msg.Compare == nil {
			return secretsCompare{}, errors.New("an answer to another question")
		}
		return *msg.Compare, nil
	}
	first, err := newNonce()
	if err != nil {
		return nil, err
	}
	second, err := newNonce()
	if err != nil {
		return nil, err
	}
	got, err := ask(first, secretsCompare{})
	if err != nil {
		return nil, err
	}
	sealed, err := sealCode(second, values, got.Key)
	if err != nil {
		return nil, err
	}
	got, err = ask(second, secretsCompare{Key: got.Key, Sealed: sealed})
	return got.Same, err
}

func sealCode(nonce string, values []HandoffValue, key []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, errors.New("an answer with no compare key")
	}
	code, err := codeOf(nonce, values)
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(code)
	if err != nil {
		return nil, err
	}
	return box.SealAnonymous(nil, b, (*[32]byte)(key), rand.Reader)
}

// CompareSecrets is the source side. It says only yes, no or that it cannot
// tell. Each yes and no goes to the audit log, because somebody with the gateway
// key of the receiver could test guesses here.
func (s *Server) CompareSecrets(signed gatewaykey.Signed) (gatewaykey.Signed, error) {
	entry := audit.Entry{Time: s.cfg.Now(), Op: "secrets.compare"}
	msg, err := s.openRelay(signed, compareAskKind, func(from, me policy.Member) bool { return s.policySends(me, from) })
	if err == nil && msg.Compare == nil {
		err = fmt.Errorf("a compare ask from %s with no question", msg.From)
	}
	if err == nil {
		err = s.firstUse(msg)
	}
	var answer secretsCompare
	if err == nil && len(msg.Compare.Key) == 0 {
		answer.Key, err = s.newCompareKey()
	} else if err == nil {
		var code secretsCode
		// An older vakhter does not set Secrets, and sends a code at each state ask,
		// also those of an upgrade. It gets no answer, so its code is no guess.
		if code, err = s.openCode(*msg.Compare); err == nil && msg.Secrets {
			answer.Same, err = s.sameAs(msg, code)
		}
		if err == nil && answer.Same != nil {
			err = s.countCode(msg.From, *answer.Same)
		}
	}
	if errors.Is(err, errManyWrongCodes) {
		return gatewaykey.Signed{}, err // countCode told the owner, and not for each code
	}
	if err != nil {
		entry.Outcome, entry.Reason = audit.Refused, err.Error()
		s.cfg.Audit.Write(entry)
		s.logf("relay: %v", err)
		return gatewaykey.Signed{}, err
	}
	if answer.Same != nil {
		entry.Outcome, entry.Reason = audit.Done, fmt.Sprintf("%s holds other values", msg.From)
		if *answer.Same {
			entry.Reason = fmt.Sprintf("%s holds the same values", msg.From)
		}
		s.cfg.Audit.Write(entry)
	}
	return s.answerGateway(msg, relayMessage{Kind: compareKind, Compare: &answer})
}

// sameAs says if code is the code of the values that this gateway sends to the
// asker. nil: this gateway cannot tell. The code must be of all of them. With a
// code of one weak secret alone, somebody could guess it, and with a strong one
// beside it nobody can.
func (s *Server) sameAs(msg relayMessage, code secretsCode) (*bool, error) {
	values, lacks := s.relaySet(msg.From)
	if len(lacks) > 0 || len(values) == 0 {
		return nil, nil
	}
	mine, err := codeOf(msg.Nonce, values)
	if err != nil {
		return nil, err
	}
	if !maps.Equal(mine.Secrets, code.Secrets) {
		return nil, nil
	}
	same := hmac.Equal(mine.Code, code.Code)
	return &same, nil
}

// newCompareKey makes a key pair and keeps the private half, only in memory,
// for one code, for compareKeyWait at most.
func (s *Server) newCompareKey() ([]byte, error) {
	pub, key, err := box.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	s.rmu.Lock()
	defer s.rmu.Unlock()
	s.relay.compareKeys[*pub] = openAsk{until: s.cfg.Now().Add(compareKeyWait), pub: pub, key: key}
	time.AfterFunc(compareKeyWait, func() {
		if k, ok := s.takeCompareKey(*pub); ok {
			clear(k.key[:])
		}
	})
	return pub[:], nil
}

// takeCompareKey gives a key to one caller only, which clears it.
func (s *Server) takeCompareKey(pub [32]byte) (openAsk, bool) {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	k, ok := s.relay.compareKeys[pub]
	delete(s.relay.compareKeys, pub)
	return k, ok
}

func (s *Server) openCode(c secretsCompare) (secretsCode, error) {
	if len(c.Key) != 32 {
		return secretsCode{}, errors.New("a compare key of the wrong size")
	}
	k, ok := s.takeCompareKey([32]byte(c.Key))
	if !ok {
		return secretsCode{}, errors.New("a code for no open compare key of this gateway")
	}
	defer clear(k.key[:])
	if !s.cfg.Now().Before(k.until) {
		return secretsCode{}, errors.New("a code for a compare key that is too old")
	}
	b, ok := box.OpenAnonymous(nil, c.Sealed, k.pub, k.key)
	if !ok {
		return secretsCode{}, errors.New("a code that its compare key does not open")
	}
	var code secretsCode
	if err := json.Unmarshal(b, &code); err != nil {
		return secretsCode{}, errors.New("a sealed code that is not JSON")
	}
	return code, nil
}

// askGateway signs ask, posts it, and gives the answer of the gateway ask.To.
// The nonce ties the answer to this ask, so an old answer does not count.
func (s *Server) askGateway(ctx context.Context, path string, ask relayMessage, answerKind string) (relayMessage, error) {
	ask.From, ask.Time = s.cfg.Name, s.cfg.Now()
	payload, err := json.Marshal(ask)
	if err != nil {
		return relayMessage{}, err
	}
	res, err := s.callGateway(ctx, ask.To, path, s.key.Sign(payload))
	if err != nil {
		return relayMessage{}, err
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return relayMessage{}, errOldGateway
	default:
		return relayMessage{}, fmt.Errorf("it refused to say (HTTP %d); its log says why", res.StatusCode)
	}
	var signed gatewaykey.Signed
	if err := decodeAnswer(res.Body, &signed); err != nil {
		return relayMessage{}, err
	}
	msg, err := s.openRelay(signed, answerKind, func(_, _ policy.Member) bool { return true })
	if err != nil {
		return relayMessage{}, err
	}
	if msg.From != ask.To || msg.Nonce != ask.Nonce {
		return relayMessage{}, errors.New("an answer to another question")
	}
	return msg, nil
}

// answerGateway signs what askGateway reads.
func (s *Server) answerGateway(ask, answer relayMessage) (gatewaykey.Signed, error) {
	answer.From, answer.To, answer.Nonce, answer.Time = s.cfg.Name, ask.From, ask.Nonce, s.cfg.Now()
	payload, err := json.Marshal(answer)
	if err != nil {
		return gatewaykey.Signed{}, err
	}
	return s.key.Sign(payload), nil
}

package control

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/glebglazov/vakhter/internal/audit"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/secrets"
)

// A receiving gateway keeps an old value after the owner rotated a secret on
// its source, and neither misses a secret. So the receiver asks its source if
// both hold the same values. It sends no value: it sends one code over all of
// them together, with the nonce of this ask as the key. Only the source gets
// the code, and the policy lets the source hold each of these secrets.

const (
	compareAskKind = "vakhter/secrets-compare-ask/1"
	compareKind    = "vakhter/secrets-compare/1"
	comparePath    = "/relay/compare"
	// compareWait is below stateWait: another gateway can wait for the state
	// of this one while this one waits for its source.
	compareWait = 2 * time.Second
)

// secretsCompare is an ask with Secrets and Code, and an answer with Same.
type secretsCompare struct {
	Secrets map[string]secrets.Reference `json:"secrets,omitempty"` // by tool/secret: what Code covers
	Code    []byte                       `json:"code,omitempty"`
	// Same is nil when the source cannot tell, because it lacks one of them.
	Same *bool `json:"same,omitempty"`
}

// secretsCode is one HMAC over all values together. The nonce is new for each
// ask, so two codes do not show if a value changed between them.
func secretsCode(nonce string, values []HandoffValue) ([]byte, error) {
	plain, err := json.Marshal(values)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	mac := hmac.New(sha256.New, []byte("vakhter/secrets-code/1\n"+nonce))
	mac.Write(plain)
	return mac.Sum(nil), nil
}

// compareWithSource gives the source of this gateway, and if both hold the
// same owner secrets. nil: not known.
func (s *Server) compareWithSource(ctx context.Context) (source string, same *bool) {
	me, ok := s.self()
	if !ok || me.SecretsFrom == "" {
		return "", nil
	}
	ctx, cancel := context.WithTimeout(ctx, compareWait)
	defer cancel()
	// relayValues waits for a slow read of secrets, and the state must not.
	got := make(chan *bool, 1)
	go func() {
		same, err := s.askCompare(ctx, me)
		if err != nil {
			s.logf("compare the secrets with %s: %v", me.SecretsFrom, err)
		}
		got <- same
	}()
	select {
	case same = <-got:
	case <-ctx.Done():
	}
	return me.SecretsFrom, same
}

func (s *Server) askCompare(ctx context.Context, me policy.Member) (*bool, error) {
	values := s.relayValues(me.Name)
	if len(values) == 0 {
		return nil, nil
	}
	nonce, err := newNonce()
	if err != nil {
		return nil, err
	}
	ask := &secretsCompare{Secrets: map[string]secrets.Reference{}}
	for _, v := range values {
		ask.Secrets[v.ID] = v.Reference
	}
	if ask.Code, err = secretsCode(nonce, values); err != nil {
		return nil, err
	}
	msg, err := s.askGateway(ctx, comparePath, relayMessage{Kind: compareAskKind, To: me.SecretsFrom, Nonce: nonce, Compare: ask}, compareKind)
	if err != nil {
		return nil, err
	}
	if msg.Compare == nil {
		return nil, errors.New("an answer to another question")
	}
	return msg.Compare.Same, nil
}

// CompareSecrets is the source side. It says only yes, no or that it cannot
// tell. A no goes to the audit log, because a receiver that somebody took over
// could test guesses here.
func (s *Server) CompareSecrets(signed gatewaykey.Signed) (gatewaykey.Signed, error) {
	entry := audit.Entry{Time: s.cfg.Now(), Op: "secrets.compare"}
	msg, err := s.openRelay(signed, compareAskKind, func(from, me policy.Member) bool { return from.SecretsFrom == me.Name })
	if err == nil && msg.Compare == nil {
		err = fmt.Errorf("a compare ask from %s with no code", msg.From)
	}
	if err == nil {
		err = s.firstUse(msg)
	}
	if err != nil {
		entry.Outcome, entry.Reason = audit.Refused, err.Error()
		s.cfg.Audit.Write(entry)
		s.logf("relay: %v", err)
		return gatewaykey.Signed{}, err
	}
	answer := &secretsCompare{}
	var both []HandoffValue
	for _, v := range s.relayValues(msg.From) {
		if at, ok := msg.Compare.Secrets[v.ID]; ok && at == v.Reference {
			both = append(both, v)
		}
	}
	if len(both) > 0 && len(both) == len(msg.Compare.Secrets) {
		code, err := secretsCode(msg.Nonce, both)
		if err != nil {
			return gatewaykey.Signed{}, err
		}
		same := hmac.Equal(code, msg.Compare.Code)
		answer.Same = &same
		if !same {
			entry.Outcome, entry.Reason = audit.Done, fmt.Sprintf("%s holds other values: %d secrets compared", msg.From, len(both))
			s.cfg.Audit.Write(entry)
		}
	}
	return s.answerGateway(msg, relayMessage{Kind: compareKind, Compare: answer})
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

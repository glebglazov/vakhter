package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/glebglazov/vakhter/internal/audit"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
	"github.com/glebglazov/vakhter/internal/policy"
)

// A receiving gateway asks for its owner secrets only when one is missing, so
// a value that the owner rotated stays on the source. With a sync the source
// tells each gateway that names it in secrets_from to ask now. A lead gateway
// asks the owner first, and tells the others after that (leadsend.go). Everything
// after that is the relay: the source shows one operation for each gateway,
// and the owner approves each one.

const relaySyncKind = "vakhter/relay-sync/1"

// syncAskWait is below relayTimeout: the source waits for the answer of a sync
// while the receiving gateway sends its ask back.
const syncAskWait = 20 * time.Second

func prepareSecretsSync(s *Server, _ Peer, _ json.RawMessage) (prepared, error) {
	// A receiving gateway replaces nothing without an approval of the app.
	if !s.appsReady() {
		return prepared{}, errors.New("secrets sync needs a gateway that is paired with the vakhter app")
	}
	targets := s.receivers()
	if len(targets) == 0 {
		return prepared{}, fmt.Errorf("this gateway sends secrets to no other one: in the approved policy, no gateway has secrets_from: %s, and it has no role: lead", s.cfg.Name)
	}
	if s.isLead() {
		return immediate(func(c *call) (any, error) {
			res, err := s.leadSync()
			c.entry.Reason = fmt.Sprintf("one send to %d gateways waits for a proof, %d gateways failed", len(res.Waiting), len(res.Failed))
			return res, err
		})
	}
	return immediate(func(c *call) (any, error) {
		errs := make([]error, len(targets))
		var wg sync.WaitGroup
		for i, to := range targets {
			wg.Add(1)
			go func() {
				defer wg.Done()
				errs[i] = s.syncOne(c.ctx, to)
			}()
		}
		wg.Wait()
		var res SyncResult
		for i, to := range targets {
			if errs[i] != nil {
				res.Failed = append(res.Failed, to+": "+errs[i].Error())
				s.logf("sync: %s: %v", to, errs[i])
				continue
			}
			res.Waiting = append(res.Waiting, to)
		}
		c.entry.Reason = fmt.Sprintf("%d sends wait for a proof, %d gateways failed", len(res.Waiting), len(res.Failed))
		return res, nil
	})
}

// syncOne makes one send to the gateway to wait for a proof. A send that waits
// already with the same words stays, so a second sync sends no second notice.
func (s *Server) syncOne(ctx context.Context, to string) error {
	values := s.relayValues(to)
	if len(values) == 0 {
		return errors.New("this gateway holds none of its secrets: run vakhter secrets load here")
	}
	if s.sendWaits(to, sendText(values, to)) {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, relayTimeout)
	defer cancel()
	return s.tellToAsk(ctx, to, "")
}

// sendWaits says whether a send to the gateway to waits for a proof with text.
func (s *Server) sendWaits(to, text string) bool {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	rs, ok := s.relay.sends[to]
	if !ok {
		return false
	}
	select {
	case <-rs.p.proven: // it goes out now, perhaps with the values of before
		return false
	default:
		return rs.p.text == text && s.cfg.Now().Before(rs.p.expires)
	}
}

// RelaySync is the receiving side: it asks its source now, also when no secret
// is missing. The message carries no value and changes none.
func (s *Server) RelaySync(signed gatewaykey.Signed) error {
	entry := audit.Entry{Time: s.cfg.Now(), Op: "relay.sync"}
	defer func() { s.cfg.Audit.Write(entry) }()
	msg, err := s.openRelay(signed, relaySyncKind, s.policySends)
	if err == nil {
		err = s.firstUse(msg)
	}
	if err == nil && !s.appsReady() {
		err = errors.New("this gateway is not paired with the vakhter app, so it cannot check an approval")
	}
	if err != nil {
		entry.Outcome, entry.Reason = audit.Refused, err.Error()
		s.logf("relay: %v", err)
		return err
	}
	from, _ := s.gateway(msg.From)
	if from.links.Role == policy.RoleLead && msg.Send == "" {
		err := fmt.Errorf("%s names no send that the owner signed", msg.From)
		entry.Outcome, entry.Reason = audit.Refused, err.Error()
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), syncAskWait)
	defer cancel()
	if err := s.ask(ctx, msg.From, nil, msg.Send, false); err != nil {
		entry.Outcome, entry.Reason = audit.Error, err.Error()
		s.logf("relay: ask %s: %v", msg.From, err)
		return err
	}
	entry.Outcome, entry.Reason = audit.Done, "asked "+msg.From+" for the secrets"
	return nil
}

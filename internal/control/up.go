package control

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/approve"
	"github.com/glebglazov/vakhter/internal/audit"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/release"
	"github.com/glebglazov/vakhter/internal/roster"
	"github.com/glebglazov/vakhter/internal/secrets"
)

// `vakhter up` puts all that waits in one batch, and the owner approves it with
// one touch. Each part is an operation that exists alone too, and keeps its own
// checks, its own audit entry and its own place in the history.

// batchPart is one of the operations of a batch.
type batchPart struct {
	kind approval.Kind // what an app signs for it
	op   string        // its name alone, for the audit log
	past string        // its kind in the history
	name string        // for the first line of the text
	text string
	run  func(*call) (any, error)
}

// up.offer needs a signature under each part. With nothing that waits it needs
// none, and does nothing.
func prepareUpOffer(s *Server, _ Peer, args json.RawMessage) (prepared, error) {
	a, err := decode[UpArgs](args)
	if err != nil {
		return prepared{}, err
	}
	if !s.appsReady() {
		return prepared{}, errors.New("only the vakhter app approves a batch, and this gateway is not paired with it: run vakhter policy approve and vakhter secrets load")
	}
	id, err := newNonce()
	if err != nil {
		return prepared{}, err
	}
	var res UpResult
	offer := approve.BatchOffer{ID: id}
	var parts []batchPart // in the order in which they run
	var wrong []string    // values that no part has, so no other text names them
	staged := s.view.Load().hasStaged()
	switch {
	case staged:
		prep, err := s.policyApproval(a.Values, a.Refresh)
		if err != nil {
			return prepared{}, err
		}
		offer.Policy = prep.offer
		parts = append(parts, batchPart{approval.KindPolicy, "policy.approve", approve.PastPolicy, "a policy change", prep.text, func(c *call) (any, error) {
			out, err := prep.run(c)
			if done, ok := out.(StageResult); ok {
				res.Policy = &done
			}
			return out, err
		}})
	case len(a.Values) > 0:
		prep, err := s.loadApproval(LoadArgs{Sources: sourcesOf(a.Values), Refresh: a.Refresh, Values: a.Values})
		if err != nil {
			return prepared{}, err
		}
		if prep.text == "" { // the policy can use none of the values, so there is nothing to approve
			out, err := prep.run(nil)
			if err != nil {
				return prepared{}, err
			}
			done := out.(LoadResult)
			s.mu.Lock()
			keeps := s.keeps(s.view.Load().approved)
			s.mu.Unlock()
			res.Load, wrong = &done, leftOut(done.Failed, keeps)
			break
		}
		offer.Load = prep.text
		parts = append(parts, batchPart{approval.KindRequest, "secrets.load", approve.PastRequest, "secrets to load", prep.text, func(c *call) (any, error) {
			out, err := prep.run(c)
			if done, ok := out.(LoadResult); ok {
				res.Load = &done
			}
			return out, err
		}})
	}
	send, names, err := s.sendAfter(a)
	if err != nil {
		return prepared{}, err
	}
	if send != nil {
		offer.Send = send
		// After the policy: a lead brings a send only to who gets it by the policy
		// that runs.
		parts = append(parts, batchPart{approval.KindSend, "secrets.sync", approve.PastSend, "secrets for " + strings.Join(names, ", "), s.sendWords(*send), func(c *call) (any, error) {
			// Kept first, so that an ask in between makes no new request.
			s.keepSigned(*c.proof.signed, *send)
			s.rmu.Lock()
			s.closeCovered(*send)
			s.rmu.Unlock()
			c.entry.Reason = "approved by " + c.proof.by + ", for " + strings.Join(names, ", ")
			res.Sent = names
			return nil, nil
		}})
	}
	if a.Release != nil {
		prep, err := s.releaseApproval(*a.Release)
		if err != nil {
			return prepared{}, err
		}
		offer.Release = prep.release
		// The batch has one code, and two would leave the owner to guess.
		text := strings.Replace(prep.text, "Code: "+a.Release.Code()+"\n", "", 1)
		// Last, for the upgrader then restarts this gateway.
		parts = append(parts, batchPart{approval.KindRelease, "release.offer", approve.PastRelease, "a new vakhter", text, func(c *call) (any, error) {
			out, err := prep.run(c)
			if done, ok := out.(ReleaseOfferResult); ok {
				res.Release = done.Number
			}
			return out, err
		}})
	}
	if len(parts) == 0 {
		return immediate(func(*call) (any, error) { return res, nil })
	}
	return prepared{text: batchText(offer, wrong, parts), batch: &offer, parts: parts, run: func(c *call) (any, error) {
		var done []string
		for _, p := range parts {
			if err := s.runPart(c, p); err != nil {
				err = fmt.Errorf("%s: %w", p.name, err)
				if len(done) == 0 {
					return nil, err
				}
				// The owner must still hear what the other parts did and need.
				res.Failed = err.Error()
				c.entry.Outcome, c.entry.Reason = audit.Error, res.Failed+" (done before it: "+strings.Join(done, ", ")+")"
				return res, nil
			}
			done = append(done, p.name)
		}
		c.entry.Reason = "approved by " + c.proof.by + ": " + strings.Join(done, ", ")
		return res, nil
	}}, nil
}

// runPart runs a part as its operation alone would run.
func (s *Server) runPart(c *call, p batchPart) error {
	entry := audit.Entry{Time: s.cfg.Now(), Op: p.op, Peer: &c.peer, Outcome: audit.Done}
	sub := *c
	sub.entry, sub.proof = &entry, c.proof.parts[p.kind]
	sub.proof.kind, sub.proof.at = c.proof.kind, c.proof.at
	_, err := p.run(&sub)
	if err != nil {
		entry.Outcome, entry.Reason = audit.Error, err.Error()
	}
	entry.Duration = s.cfg.Now().Sub(entry.Time)
	s.cfg.Audit.Write(entry)
	return err
}

// batchText is the batch in words. The first line goes into a notice.
func batchText(offer approve.BatchOffer, wrong []string, parts []batchPart) string {
	var names []string
	for _, p := range parts {
		names = append(names, p.name)
	}
	lines := []string{"Approve all that waits: " + strings.Join(names, ", "), "", "Code: " + release.CodeGroups(offer.Code())}
	if len(wrong) > 0 {
		lines = append(append(lines, ""), wrong...)
	}
	for _, p := range parts {
		lines = append(lines, "", p.text)
	}
	return strings.Join(lines, "\n")
}

func sourcesOf(values []LoadValue) []string {
	all := map[string]bool{}
	for _, v := range values {
		all[v.Source] = true
	}
	return slices.Sorted(maps.Keys(all))
}

// sendAfter is the Send that the gateways need once the rest of the batch ran,
// with their names. A gateway needs one when the staged policy gives it a
// secret that it does not have now or another public_key for one, when it lacks more secrets than this gateway
// lacks for it, when it lacks one and its request waits already, and after a refresh.
// The state of a gateway gives only the number of secrets that it lacks. That
// number can hide one, and then the gateway asks for it, which makes such a
// request. The Send does not depend on what a value is, but for what usable
// tells: an offer needs no proof, so it would tell who guesses a value if the
// guess is right. nil: none needs one, or this gateway is then no lead.
func (s *Server) sendAfter(a UpArgs) (*approval.Send, []string, error) {
	s.mu.Lock()
	v := s.view.Load()
	next := v.approved
	if v.hasStaged() {
		next = v.staged
	}
	runs, vault := s.cur.Policy.GrantedLocations(), s.cur.Vault
	s.mu.Unlock()
	if me, ok := next.Member(s.cfg.Name); !ok || me.Role != policy.RoleLead {
		return nil, nil, nil
	}
	// The lead brings a send whole or not at all, so the send names no secret
	// that this gateway will not hold.
	willHold := func(id secrets.ID, loc secrets.Location) bool {
		if held, ok := vault[id]; ok && runs[id] == loc && usable(next, id, held.Value()) == nil {
			return true
		}
		return slices.ContainsFunc(a.Values, func(v LoadValue) bool {
			return v.Source == loc.Source.Name && v.Reference == loc.Reference && usable(next, id, v.Value) == nil
		})
	}
	var to []approval.Receiver
	var names []string
	for _, g := range s.otherGateways() {
		if !next.SendsTo(s.cfg.Name, g.Name) || !s.rosterNow().Lists(g.Name, g.Key) {
			continue
		}
		has := v.approved.Holds(g.Name).GrantedLocations()
		var ids []string
		needs, lacks := a.Refresh, 0
		for id, loc := range has {
			if loc.Source.ReadBy == secrets.ByOwner && !willHold(id, loc) {
				lacks++
			}
		}
		needs = needs || a.Behind[g.Name] > lacks || a.Behind[g.Name] > 0 && s.requestOpen(g.Key)
		for id, loc := range next.Holds(g.Name).GrantedLocations() {
			if loc.Source.ReadBy != secrets.ByOwner || !willHold(id, loc) {
				continue
			}
			ids = append(ids, id.String())
			needs = needs || has[id] != loc || publicKeyOf(v.approved, id) != publicKeyOf(next, id)
		}
		slices.Sort(ids)
		if r := (approval.Receiver{Gateway: g.Key, Secrets: ids}); needs && len(ids) > 0 && (a.Refresh || !s.onTheWay(g.Name, r)) {
			to, names = append(to, r), append(names, g.Name)
		}
	}
	if len(to) == 0 {
		return nil, nil, nil
	}
	send, err := s.newSend(to)
	return &send, names, err
}

func publicKeyOf(p policy.Policy, id secrets.ID) string {
	t, _ := p.Tool(id.Tool)
	return t.SSH[id.Name].PublicKey
}

// requestOpen says if a send for the gateway with this key waits for the owner.
func (s *Server) requestOpen(to gatewaykey.PublicKey) bool {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	return slices.ContainsFunc(s.relay.requests, func(r *sendRequest) bool { return len(r.p.send.For(to)) > 0 })
}

// onTheWay says if the owner approved already what r names, and the gateway did
// not take it yet. A send that names a secret that this gateway lost does not
// count: a lead brings a send whole, so that one can never arrive.
func (s *Server) onTheWay(name string, r approval.Receiver) bool {
	s.mu.Lock()
	vault := s.cur.Vault
	s.mu.Unlock()
	arrives := func(names []string) bool {
		return !slices.ContainsFunc(names, func(n string) bool {
			id, err := secrets.ParseID(n)
			_, held := vault[id]
			return !slices.Contains(r.Secrets, n) && (err != nil || !held)
		})
	}
	s.rmu.Lock()
	defer s.rmu.Unlock()
	return slices.ContainsFunc(s.relay.Approved, func(a *signedSend) bool {
		_, counts := s.rosterNow().Approver(a.Signed.By)
		return counts && slices.Contains(a.Left, name) && a.send.Check(s.cfg.Now()) == nil && isSubset(r.Secrets, a.send.For(r.Gateway)) && arrives(a.send.For(r.Gateway))
	})
}

// takeBatch is the proof of an app for a batch: one signature under each part,
// and no other. One that is missing or wrong refuses all of them.
func (s *Server) takeBatch(from roster.Approver, body json.RawMessage) error {
	entry := audit.Entry{Time: s.cfg.Now(), Op: "app.approve", Outcome: audit.Done}
	var a approve.BatchApproval
	err := approval.Decode(body, &a)
	if err == nil {
		entry.Reason, err = s.approveBatch(a)
	}
	if err != nil {
		entry.Outcome, entry.Reason = audit.Refused, err.Error()+" (from "+from.Name+")"
	}
	s.cfg.Audit.Write(entry)
	return err
}

func (s *Server) approveBatch(a approve.BatchApproval) (string, error) {
	var reasons []string
	err := s.markProven(a.Nonce, policy.App, func(p *pendingOp) error {
		if p.batch == nil {
			return errors.New("the operation is not a batch")
		}
		var kinds []approval.Kind
		parts := map[approval.Kind]given{}
		for _, one := range a.Parts {
			g, reason, err := s.partProof(p, one)
			if err != nil {
				return err
			}
			kinds = append(kinds, one.Signed.Kind)
			parts[one.Signed.Kind], p.given.by = g, g.by
			reasons = append(reasons, reason)
		}
		want := p.batch.Kinds()
		slices.Sort(kinds)
		slices.Sort(want)
		if !slices.Equal(kinds, want) {
			return fmt.Errorf("the app signed %v, and the batch has %v", kinds, want)
		}
		p.given.parts = parts
		return nil
	})
	return strings.Join(reasons, ", "), err
}

func (s *Server) partProof(p *pendingOp, a approve.Approval) (given, string, error) {
	b, versions := p.batch, append(slices.Clone(a.Before), a.Signed)
	switch kind := a.Signed.Kind; {
	case kind == approval.KindRelease && b.Release != nil:
		return s.releaseProof(versions, b.Release)
	case kind == approval.KindPolicy && b.Policy != nil:
		return s.policyProof(versions, b.Policy)
	case kind == approval.KindSend && b.Send != nil:
		return s.sendProof(a.Signed, b.Send)
	case kind == approval.KindRequest && b.Load != "":
		r, who, err := s.openRequest(a.Signed)
		switch {
		case err != nil:
			return given{}, "", err
		case r.Nonce != p.nonce || r.Ask != nil || r.Text != b.Load:
			return given{}, "", errors.New("the app signed other words than the words of this load")
		}
		return given{by: who.Name, signed: &a.Signed}, "a load", nil
	default:
		return given{}, "", fmt.Errorf("the batch has no part of the kind %q", kind)
	}
}

// rememberBatch keeps each part as if the owner approved it alone, so the apps
// join it with what the other gateways tell of the same version.
func (s *Server) rememberBatch(p *pendingOp, g given) {
	for _, part := range p.parts {
		id := p.nonce + " " + part.op
		if v := g.parts[part.kind].versions; len(v) > 0 {
			id = v[len(v)-1].Hash().String()
		}
		s.remember(approve.Past{
			ID: id, Kind: part.past, Text: part.text, Asked: p.asked.Unix(), Ended: g.at.Unix(), Outcome: approve.PastApproved, By: g.by,
		})
	}
}

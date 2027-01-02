package control

import (
	"encoding/json"
	"fmt"
	"sort"

	"github.com/glebglazov/vakhter/internal/secrets"
)

// A restart for an upgrade empties the gateway's memory, and the owner's
// secrets would wait for a new `vakhter secrets load`. So the root process
// that restarts the daemon first asks the old one for the values that only the
// owner can read, holds them in its own memory, and gives them to the new
// daemon. Root can read the daemon's memory already, so this shows nothing new
// to anyone, and the values touch no disk, log, error or audit entry.

// HandoffValue is one held secret of a source that the owner reads, with
// where the old daemon had it. It is a secret: it lives in a socket reply, in
// the memory of the root process, and in a socket request.
type HandoffValue struct {
	ID        string            `json:"id"` // tool/secret
	Source    string            `json:"source"`
	Reference secrets.Reference `json:"reference"`
	Value     string            `json:"value"`
	// Loaded is valueAge.Loaded, from a lead gateway only.
	Loaded int64 `json:"loaded,omitempty"`
}

type HandoffResult struct {
	Values []HandoffValue `json:"values"`
}

type ReceiveArgs struct {
	Values []HandoffValue `json:"values"`
}

// ReceiveResult counts what the new daemon took and what it refused, because
// the new policy no longer grants the secret, or grants it from another
// reference, or the daemon holds a value for it already.
type ReceiveResult struct {
	Accepted int `json:"accepted"`
	Refused  int `json:"refused"`
}

// vault.handoff (root only, no proof): the held secrets of the sources that the
// owner reads, sorted by secret. The gateway reads its other sources itself
// after a restart, so those values are not handed off. The audit entry has a
// count.
func prepareVaultHandoff(s *Server, _ Peer, _ json.RawMessage) (prepared, error) {
	return immediate(func(c *call) (any, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		res := HandoffResult{Values: []HandoffValue{}}
		for id, loc := range s.view.Load().approved.GrantedLocations() {
			held, ok := s.cur.Vault[id]
			if !ok || loc.Source.ReadBy != secrets.ByOwner {
				continue
			}
			res.Values = append(res.Values, HandoffValue{ID: id.String(), Source: loc.Source.Name, Reference: loc.Reference, Value: held.Value()})
		}
		sort.Slice(res.Values, func(i, j int) bool { return res.Values[i].ID < res.Values[j].ID })
		c.entry.Reason = fmt.Sprintf("handed off %d secrets", len(res.Values))
		return res, nil
	})
}

// takeOwnerValues plans the values that a handoff or a relay brings: one for
// each secret that the running policy grants from a source that the owner
// reads, from the same source and reference that the sender had it under. A
// held secret takes a new value only with replace. The rest is refused and
// counted. The caller holds s.mu.
func (s *Server) takeOwnerValues(running *view, values []HandoffValue, replace bool) (*load, ReceiveResult) {
	granted := running.approved.GrantedLocations()
	plan := &load{given: map[secrets.ID]secrets.Secret{}, reread: map[secrets.ID]bool{}}
	var res ReceiveResult
	for _, v := range values {
		id, err := secrets.ParseID(v.ID)
		loc, isGranted := granted[id]
		_, isHeld := s.cur.Vault[id]
		_, isDuplicate := plan.given[id]
		if err != nil || !isGranted || (isHeld && !replace) || isDuplicate || v.Value == "" ||
			loc.Source.ReadBy != secrets.ByOwner || loc.Source.Name != v.Source || loc.Reference != v.Reference {
			res.Refused++
			continue
		}
		// Such as a new SSH key that comes before the policy with its public_key.
		// Refused, it does not take the place of the good one.
		if usable(running.approved, id, v.Value) != nil {
			res.Refused++
			continue
		}
		plan.given[id] = secrets.NewSecret(v.Value)
		res.Accepted++
	}
	return plan, res
}

// vault.receive (root only, no proof): takes a value only for a secret that the
// running policy grants from a source that the owner reads, from the same
// source and reference as the old daemon held it, and that this daemon does
// not hold. Anything else is refused and counted. The audit entry has counts.
func prepareVaultReceive(s *Server, _ Peer, args json.RawMessage) (prepared, error) {
	a, err := decode[ReceiveArgs](args)
	if err != nil {
		return prepared{}, err
	}
	return immediate(func(c *call) (any, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		running := s.view.Load()
		plan, res := s.takeOwnerValues(running, a.Values, false)
		c.entry.Reason = fmt.Sprintf("received %d secrets, refused %d", res.Accepted, res.Refused)
		if res.Accepted == 0 {
			return res, nil
		}
		next := *running
		state, err := s.build(c.ctx, &next, plan)
		if err != nil {
			return nil, err
		}
		s.commit(&next, state)
		return res, nil
	})
}

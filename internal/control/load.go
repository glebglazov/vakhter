package control

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/glebglazov/vakhter/internal/audit"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/secrets"
)

// want is one granted secret that a load wants a value for.
type want struct {
	id  secrets.ID
	loc secrets.Location
}

// wants lists the secrets of the running policy that a load of the named
// sources (none named: all) covers: the ones that the gateway does not hold,
// or all of them with refresh. It is sorted by secret.
func wants(p policy.Policy, held secrets.Vault, names []string, refresh bool) ([]want, error) {
	for _, n := range names {
		if !slices.ContainsFunc(p.Sources, func(s policy.Source) bool { return s.Name == n }) {
			return nil, fmt.Errorf("the policy has no source %q", n)
		}
	}
	var out []want
	for id, loc := range p.GrantedLocations() {
		if len(names) > 0 && !slices.Contains(names, loc.Source.Name) {
			continue
		}
		if _, ok := held[id]; ok && !refresh {
			continue
		}
		out = append(out, want{id, loc})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].id.String() < out[j].id.String() })
	return out, nil
}

// stagedWants lists the secrets of the staged policy that a policy.approve
// can take values for: the granted ones of sources that the owner reads, that
// the gateway does not hold at that reference or cannot use any more, or all of them with refresh. It is
// sorted by secret. The caller holds s.mu.
func (s *Server) stagedWants(v *view, refresh bool) []want {
	running := s.cur.Policy.GrantedLocations()
	var out []want
	for id, loc := range v.staged.GrantedLocations() {
		if loc.Source.ReadBy != secrets.ByOwner {
			continue
		}
		if held, ok := s.cur.Vault[id]; ok && running[id] == loc && !refresh && usable(v.staged, id, held.Value()) == nil {
			continue
		}
		out = append(out, want{id, loc})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].id.String() < out[j].id.String() })
	return out
}

// groupNeeds lists wants, sorted by secret, as needs by source, sorted by name.
func groupNeeds(ws []want) NeedsResult {
	res := NeedsResult{Sources: []NeedsSource{}}
	for _, w := range ws {
		i := slices.IndexFunc(res.Sources, func(ns NeedsSource) bool { return ns.Source.Name == w.loc.Source.Name })
		if i < 0 {
			res.Sources = append(res.Sources, NeedsSource{Source: w.loc.Source})
			i = len(res.Sources) - 1
		}
		res.Sources[i].Needs = append(res.Sources[i].Needs, Need{ID: w.id.String(), Reference: w.loc.Reference})
	}
	sort.Slice(res.Sources, func(i, j int) bool { return res.Sources[i].Source.Name < res.Sources[j].Source.Name })
	return res
}

// secrets.needs: no proof. It says only which references the gateway wants,
// and a reference is a pointer, so the CLI knows what to read as the owner.
// With Staged it says which references of the staged policy, for sources that
// the owner reads, the gateway would want once policy.approve applies it.
func prepareSecretsNeeds(s *Server, _ Peer, args json.RawMessage) (prepared, error) {
	a, err := decode[NeedsArgs](args)
	if err != nil {
		return prepared{}, err
	}
	return immediate(func(*call) (any, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if a.Staged {
			if len(a.Sources) > 0 {
				return nil, errors.New("staged takes no sources")
			}
			v := s.view.Load()
			if !v.hasStaged() {
				return nil, errors.New("no policy change waits")
			}
			return groupNeeds(s.stagedWants(v, a.Refresh)), nil
		}
		ws, err := wants(s.view.Load().approved, s.cur.Vault, a.Sources, a.Refresh)
		if err != nil {
			return nil, err
		}
		return groupNeeds(ws), nil
	})
}

// secrets.load needs a proof. Without it, a process of the owner's user could
// send values that it made up, for example its own token in place of the
// owner's, so that the owner's calls reach an account that the process owns.
// The text names sources and counts, and each secret with a value that is wrong. A value is accepted only for a
// reference that secrets.needs lists for a source that the owner reads; the
// gateway reads the other sources itself. Values go into memory and nowhere
// else: the audit entry has sources and counts, and the arguments are not
// logged.
func prepareSecretsLoad(s *Server, _ Peer, args json.RawMessage) (prepared, error) {
	a, err := decode[LoadArgs](args)
	if err != nil {
		return prepared{}, err
	}
	return s.loadApproval(a)
}

func (s *Server) loadApproval(a LoadArgs) (prepared, error) {
	s.mu.Lock()
	v := s.view.Load()
	ws, err := wants(v.approved, s.cur.Vault, a.Sources, a.Refresh)
	keeps := s.keeps(v.approved)
	s.mu.Unlock()
	if err != nil {
		return prepared{}, err
	}

	if err := s.mayTakeOwnerValues(a.Values); err != nil {
		return prepared{}, err
	}
	plan, covered, err := planValues(v.approved, ws, a.Values, a.Refresh)
	if err != nil {
		return prepared{}, err
	}
	if len(covered) == 0 {
		return immediate(func(*call) (any, error) { return LoadResult{Loaded: map[string]int{}, Failed: plan.rejected}, nil })
	}

	read := s.cfg.Now() // not the time of the approval, which can be later
	counts := countBySource(covered)
	verb := "Load"
	if a.Refresh {
		verb = "Reload"
	}
	text := append([]string{fmt.Sprintf("%s %s.", verb, describeCounts(len(covered), counts))}, leftOut(plan.rejected, keeps)...)
	return prepared{text: strings.Join(text, "\n"), run: func(c *call) (any, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		now := s.view.Load()
		// The text counts the secrets of the policy that ran at prepare. If
		// that policy changed, the values may not fit it.
		if !sameFiles(now.approvedFiles, v.approvedFiles) {
			return nil, errors.New("the running policy changed while the proof was pending; run secrets load again")
		}
		next := *now
		state, err := s.build(c.ctx, &next, plan)
		if err != nil {
			return nil, err
		}
		s.commit(&next, state)
		s.noteLoad(plan.given, read)
		s.wakeDeliver() // a send can wait for what came

		res := LoadResult{Loaded: map[string]int{}}
		for id, source := range covered {
			if _, ok := state.Vault[id]; ok {
				res.Loaded[source]++
			}
		}
		coveredNames := map[string]bool{}
		for id := range covered {
			coveredNames[id.String()] = true
		}
		res.Failed = next.notLoadedOf(coveredNames, slices.Concat(plan.rejected, plan.rereadFailed))
		loaded := 0
		for _, n := range res.Loaded {
			loaded += n
		}
		c.entry.Outcome = audit.Done
		c.entry.Reason = "loaded " + describeCounts(loaded, res.Loaded)
		if len(res.Failed) > 0 {
			c.entry.Reason += fmt.Sprintf("; %d did not load", len(res.Failed))
		}
		return res, nil
	}}, nil
}

// mayTakeOwnerValues refuses values that the owner read, on a gateway whose
// policy entry says owner_load: refused. Such a gateway takes its owner
// secrets only from its source, so the owner never types the 1Password
// password on it.
func (s *Server) mayTakeOwnerValues(values []LoadValue) error {
	if me, ok := s.self(); ok && me.OwnerLoad == policy.OwnerLoadRefused && len(values) > 0 {
		return fmt.Errorf("the policy says owner_load: refused for %s: it takes its owner secrets only from %s", me.Name, oneOf(s.senders()))
	}
	return nil
}

// planValues matches the owner's values to the wants. A want of a source that
// the gateway reads is covered with no value, and is read again with refresh.
// A want of a source that the owner reads is covered only by a value. A value
// that no want asks for is refused, and so is an empty one. One that p cannot
// use covers nothing: load.rejected names its secret, so the owner hears it
// before an approval, and a good value that the gateway holds stays. covered maps
// each covered secret to the name of its source.
func planValues(p policy.Policy, ws []want, values []LoadValue, refresh bool) (*load, map[secrets.ID]string, error) {
	type place struct {
		source string
		ref    secrets.Reference
	}
	given := map[place]string{}
	for _, val := range values {
		if val.Value == "" {
			return nil, nil, fmt.Errorf("the value of %s in source %s is empty", val.Reference, val.Source)
		}
		given[place{val.Source, val.Reference}] = val.Value
	}
	plan := &load{given: map[secrets.ID]secrets.Secret{}, reread: map[secrets.ID]bool{}}
	covered := map[secrets.ID]string{}
	used := map[place]bool{}
	for _, w := range ws {
		at := place{w.loc.Source.Name, w.loc.Reference}
		switch {
		case w.loc.Source.ReadBy != secrets.ByOwner:
			covered[w.id] = w.loc.Source.Name
			plan.reread[w.id] = refresh
		case given[at] != "":
			used[at] = true
			if err := usable(p, w.id, given[at]); err != nil {
				plan.rejected = append(plan.rejected, fmt.Sprintf("%s (%s): %v", w.id, w.loc, err))
				continue
			}
			covered[w.id] = w.loc.Source.Name
			plan.given[w.id] = secrets.NewSecret(given[at])
		}
	}
	for at := range given {
		if !used[at] {
			return nil, nil, fmt.Errorf("refused: the gateway does not need a value for %s in source %s", at.ref, at.source)
		}
	}
	return plan, covered, nil
}

// leftOut is what an approval says about the values that it does not load.
func leftOut(rejected []string, keeps map[string]bool) []string {
	var out []string
	for _, line := range rejected {
		say := "! not in this approval: "
		if name, _, _ := strings.Cut(line, " ("); keeps[name] {
			say = "! a wrong value was read, so the one that works stays: "
		}
		out = append(out, say+line)
	}
	return out
}

// keeps names the secrets that this gateway holds and that p can use as they
// are. The caller holds s.mu.
func (s *Server) keeps(p policy.Policy) map[string]bool {
	running, out := s.cur.Policy.GrantedLocations(), map[string]bool{}
	for id, loc := range p.GrantedLocations() {
		held, ok := s.cur.Vault[id]
		out[id.String()] = ok && running[id] == loc && usable(p, id, held.Value()) == nil
	}
	return out
}

// stopping is a secret that the running policy grants, and whose value the
// staged one cannot use.
type stopping struct {
	id        secrets.ID
	source    string
	isHeld    bool // this gateway has it. Of another one, nobody knows that here.
	readAgain bool // each gateway that has it reads its source itself
}

func (w stopping) line() string {
	switch {
	case w.isHeld && w.readAgain:
		return fmt.Sprintf("! the gateway reads %s again when you approve this, for the new policy needs another value: when %s does not give it, %s stops", w.id, w.source, w.id)
	case w.isHeld:
		return fmt.Sprintf("! %s stops when you approve this, on each computer that has it: the new policy needs another value for it", w.id)
	case w.readAgain:
		return fmt.Sprintf("! if another computer has %s, it reads it again when you approve this, for the new policy needs another value: when %s does not give it, %s stops there", w.id, w.source, w.id)
	}
	return fmt.Sprintf("! if another computer has %s, it stops there when you approve this: the new policy needs another value for it", w.id)
}

// stopsWith lists what stops with the staged policy of v if no new value comes.
// It reads the policies as a whole, for a secret that only another gateway has
// is in no part of this one.
func stopsWith(v *view, vault secrets.Vault) ([]stopping, error) {
	from, err := policy.LoadApprovedFiles(v.approvedFiles)
	if err != nil {
		return nil, err
	}
	to, err := policy.LoadFiles(v.stagedFiles)
	if err != nil {
		return nil, err
	}
	before := from.GrantedLocations()
	var out []stopping
	for id, loc := range to.GrantedLocations() {
		old, granted := before[id]
		held, isHeld := vault[id]
		changed := old != loc || publicKeyOf(from, id) != publicKeyOf(to, id)
		if !granted || isHeld && old == loc && usable(to, id, held.Value()) == nil || !isHeld && !changed {
			continue
		}
		out = append(out, stopping{id, loc.Source.Name, isHeld, loc.Source.ReadBy != secrets.ByOwner})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].id.String() < out[j].id.String() })
	return out, nil
}

func countBySource(covered map[secrets.ID]string) map[string]int {
	counts := map[string]int{}
	for _, source := range covered {
		counts[source]++
	}
	return counts
}

// describeCounts reads "11 secrets: personal 9, work 2". Names and counts only.
func describeCounts(total int, bySource map[string]int) string {
	names := make([]string, 0, len(bySource))
	for name := range bySource {
		names = append(names, name)
	}
	sort.Strings(names)
	parts := make([]string, len(names))
	for i, name := range names {
		parts[i] = fmt.Sprintf("%s %d", name, bySource[name])
	}
	noun := "secrets"
	if total == 1 {
		noun = "secret"
	}
	return fmt.Sprintf("%d %s: %s", total, noun, strings.Join(parts, ", "))
}

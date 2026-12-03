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

// secrets.needs: no proof. It says only which references the gateway wants,
// and a reference is a pointer, so the CLI knows what to read as the owner.
func prepareSecretsNeeds(s *Server, _ Peer, args json.RawMessage) (prepared, error) {
	a, err := decode[NeedsArgs](args)
	if err != nil {
		return prepared{}, err
	}
	return immediate(func(*call) (any, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		ws, err := wants(s.view.Load().approved, s.cur.Vault, a.Sources, a.Refresh)
		if err != nil {
			return nil, err
		}
		res := NeedsResult{Sources: []NeedsSource{}}
		for _, w := range ws { // sorted by secret; sources are sorted below
			i := slices.IndexFunc(res.Sources, func(ns NeedsSource) bool { return ns.Source.Name == w.loc.Source.Name })
			if i < 0 {
				res.Sources = append(res.Sources, NeedsSource{Source: w.loc.Source})
				i = len(res.Sources) - 1
			}
			res.Sources[i].Needs = append(res.Sources[i].Needs, Need{ID: w.id.String(), Reference: w.loc.Reference})
		}
		sort.Slice(res.Sources, func(i, j int) bool { return res.Sources[i].Source.Name < res.Sources[j].Source.Name })
		return res, nil
	})
}

// secrets.load needs a proof. Without it, a process of the owner's user could
// send values that it made up, for example its own token in place of the
// owner's, so that the owner's calls reach an account that the process owns.
// The text names only sources and counts. A value is accepted only for a
// reference that secrets.needs lists for a source that the owner reads; the
// gateway reads the other sources itself. Values go into memory and nowhere
// else: the audit entry has sources and counts, and the arguments are not
// logged.
func prepareSecretsLoad(s *Server, _ Peer, args json.RawMessage) (prepared, error) {
	a, err := decode[LoadArgs](args)
	if err != nil {
		return prepared{}, err
	}
	s.mu.Lock()
	v := s.view.Load()
	ws, err := wants(v.approved, s.cur.Vault, a.Sources, a.Refresh)
	s.mu.Unlock()
	if err != nil {
		return prepared{}, err
	}

	type place struct {
		source string
		ref    secrets.Reference
	}
	given := map[place]string{}
	for _, val := range a.Values {
		if val.Value == "" {
			return prepared{}, fmt.Errorf("the value of %s in source %s is empty", val.Reference, val.Source)
		}
		given[place{val.Source, val.Reference}] = val.Value
	}
	plan := &load{given: map[secrets.ID]secrets.Secret{}, reread: map[secrets.ID]bool{}}
	covered := map[secrets.ID]string{} // the secrets that this load covers, by source name
	used := map[place]bool{}
	for _, w := range ws {
		p := place{w.loc.Source.Name, w.loc.Reference}
		switch {
		case w.loc.Source.ReadBy != secrets.ByOwner:
			covered[w.id] = w.loc.Source.Name
			plan.reread[w.id] = a.Refresh
		case given[p] != "":
			covered[w.id] = w.loc.Source.Name
			plan.given[w.id] = secrets.NewSecret(given[p])
			used[p] = true
		}
	}
	for p := range given {
		if !used[p] {
			return prepared{}, fmt.Errorf("refused: the gateway does not need a value for %s in source %s", p.ref, p.source)
		}
	}
	if len(covered) == 0 {
		return immediate(func(*call) (any, error) { return LoadResult{Loaded: map[string]int{}}, nil })
	}

	counts := countBySource(covered)
	verb := "Load"
	if a.Refresh {
		verb = "Reload"
	}
	return prepared{text: fmt.Sprintf("%s %s.", verb, describeCounts(len(covered), counts)), run: func(c *call) (any, error) {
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

		res := LoadResult{Loaded: map[string]int{}, Failed: plan.rereadFailed}
		for id, source := range covered {
			if _, ok := state.Vault[id]; ok {
				res.Loaded[source]++
			}
		}
		coveredNames := map[string]bool{}
		for id := range covered {
			coveredNames[id.String()] = true
		}
		for _, line := range next.notLoaded {
			if name, _, _ := strings.Cut(line, " ("); coveredNames[name] {
				res.Failed = append(res.Failed, line)
			}
		}
		sort.Strings(res.Failed)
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

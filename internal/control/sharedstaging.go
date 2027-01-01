package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sync"

	"github.com/glebglazov/vakhter/internal/audit"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/sharedpolicy"
)

// The gateways of a roster give each other the staged policy, so that the owner
// can approve it on any of them, also when the one that staged it is off. It
// still only waits: no gateway applies it with no signature of the owner.

const stagedPolicyKind = "vakhter/staged-policy/1"

// maxStageStep keeps one wrong gateway from using up the numbers.
const maxStageStep = 1_000_000

// stageMark orders the staged policies of all gateways with no clock: a stage
// takes the highest number that its gateway saw, plus one. Two gateways that did
// not hear of each other can take the same number, and then the name decides, so
// that each gateway picks the same one.
type stageMark struct {
	Number uint64           `json:"number"`
	From   string           `json:"from"` // the gateway where it was staged
	Base   uint64           `json:"base"` // the policy version that ran there; 0: not known
	Files  policy.FilesHash `json:"files"`
}

func (m stageMark) after(o stageMark) bool {
	return m.Number > o.Number || m.Number == o.Number && m.From > o.From
}

func (m stageMark) sameAs(o stageMark) bool { return m.Number == o.Number && m.From == o.From }

// stagedPolicy is what one gateway sends to another. With no files the change
// of this mark waits no more: the owner approved it or took it back.
type stagedPolicy struct {
	Mark  stageMark         `json:"mark"`
	Files map[string][]byte `json:"files,omitempty"`
}

// staging is the newest staged policy that this gateway knows. Its files are
// those of the view, which has none when it waits no more.
type staging struct {
	mark stageMark // guarded by Server.mu
	// unread: the staged folder has files that this vakhter cannot read, so
	// this gateway cannot say that nothing waits. Guarded by Server.mu.
	unread bool
	carry  chan struct{} // wakes carryStaged

	mu   sync.Mutex
	took map[string]string // by gateway: the stagedPolicy.key that it took
}

func (p stagedPolicy) key() string {
	return fmt.Sprintf("%d %s %t", p.Mark.Number, p.Mark.From, p.Files != nil)
}

func (s *Server) stageMarkPath() string { return filepath.Join(s.cfg.State, "staged-mark.json") }

// loadStageMark reads the mark of the staged policy of v. Files with no mark of
// their own are from an older vakhter, or from a stop before the mark was
// written, so they get a new one. The caller holds s.mu.
func (s *Server) loadStageMark(v *view, unread bool) error {
	var m stageMark
	if err := readJSON(s.stageMarkPath(), &m); err != nil {
		return err
	}
	s.staging.mark, s.staging.unread = m, unread
	if v.hasStaged() && policy.HashFiles(v.stagedFiles) != m.Files {
		return s.keepStageMark(stageMark{Number: m.Number + 1, From: s.cfg.Name, Files: policy.HashFiles(v.stagedFiles)})
	}
	return nil
}

// keepStageMark writes the mark of the staged policy, after its files, and
// wakes carryStaged. The caller holds s.mu.
func (s *Server) keepStageMark(m stageMark) error {
	if err := writeJSON(s.stageMarkPath(), m); err != nil {
		return fmt.Errorf("write the number of the staged policy: %w", err)
	}
	s.staging.mark, s.staging.unread = m, false
	s.wakeStaging()
	return nil
}

func (s *Server) wakeStaging() {
	select {
	case s.staging.carry <- struct{}{}:
	default:
	}
}

// markStage gives a new mark to what policy.stage left waiting in v. The same
// files again keep their mark. It returns the other gateway whose staged policy
// this one replaced. The caller holds s.mu.
func (s *Server) markStage(before, v *view) (replaced string, err error) {
	old := s.staging.mark
	if before.hasStaged() && old.From != s.cfg.Name && (!v.hasStaged() || !sameFiles(before.stagedFiles, v.stagedFiles)) {
		replaced = old.From
	}
	if !v.hasStaged() || before.hasStaged() && sameFiles(before.stagedFiles, v.stagedFiles) {
		return replaced, nil
	}
	return replaced, s.keepStageMark(stageMark{Number: old.Number + 1, From: s.cfg.Name, Base: s.runs.Load(), Files: policy.HashFiles(v.stagedFiles)})
}

// stagedOn says where the policy that waits was staged, when that says more than
// the diff. nil: here, and on the version that runs.
func (s *Server) stagedOn() *StagedOn {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.view.Load().hasStaged() {
		return nil
	}
	m, out := s.staging.mark, StagedOn{}
	if m.From != s.cfg.Name {
		out.Gateway = m.From
	}
	if m.Base > 0 && m.Base < s.runs.Load() {
		out.Before = m.Base + 1
	}
	if out == (StagedOn{}) {
		return nil
	}
	return &out
}

// checkStaged refuses files that no gateway may stage.
func checkStaged(files map[string][]byte) error {
	whole, err := policy.LoadFiles(files)
	if err != nil {
		return err
	}
	return errors.Join(whole.CheckGatewayNames(), whole.CheckMethods(), sharedpolicy.CheckFiles(files))
}

// StagedPolicy takes the staged policy that another gateway carries. The
// approval page posts it.
func (s *Server) StagedPolicy(signed gatewaykey.Signed) error {
	entry := audit.Entry{Time: s.cfg.Now(), Op: "policy.staged"}
	took, err := func() (bool, error) {
		msg, err := s.openRelay(signed, stagedPolicyKind, anyGateway)
		if err != nil {
			return false, err
		}
		if msg.Staged == nil {
			return false, fmt.Errorf("a staged policy message from %s with no policy", msg.From)
		}
		p := *msg.Staged
		entry.Reason = fmt.Sprintf("staged change %d of %s, files %s, from %s", p.Mark.Number, clean(p.Mark.From, labelLen), p.Mark.Files.Short(), msg.From)
		if p.Files == nil {
			entry.Reason += ": it waits no more"
		}
		return s.takeStaged(context.Background(), msg.From, p)
	}()
	if err != nil {
		entry.Outcome, entry.Reason = audit.Refused, err.Error()
		s.logf("staged policy: %v", err)
	} else if !took {
		return nil
	} else {
		entry.Outcome = audit.Done
	}
	s.cfg.Audit.Write(entry)
	return err
}

// takeStaged makes p the staged policy, when it is newer than the one here. took
// is false when it is not; then the sender gets the one of this gateway.
func (s *Server) takeStaged(ctx context.Context, from string, p stagedPolicy) (took bool, err error) {
	m := p.Mark
	if m.Number == 0 || m.From == "" || clean(m.From, labelLen) != m.From {
		return false, fmt.Errorf("a staged policy from %s with no good number and name", from)
	}
	if p.Files != nil {
		if policy.HashFiles(p.Files) != m.Files {
			return false, fmt.Errorf("the files are not those of staged change %d (from %s)", m.Number, from)
		}
		if cleaned, err := cleanFiles(p.Files); err != nil || !sameFiles(cleaned, p.Files) {
			return false, fmt.Errorf("the staged policy from %s has a file that is no policy file", from)
		}
		if err := checkStaged(p.Files); err != nil {
			return false, fmt.Errorf("the staged policy from %s does not load here: %w", from, err)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.mayKeep(); err != nil {
		return false, err
	}
	mine, v := s.staging.mark, s.view.Load()
	if m.Number > mine.Number && m.Number-mine.Number > maxStageStep {
		return false, fmt.Errorf("staged change %d from %s is too far after %d", m.Number, from, mine.Number)
	}
	if !s.staging.unread {
		same := m.sameAs(mine)
		switch {
		case same && v.hasStaged() == (p.Files != nil):
			return false, nil
		case mine.after(m), same && !v.hasStaged():
			// The sender was off or cut off, so it can miss a policy version too,
			// and the next try of that can be minutes away.
			s.forgetTook(from)
			s.wakeStaging()
			s.wakeCarry()
			return false, nil
		}
	} else if mine.after(m) {
		return false, nil
	}
	if _, _, err := s.settle(ctx, v.approvedFiles, p.Files, s.shared.Load().files, &load{}); err != nil {
		return false, fmt.Errorf("staged change %d from %s: %w", m.Number, from, err)
	}
	return true, s.keepStageMark(m)
}

func (s *Server) forgetTook(name string) {
	s.staging.mu.Lock()
	defer s.staging.mu.Unlock()
	delete(s.staging.took, name)
}

// toCarry is the staged policy for the other gateways. Before the first policy
// version, a change that waits no more can be one that a tap approved on this
// gateway only, so the others do not hear that it is over.
func (s *Server) toCarry() (stagedPolicy, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := stagedPolicy{Mark: s.staging.mark, Files: s.view.Load().stagedFiles}
	return p, p.Mark.Number > 0 && !s.staging.unread && (p.Files != nil || s.shared.Load().files != nil)
}

// carryStaged sends the staged policy to each other gateway until each one has
// it, and then that it waits no more.
func (s *Server) carryStaged(ctx context.Context) {
	s.carryLoop(ctx, s.staging.carry, func() bool {
		if s.onTrial() {
			return false
		}
		p, ok := s.toCarry()
		if !ok || !s.appsReady() || s.cfg.Party.Origin == "" {
			return true
		}
		all := true
		for _, g := range s.otherGateways() {
			s.staging.mu.Lock()
			has := s.staging.took[g.Name] == p.key()
			// Before the send, so that an answer that comes during it counts.
			s.staging.took[g.Name] = p.key()
			s.staging.mu.Unlock()
			if has {
				continue
			}
			payload, err := json.Marshal(relayMessage{Kind: stagedPolicyKind, From: s.cfg.Name, To: g.Name, Time: s.cfg.Now(), Staged: &p})
			if err == nil {
				err = s.postRelay(ctx, g.Name, "/relay/staged", s.key.Sign(payload))
			}
			if err != nil {
				s.logf("staged policy: send change %d to %s: %v", p.Mark.Number, g.Name, err)
				s.forgetTook(g.Name)
				all = false
			}
		}
		return all
	})
}

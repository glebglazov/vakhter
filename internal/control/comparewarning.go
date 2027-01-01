package control

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/glebglazov/vakhter/internal/audit"
)

// Each wrong code of a receiver is a guess of its secrets, if somebody has its
// gateway key and not the secrets. So the source answers only a few of them,
// and warns the owner. A receiver that sends many wrong codes with no attacker
// has a bug, or a script that runs vakhter status again and again.

const (
	// maxWrongCodes is how many wrong codes of one receiver get an answer in
	// wrongCodesWait. After them even a right code gets none, because the answer
	// would show that it is right.
	maxWrongCodes  = 10
	wrongCodesWait = time.Minute
	// manyWrongCodes in wrongCodesDay warn too: who knows the limit stays below it.
	manyWrongCodes = 100
	wrongCodesDay  = 24 * time.Hour
	// A warning goes to the phones and the audit log again after
	// warnAgainWait, and leaves the status after warningDays.
	warnAgainWait = time.Hour
	warningDays   = 7 * 24 * time.Hour
)

var errManyWrongCodes = errors.New("too many wrong codes")

// CompareWarning says that a receiving gateway sent many wrong codes to this
// one, its source.
type CompareWarning struct {
	Gateway string    `json:"gateway"`
	First   time.Time `json:"first"`
	Last    time.Time `json:"last"`
	Wrong   int       `json:"wrong"` // the most in one day that got an answer
	Told    time.Time `json:"told"`  // the last notice about it
}

type wrongCodes struct {
	mu       sync.Mutex
	at       map[string][]time.Time // by receiver: its wrong codes of the last day
	warnings []CompareWarning
}

func (s *Server) compareWarningsPath() string {
	return filepath.Join(s.cfg.State, "compare-warnings.json")
}

// loadCompareWarnings keeps the warnings over a restart. No decision depends on
// them, so a file that does not read does not stop the gateway.
func (s *Server) loadCompareWarnings() {
	if err := readJSON(s.compareWarningsPath(), &s.wrong.warnings); err != nil {
		s.logf("the warnings about wrong codes start again: %v", err)
		s.wrong.warnings = nil
	}
}

// countCode counts a code of the gateway from, and refuses its answer when
// there were too many wrong ones.
func (s *Server) countCode(from string, same bool) error {
	now := s.cfg.Now()
	w := &s.wrong
	w.mu.Lock()
	defer w.mu.Unlock()
	at := slices.DeleteFunc(w.at[from], func(t time.Time) bool { return now.Sub(t) >= wrongCodesDay })
	refused := len(at) >= maxWrongCodes && now.Sub(at[len(at)-maxWrongCodes]) < wrongCodesWait
	if !refused && !same {
		at = append(at, now)
	}
	w.at[from] = at
	if refused || !same && len(at) >= manyWrongCodes {
		s.warnOfCodes(from, at, now)
	}
	if refused {
		return fmt.Errorf("%w from %s", errManyWrongCodes, from)
	}
	return nil
}

// warnOfCodes writes the file at most once a minute, because refused codes can
// come as fast as the network lets them. The caller holds wrong.mu.
func (s *Server) warnOfCodes(from string, at []time.Time, now time.Time) {
	w := &s.wrong
	w.warnings = slices.DeleteFunc(w.warnings, func(c CompareWarning) bool { return now.Sub(c.Last) >= warningDays })
	i := slices.IndexFunc(w.warnings, func(c CompareWarning) bool { return c.Gateway == from })
	if i < 0 {
		i = len(w.warnings)
		w.warnings = append(w.warnings, CompareWarning{Gateway: from, First: at[0]})
	}
	c := &w.warnings[i]
	if now.Sub(c.Last) < time.Minute {
		return
	}
	c.Last, c.Wrong = now, max(c.Wrong, len(at))
	if now.Sub(c.Told) >= warnAgainWait {
		c.Told = now
		s.cfg.Audit.Write(audit.Entry{Time: now, Op: "secrets.compare", Outcome: audit.Refused, Reason: fmt.Sprintf("%s from %s: %d in one day", errManyWrongCodes, from, c.Wrong)})
		s.logf("relay: %s from %s: %d in one day", errManyWrongCodes, from, c.Wrong)
		go s.noticeWrongCodes(from)
	}
	if err := writeJSON(s.compareWarningsPath(), w.warnings); err != nil {
		s.logf("the warnings about wrong codes: %v", err)
	}
}

func (s *Server) compareWarnings() []CompareWarning {
	s.wrong.mu.Lock()
	defer s.wrong.mu.Unlock()
	var out []CompareWarning
	for _, c := range s.wrong.warnings {
		if s.cfg.Now().Sub(c.Last) < warningDays {
			out = append(out, c)
		}
	}
	return out
}

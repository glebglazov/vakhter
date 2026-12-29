package control

import (
	"errors"

	"github.com/glebglazov/vakhter/internal/upgrade"
)

// After an upgrade the gateway is on trial until the upgrader sees that it works.
// If it does not, the state from before comes back, and a change made since then
// is gone. So on trial the gateway keeps no change, and the owner makes it again
// a few seconds later. Its files say so, not its memory: the trial ends while it
// runs.

var errOnTrial = errors.New("vakhter is being upgraded on this computer: try again in a minute")

func (s *Server) onTrial() bool { return s.cfg.Upgrade != "" && upgrade.OnTrial(s.cfg.Upgrade) }

// mayKeep is asked before a change that comes from outside goes to the state.
func (s *Server) mayKeep() error {
	if s.onTrial() {
		return errOnTrial
	}
	return nil
}

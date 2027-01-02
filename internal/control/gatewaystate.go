package control

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"runtime/debug"
	"slices"
	"sync"
	"time"

	"github.com/glebglazov/vakhter/internal/approve"
	"github.com/glebglazov/vakhter/internal/audit"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/release"
	"github.com/glebglazov/vakhter/internal/upgrade"
)

// The gateways of a roster tell each other what they run, so that the owner
// sees on one of them which one missed an update. An answer is signed, so it
// comes from that gateway. It can still be false: a gateway that somebody took
// over says what it likes.

const (
	stateAskKind = "vakhter/state-ask/1"
	stateKind    = "vakhter/state/1"
	// StatePath is where a gateway answers. An older vakhter has no such page.
	StatePath = "/relay/state"
	// stateWait is short: a person waits for the answer at a terminal.
	stateWait = 5 * time.Second
)

// ThisProgram is the build that runs in this process, as Go wrote it into the
// binary. Two builds of one commit for two kinds of processor have it in
// common, which a hash of the file has not. It is empty for a build outside a
// git checkout, and Go also leaves it out in a linked worktree.
func ThisProgram() Program {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return Program{}
	}
	var p Program
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			p.Commit = s.Value
		case "vcs.time":
			p.Time, _ = time.Parse(time.RFC3339, s.Value)
		case "vcs.modified":
			p.Modified = s.Value == "true"
		}
	}
	return p
}

// gatewayState is what this gateway tells about itself. It has no line of the
// policy, only its version and what needs the owner.
func (s *Server) gatewayState() GatewayState {
	out := GatewayState{Name: s.cfg.Name, Program: s.cfg.Program, Target: release.Target(runtime.GOOS + "/" + runtime.GOARCH)}
	v := s.policyVersion()
	out.Policy, out.PolicyFiles, out.PolicyLocal = v.Runs, v.Files, len(v.Local) > 0
	if r := s.rosterNow(); r.Version > 0 {
		out.Roster, out.RosterHash = r.Version, r.Hash().String()[:12]
	}
	waits := s.nextCA.Load() != nil
	out.CAWaits = &waits
	out.RootsWait = slices.ContainsFunc(s.rootStatus(), func(r RootStatus) bool { return r.State != RootTrusted })
	out.CALacks = !waits && s.roots.lacks.Load()
	view := s.view.Load()
	out.NotLoaded, out.PolicyWaits = len(view.notLoaded), len(view.waiting()) > 0
	out.StagedBroken = view.stagedBroken
	for _, name := range view.approved.OwnerSources() {
		out.OwnerNotLoaded += len(view.notLoadedSources[name])
	}
	out.Requests = s.requestsOpen()
	out.CompareWarnings = len(s.compareWarnings())
	out.PageCertEnds = s.pageCertEnds()
	out.Upgrade = s.lastUpgrade()
	if r, ok := s.releases.held.Load().chain.Newest(); ok {
		out.Release = r.Number
	}
	return out
}

// requestsOpen counts the operations that wait for a proof.
func (s *Server) requestsOpen() int {
	s.pmu.Lock()
	defer s.pmu.Unlock()
	n, now := 0, s.cfg.Now()
	for _, p := range s.pending {
		if !p.isProven && now.Before(p.expires) {
			n++
		}
	}
	return n
}

// pageCertEnds reads the certificate file, which the renewal job replaces while
// the daemon runs. It is zero with no approval page, and before the first
// certificate: keepApprove logs why the page does not run.
func (s *Server) pageCertEnds() time.Time {
	if s.cfg.PageCert == "" {
		return time.Time{}
	}
	b, err := os.ReadFile(s.cfg.PageCert)
	if err != nil {
		return time.Time{}
	}
	block, _ := pem.Decode(b) // the first one is the leaf
	if block == nil {
		return time.Time{}
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return time.Time{}
	}
	return leaf.NotAfter
}

// lastUpgrade is nil when this computer has no upgrader.
func (s *Server) lastUpgrade() *upgrade.Result {
	if s.cfg.Upgrade == "" {
		return nil
	}
	r, err := upgrade.ReadResult(s.cfg.Upgrade)
	if err != nil {
		s.logf("state: %v", err)
	}
	return r
}

// programState is the part of the state that an app shows.
func (s *Server) programState() *approve.ProgramState {
	p := s.cfg.Program
	out := &approve.ProgramState{Commit: p.Commit, Modified: p.Modified, Upgrade: s.lastUpgrade()}
	if !p.Time.IsZero() {
		out.Time = p.Time.Unix()
	}
	if r, ok := s.releases.held.Load().chain.Newest(); ok {
		out.Release = r.Number
	}
	return out
}

// TellState answers another gateway of the roster. A good ask writes no audit
// line, because it gives no secret and changes nothing.
func (s *Server) TellState(signed gatewaykey.Signed) (gatewaykey.Signed, error) {
	msg, err := s.openRelay(signed, stateAskKind, func(_, _ policy.Member) bool { return true })
	if err == nil {
		// Each ask makes this gateway ask its source, so a recorded one must not.
		err = s.firstUse(msg)
	}
	if err != nil {
		s.cfg.Audit.Write(audit.Entry{Time: s.cfg.Now(), Op: "state.tell", Outcome: audit.Refused, Reason: err.Error()})
		s.logf("state: %v", err)
		return gatewaykey.Signed{}, err
	}
	state := s.gatewayState()
	if msg.Secrets {
		state.SecretsFrom, state.SecretsSame = s.compareWithSource(context.Background())
	}
	return s.answerGateway(msg, relayMessage{Kind: stateKind, State: &state})
}

// newNonce ties an answer to one ask.
func newNonce() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// askState asks the gateway to what it runs.
func (s *Server) askState(ctx context.Context, to string, secrets bool) (GatewayState, error) {
	nonce, err := newNonce()
	if err != nil {
		return GatewayState{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, stateWait)
	defer cancel()
	msg, err := s.askGateway(ctx, StatePath, relayMessage{Kind: stateAskKind, To: to, Nonce: nonce, Secrets: secrets}, stateKind)
	if err != nil {
		if ctx.Err() != nil {
			return GatewayState{}, fmt.Errorf("no answer in %s", stateWait)
		}
		return GatewayState{}, err
	}
	if msg.State == nil {
		return GatewayState{}, errors.New("an answer to another question")
	}
	msg.State.Name = to
	return *msg.State, nil
}

// decodeAnswer reads the short signed answer of another gateway.
func decodeAnswer(body io.Reader, signed *gatewaykey.Signed) error {
	if err := json.NewDecoder(io.LimitReader(body, 64<<10)).Decode(signed); err != nil {
		return errors.New("an answer that this vakhter cannot read")
	}
	return nil
}

const notPaired = "it is not paired with the vakhter app: run sudo vakhter setup there"

var errOldGateway = errors.New("its vakhter is too old to say what it runs")

// prepareGateways gives the state of this gateway, then of each other one of
// the roster, in its order, and then each one that only the policy has. That one
// gets no secret, so it must not stay unseen.
func prepareGateways(s *Server, _ Peer, args json.RawMessage) (prepared, error) {
	a, err := decode[GatewaysArgs](args)
	if err != nil {
		return prepared{}, err
	}
	return immediate(func(c *call) (any, error) {
		out := []GatewayState{s.gatewayState()}
		if !s.appsReady() {
			return out, nil
		}
		for _, g := range s.rosterNow().Gateways {
			if g.Name != s.cfg.Name {
				out = append(out, GatewayState{Name: g.Name})
			}
		}
		var wg sync.WaitGroup
		for _, g := range s.otherGateways() {
			if !slices.ContainsFunc(out, func(o GatewayState) bool { return o.Name == g.Name }) {
				out = append(out, GatewayState{Name: g.Name, Unpaired: true, Error: notPaired})
			}
		}
		for i := range out[1:] {
			g := &out[i+1]
			if g.Unpaired {
				continue
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				state, err := s.askState(c.ctx, g.Name, a.Secrets)
				if err != nil {
					g.Error, g.Old = err.Error(), errors.Is(err, errOldGateway)
					return
				}
				// The owner reads the name in a command, so it comes from the
				// policy here and not from the other gateway.
				if !s.view.Load().approved.SendsTo(state.SecretsFrom, g.Name) {
					state.SecretsFrom, state.SecretsSame = "", nil
				}
				*g = state
			}()
		}
		if a.Secrets {
			out[0].SecretsFrom, out[0].SecretsSame = s.compareWithSource(c.ctx)
		}
		wg.Wait()
		return out, nil
	})
}

package control

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/glebglazov/vakhter/internal/approve"
	"github.com/glebglazov/vakhter/internal/audit"
	"github.com/glebglazov/vakhter/internal/callers"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/proof"
	"github.com/glebglazov/vakhter/internal/secrets"
	"github.com/glebglazov/vakhter/internal/sharedpolicy"
)

// op is one operation of the socket. prepare checks the arguments against the
// state now and returns what to do; the work is a closure over what prepare
// read, so a later change of a file or the policy does not change it.
type op struct {
	prepare  func(s *Server, p Peer, args json.RawMessage) (prepared, error)
	rootOnly bool
	quiet    bool // the socket writes no audit entry for it
	onTrial  bool // it changes no file of the state, so it runs on trial too
}

// prepared is an operation that is ready to run. With a text, the client must
// prove first, and the text is what the person sees at the prompt.
type prepared struct {
	text string // empty: no proof needed
	// offer is set for a policy change. An app then signs a policy version with
	// its files, and not the text.
	offer *approve.PolicyOffer
	// release is set for a vakhter release. An iPhone or iPad then signs it, and
	// not the text.
	release *approve.ReleaseOffer
	// batch is set for a batch. An app then signs each of its parts, and not the
	// text.
	batch *approve.BatchOffer
	parts []batchPart // of batch
	run   func(c *call) (any, error)
}

// ops is every operation, with its proof rule in its prepare:
//
//	status, gateways, token.list, token.revoke, policy.show, policy.stage,
//	proof.list, audit.read   no proof (a revoke only takes rights away; a stage only
//	             waits, or with RemovalsNow takes rights away)
//	ca.trust     no proof: it starts to use the CA that a proof let the gateway
//	             make, and that CA covers the hosts of approved policies only
//	ca.roots     no proof, as ca.trust: it only says which roots of the iPhones and
//	             iPads the keychain of this Mac trusts
//	token.issue  a proof for a human caller, none for an agent
//	intent.register no proof: it takes a valid gateway token, and an intent
//	             only adds text to the approval requests of that token
//	policy.approve, ca.renew, proof.remove   a proof (policy.approve also takes
//	             the owner's values for the staged policy's owner secrets, and
//	             makes a new gateway CA when the staged hosts need one)
//	proof.enroll, proof.import a proof, or root when no passkey can approve
//	approval.test a proof, and it changes nothing: it shows the owner how an
//	             approval looks and that it arrives
//	proof.export no proof: a public key is not a secret
//	device.add   a proof, or root when no passkey can approve; it needs a
//	             passkey that can sign, and proof.confirm keeps the device
//	device.remove a proof
//	device.list  no proof
//	proof.confirm the uid that enrolled or added a device, or root, with the
//	             one-use token of the link: the person has seen the address
//	secrets.needs no proof: it lists references, which are pointers
//	secrets.load a proof: it takes the values of the secrets that the owner reads
//	secrets.sync no proof: it only makes other gateways ask, and each send
//	             still needs a proof
//	source.set   root (sudo is its proof)
//	notices.key  root (sudo is its proof): keeps the Apple push key
//	app.call     no proof of its own: a call of the Mac app, with its signature
//	pair.start, pair.confirm   root (sudo is its proof), and the 6 digits of
//	             the phone: the first roster says who may approve
//	vault.handoff, vault.receive   root, no proof: the root process that
//	             restarts the daemon carries the owner's loaded secrets from
//	             the old daemon to the new one, through its own memory
//	release.put  no proof: it only keeps bytes that a release may name later
//	release.offer the signature of an iPhone or iPad under the release
//	up.offer     the signature of an app under each part of the batch, as each
//	             part needs it alone; no proof when nothing waits
//	reset        root (sudo is its proof): removes everybody who can approve
//	             here, for a lost phone (reset.go)
var ops = map[string]op{
	"status":          {prepare: prepareStatus, onTrial: true},
	"gateways":        {prepare: prepareGateways, onTrial: true},
	"token.list":      {prepare: prepareTokenList, onTrial: true},
	"token.revoke":    {prepare: prepareTokenRevoke},
	"token.issue":     {prepare: prepareTokenIssue},
	"intent.register": {prepare: prepareIntentRegister, onTrial: true},
	"policy.show":     {prepare: preparePolicyShow, onTrial: true},
	"policy.stage":    {prepare: preparePolicyStage},
	"policy.approve":  {prepare: preparePolicyApprove},
	"approval.test":   {prepare: prepareApprovalTest, onTrial: true},
	"ca.renew":        {prepare: prepareCARenew},
	"ca.trust":        {prepare: prepareCATrust},
	"ca.roots":        {prepare: prepareCARoots},
	"proof.enroll":    {prepare: prepareProofEnroll},
	"proof.confirm":   {prepare: prepareProofConfirm},
	"proof.remove":    {prepare: prepareProofRemove},
	"proof.list":      {prepare: prepareProofList, onTrial: true},
	"proof.export":    {prepare: prepareProofExport, onTrial: true},
	"proof.import":    {prepare: prepareProofImport},
	"reset":           {prepare: prepareReset, rootOnly: true},
	"device.add":      {prepare: prepareDeviceAdd},
	"device.remove":   {prepare: prepareDeviceRemove},
	"device.list":     {prepare: prepareDeviceList, onTrial: true},
	"app.call":        {prepare: prepareAppCall, quiet: true, onTrial: true},
	"audit.read":      {prepare: prepareAuditRead, onTrial: true},
	"secrets.needs":   {prepare: prepareSecretsNeeds, onTrial: true},
	"secrets.load":    {prepare: prepareSecretsLoad, onTrial: true},
	"secrets.sync":    {prepare: prepareSecretsSync, onTrial: true},
	"pair.start":      {prepare: preparePairStart, rootOnly: true},
	"pair.confirm":    {prepare: preparePairConfirm, rootOnly: true},
	"vault.handoff":   {prepare: prepareVaultHandoff, rootOnly: true, onTrial: true},
	"vault.receive":   {prepare: prepareVaultReceive, rootOnly: true, onTrial: true},
	"source.set":      {prepare: prepareSourceSet, rootOnly: true},
	"notices.key":     {prepare: prepareNoticesKey, rootOnly: true},
	"release.put":     {prepare: prepareReleasePut, quiet: true},
	"release.offer":   {prepare: prepareReleaseOffer},
	"up.offer":        {prepare: prepareUpOffer},
}

// immediate is an operation with no proof.
func immediate(run func(c *call) (any, error)) (prepared, error) { return prepared{run: run}, nil }

func decode[T any](args json.RawMessage) (T, error) {
	var v T
	if len(args) == 0 {
		return v, nil
	}
	if err := json.Unmarshal(args, &v); err != nil {
		return v, errors.New("bad arguments")
	}
	return v, nil
}

func prepareStatus(s *Server, _ Peer, _ json.RawMessage) (prepared, error) {
	return immediate(func(*call) (any, error) {
		v := s.view.Load()
		keys, err := s.keys.Load()
		if err != nil {
			return nil, err
		}
		s.mu.Lock()
		sha := s.cur.CA.SHA1()
		var next *NextCA
		if ca := s.nextCA.Load(); ca != nil {
			next = &NextCA{CertPath: ca.CertPath(), SHA1: ca.SHA1(), Hosts: s.cur.CA.Uncovered(ca.Hosts())}
		}
		var lacks []string
		if next == nil {
			lacks = s.cur.CA.Uncovered(s.hostsOf(v.approved))
		}
		s.mu.Unlock()
		devices, err := s.approvers.Load()
		if err != nil {
			return nil, err
		}
		var usable, otherAddress int
		for _, k := range keys {
			if s.cfg.Party.For(k) {
				usable++
			} else {
				otherAddress++
			}
		}
		me, _ := s.self()
		hub := s.noticeHub()
		return Status{
			SecretsFrom: oneOf(s.senders()), OwnerLoadRefused: me.OwnerLoad == policy.OwnerLoadRefused,
			NoticeHub: hub, NoticeHubLast: s.hub.get(hub), NoticesFor: s.noticesFor(), Apple: s.apple.status(s.rosterNow()),
			Name: s.cfg.Name, GatewayKey: s.key.Public().String(), PasskeyAddress: s.cfg.Party.ID,
			Proofs: v.approved.Gateway.Proofs, ApprovePage: s.cfg.Party.Origin != "", PageAddress: strings.TrimPrefix(s.cfg.Party.Origin, "https://"), Passkeys: usable, Devices: len(devices), OtherAddress: otherAddress, Notices: s.Notices(),
			Waiting: v.waiting(), PolicyVersion: s.policyVersion(), NotLoaded: v.notLoaded, NotLoadedSources: v.notLoadedSources, OwnerSources: v.approved.OwnerSources(), CASHA1: sha, NextCA: next, CALacks: lacks, CABy: s.caBy(), Roots: s.rootStatus(),
			BinarySHA256: s.cfg.BinarySHA256, Roster: s.rosterStatus(), CompareWarnings: s.compareWarnings(), SendsLeft: s.sendsLeft(),
		}, nil
	})
}

func prepareTokenList(s *Server, _ Peer, _ json.RawMessage) (prepared, error) {
	return immediate(func(*call) (any, error) {
		tokens, err := s.cfg.Gateway.Callers.List()
		out := make([]TokenInfo, len(tokens))
		for i, t := range tokens {
			out[i] = TokenInfo{ID: t.ID, Name: t.Name, Session: t.Session, Expires: t.Expires}
		}
		return out, err
	})
}

// token.revoke needs no proof: it only takes rights away.
func prepareTokenRevoke(s *Server, _ Peer, args json.RawMessage) (prepared, error) {
	a, err := decode[RevokeArgs](args)
	if err != nil {
		return prepared{}, err
	}
	if (a.As == "") == (len(a.IDs) == 0) {
		return prepared{}, errors.New("give either a caller or token IDs")
	}
	match := func(t callers.Token) bool { return slices.Contains(a.IDs, t.ID) }
	if a.As != "" {
		match = func(t callers.Token) bool { return t.Name == a.As }
	}
	return immediate(func(c *call) (any, error) {
		revoked, err := s.cfg.Gateway.Callers.Revoke(match)
		if err != nil {
			return nil, err
		}
		if len(revoked) == 0 {
			return nil, errors.New("no token matches")
		}
		out := make([]TokenInfo, len(revoked))
		c.entry.Outcome = audit.Revoked
		for i, t := range revoked {
			out[i] = TokenInfo{ID: t.ID, Name: t.Name, Expires: t.Expires}
			c.entry.Changes = append(c.entry.Changes, t.ID+" "+t.Name)
		}
		return out, nil
	})
}

// token.issue needs a proof for a human caller. An agent caller gets its token
// with none: the token has base grants only and lives as long as the
// caller's session_ttl.
func prepareTokenIssue(s *Server, _ Peer, args json.RawMessage) (prepared, error) {
	a, err := decode[IssueArgs](args)
	if err != nil {
		return prepared{}, err
	}
	if a.As == "" {
		return prepared{}, errors.New("--as is required")
	}
	if a.TTL < 0 {
		return prepared{}, errors.New("--ttl must not be negative")
	}
	caller, ok := s.view.Load().approved.Caller(a.As)
	if !ok {
		return prepared{}, fmt.Errorf("--as: the policy has no caller %q", a.As)
	}
	if a.Session != "" && (caller.Kind != policy.Agent || !sessionName.MatchString(a.Session)) {
		return prepared{}, errors.New("a session is for an agent caller, and its name is 1 to 64 letters, digits, dots, dashes or underscores")
	}
	label := clean(a.Label, labelLen)
	if label != "" && a.Session == "" {
		return prepared{}, errors.New("a label is for the token of an agent session")
	}
	life, err := caller.TokenTTL(a.TTL)
	if err != nil {
		return prepared{}, err
	}
	p := prepared{run: func(c *call) (any, error) {
		// The caller may have gone from the policy while the proof was awaited.
		if _, ok := s.view.Load().approved.Caller(caller.Name); !ok {
			return nil, fmt.Errorf("--as: the policy has no caller %q", caller.Name)
		}
		now := s.cfg.Now()
		token, err := s.cfg.Gateway.Callers.Issue(caller.Name, a.Session, label, life, now)
		if err != nil {
			return nil, err
		}
		c.entry.Outcome, c.entry.Caller, c.entry.CallerKind, c.entry.Token, c.entry.Session = audit.Issued, caller.Name, caller.Kind, callers.TokenID(token), a.Session
		res := IssueResult{Token: token, Kind: caller.Kind}
		if life > 0 {
			res.Expires = now.Add(life)
			c.entry.Expires = res.Expires
		}
		return res, nil
	}}
	if caller.Kind == policy.Human {
		p.text = fmt.Sprintf("Issue a gateway token for the human caller %s, valid for %s.", caller.Name, life)
	}
	return p, nil
}

func preparePolicyShow(s *Server, _ Peer, _ json.RawMessage) (prepared, error) {
	return immediate(func(*call) (any, error) {
		v := s.view.Load()
		deprecations := policy.Deprecations(v.approvedFiles)
		if v.hasStaged() {
			for _, d := range policy.Deprecations(v.stagedFiles) {
				if !slices.Contains(deprecations, d) {
					deprecations = append(deprecations, d)
				}
			}
		}
		return PolicyShow{Running: v.approved.OnGateway(s.cfg.Name), Waiting: v.waiting(), Version: s.policyVersion(), Deprecations: deprecations}, nil
	})
}

// policy.stage needs no proof, for the staged policy only waits: what it takes
// away stays until policy.approve too, so that a rename or a move of a secret
// happens in one step. RemovalsNow takes the removals out of the policy that
// runs here at once.
func preparePolicyStage(s *Server, _ Peer, args json.RawMessage) (prepared, error) {
	a, err := decode[StageArgs](args)
	if err != nil {
		return prepared{}, err
	}
	files, err := cleanFiles(a.Files)
	if err != nil {
		return prepared{}, err
	}
	whole, err := policy.LoadFiles(files)
	if err != nil {
		return prepared{}, err
	}
	if err := whole.CheckGatewayNames(); err != nil {
		return prepared{}, err
	}
	if err := whole.CheckMethods(); err != nil {
		return prepared{}, err
	}
	if err := sharedpolicy.CheckFiles(files); err != nil {
		return prepared{}, err
	}
	return immediate(func(c *call) (any, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		runs := s.view.Load().approvedFiles
		if a.RemovalsNow {
			var err error
			if runs, err = s.meet(runs, files); err != nil {
				return nil, err
			}
		}
		shared := s.shared.Load()
		v, changes, err := s.settle(c.ctx, runs, files, shared.files, &load{})
		if err != nil {
			return nil, err
		}
		c.entry.Changes = changes
		if len(changes) > 0 {
			c.entry.Outcome = audit.Reloaded
		}
		return StageResult{
			Applied: !v.hasStaged(), Removals: changes, Additions: v.waiting(), SameRights: v.sameRights, Deprecations: policy.Deprecations(files),
			Earlier: shared.earlier(files), Version: s.runs.Load(),
		}, nil
	})
}

// policy.approve needs a proof, and the text is the diff of what waits
// (ADR 0067). It applies the bytes that it reads here, not what the staged
// folder holds when the proof comes. An app gives its proof as a policy
// version, which this gateway then carries to the others. A tap on the
// approval page applies the files on this gateway only.
//
// The owner may send values for the secrets of the staged
// policy that the owner reads, as secrets.load takes them; they load in the
// same step, so one proof covers the policy and its secrets, and the text
// lists them in its loads file. When the staged policy adds hosts that the
// gateway CA does not cover, the same proof makes a new CA, and the text has
// its gateway-ca file.
func preparePolicyApprove(s *Server, _ Peer, args json.RawMessage) (prepared, error) {
	a, err := decode[ApproveArgs](args)
	if err != nil {
		return prepared{}, err
	}
	return s.policyApproval(a.Values, false)
}

// policyApproval takes values for what the gateway lacks, and with refresh also for
// what it holds.
func (s *Server) policyApproval(values []LoadValue, refresh bool) (prepared, error) {
	s.mu.Lock()
	v := s.view.Load()
	var ws []want
	var caHosts []string
	var stops []stopping
	keeps := map[string]bool{}
	if v.hasStaged() {
		ws = s.stagedWants(v, refresh)
		stops, keeps = stopsWith(v, s.cur.Vault), s.keeps(v.staged)
		caHosts, _ = s.caRenewal(v.staged)
	}
	caOld := s.caNow()
	s.mu.Unlock()
	if !v.hasStaged() {
		return prepared{}, errors.New("no policy change waits")
	}
	if err := s.mayTakeOwnerValues(values); err != nil {
		return prepared{}, err
	}
	plan, covered, err := planValues(v.staged, ws, values, false)
	if err != nil {
		return prepared{}, fmt.Errorf("%w; the staged policy changed since secrets.needs, run policy approve again", err)
	}
	read := s.cfg.Now()
	base, captured, staged := v.approvedFiles, v.stagedFiles, v.staged
	var here []string // what the proof does on this gateway only
	if len(covered) > 0 {
		here = append(here, fileDiff(loadsFile, "", loadsText(covered))...)
	}
	if caHosts != nil {
		here = append(here, fileDiff(caFile, caOld, caText(madeAfterTheTap, caHosts))...)
	}
	here = append(here, leftOut(plan.rejected, keeps)...)
	for _, w := range stops {
		if _, ok := covered[w.id]; ok {
			continue
		}
		line := fmt.Sprintf("! %s stops when you approve this, on each computer that has it: the new policy needs another value for it", w.id)
		if w.readAgain {
			line = fmt.Sprintf("! the gateway reads %s again when you approve this, for the new policy needs another value: when %s does not give it, %s stops", w.id, w.source, w.id)
		}
		here = append(here, line)
	}
	lines := slices.Concat([]string{approvalHeader(s.cfg.Name, policy.HashFiles(captured).Short())}, v.waiting(), here)
	if v.runsStaged() && !s.appsReady() {
		return prepared{}, errors.New("these files run here already, and only the vakhter app approves them for the other gateways: sudo vakhter reset changes this gateway to the app")
	}
	needs, err := s.caNeeds(captured, base)
	if err != nil {
		return prepared{}, err
	}
	offer := &approve.PolicyOffer{Files: captured, Here: here, CAs: needs}
	return prepared{text: strings.Join(lines, "\n"), offer: offer, run: func(c *call) (any, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		now := s.view.Load()
		// The text is a diff from the policy that ran at prepare. If that
		// policy changed, the commit would give more than the text says.
		if !sameFiles(now.approvedFiles, base) {
			return nil, errors.New("the running policy changed while the proof was pending; run policy approve again")
		}
		var next *sharedPolicy
		var sharedFiles map[string][]byte
		if c.proof.kind == policy.App {
			var took bool
			if next, took, err = s.checkVersions(c.proof.versions, captured); err != nil {
				return nil, fmt.Errorf("%w; run policy approve again", err)
			}
			if !took {
				return nil, errors.New("this gateway has the policy version already")
			}
			sharedFiles = next.files
		}
		// A new CA only with a text that names it. The CA that runs now may
		// cover more than at prepare, after a ca.renew, never less.
		if hosts, _ := s.caRenewal(staged); hosts != nil {
			if caHosts == nil {
				return nil, errors.New("the gateway CA changed while the proof was pending; run policy approve again")
			}
			if err := s.renewCA(plan, caHosts); err != nil {
				return nil, err
			}
		}
		tried := map[string]bool{} // what this gateway must hold after it
		for id := range covered {
			tried[id.String()] = true
		}
		for id := range s.cur.Vault {
			tried[id.String()] = true
		}
		for id, loc := range staged.GrantedLocations() {
			if loc.Source.ReadBy != secrets.ByOwner { // the build reads it
				tried[id.String()] = true
			}
		}
		// What was staged after the prepare step waits as it did before.
		_, changes, err := s.settle(c.ctx, captured, now.stagedFiles, sharedFiles, plan)
		if err != nil {
			return nil, err
		}
		s.noteLoad(plan.given, read)
		res := StageResult{Applied: !s.view.Load().hasStaged(), Additions: s.view.Load().waiting(), CA: s.renewed(plan)}
		if res.CA != nil {
			changes = append(changes, fileDiff(caFile, caOld, caText(res.CA.NewSHA1, caHosts))...)
		}
		c.entry.Outcome, c.entry.Changes = audit.Reloaded, changes
		if next != nil {
			// The policy is written first, so no gateway gets a version that
			// this one did not apply.
			if err := s.keepShared(next); err != nil {
				return nil, fmt.Errorf("the policy is approved here, but its version was not kept for the other gateways: %w", err)
			}
			res.Version = next.newest().Version
			c.entry.Reason = fmt.Sprintf("policy version %d", res.Version)
		}
		res.Failed = s.view.Load().notLoadedOf(tried, plan.rejected)
		loaded := maps.Clone(covered)
		maps.DeleteFunc(loaded, func(id secrets.ID, _ string) bool { _, ok := s.cur.Vault[id]; return !ok })
		if len(loaded) > 0 {
			res.Loaded = countBySource(loaded)
			if c.entry.Reason != "" {
				c.entry.Reason += ", "
			}
			c.entry.Reason += "loaded " + describeCounts(len(loaded), res.Loaded)
		}
		return res, nil
	}}, nil
}

// testText is what the owner reads. The first line goes into the notice.
const testText = `Test request: nothing changes

Approve it to see that an approval from this device arrives. It gives nobody a right, and it changes no policy, no token and no secret.`

// approval.test takes the same way as each other request: the notice, the apps,
// the proof and the history. Only the work after the proof is empty.
func prepareApprovalTest(*Server, Peer, json.RawMessage) (prepared, error) {
	return prepared{text: testText, run: func(c *call) (any, error) {
		c.entry.Reason = "a test, approved by " + c.proof.by
		return ApprovalTestResult{By: c.proof.by}, nil
	}}, nil
}

// ca.renew needs a proof. The new CA covers the hosts of the staged policy
// too, so that approving it later does not need a second renew.
func prepareCARenew(s *Server, _ Peer, _ json.RawMessage) (prepared, error) {
	s.mu.Lock()
	v := s.view.Load()
	hosts := s.hostsOf(v.approved, v.staged)
	old, signed := s.caNow(), !s.cur.CA.SelfSigned()
	s.mu.Unlock()
	if signed {
		return prepared{}, errors.New("an iPhone or iPad signed the gateway CA, so the app makes the next one")
	}
	text := strings.Join(append([]string{"ca renew"}, fileDiff(caFile, old, caText(madeAfterTheTap, hosts))...), "\n")
	return prepared{text: text, run: func(c *call) (any, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		l := &load{}
		if err := s.replaceCA(l, hosts); err != nil {
			return nil, err
		}
		now := s.view.Load()
		if _, _, err := s.settle(c.ctx, now.approvedFiles, now.stagedFiles, s.shared.Load().files, l); err != nil {
			return nil, err
		}
		res := s.renewed(l)
		c.entry.Outcome, c.entry.Changes = audit.Reloaded, fileDiff(caFile, old, caText(res.NewSHA1, hosts))
		return *res, nil
	}}, nil
}

// ca.trust starts to use the gateway CA that waits. The caller names the one
// that it trusts now, so that a CA made in the meantime does not run untrusted.
func prepareCATrust(s *Server, _ Peer, args json.RawMessage) (prepared, error) {
	a, err := decode[CATrustArgs](args)
	if err != nil {
		return prepared{}, err
	}
	return immediate(func(c *call) (any, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		next := s.nextCA.Load()
		if next == nil {
			return nil, errors.New("no gateway CA waits")
		}
		if next.SHA1() != a.SHA1 {
			return nil, errors.New("another gateway CA waits now: run vakhter ca trust again")
		}
		old, hosts := s.caNow(), next.Hosts()
		l := &load{newCA: next.In(s.cfg.State, s.cfg.Public)}
		now := s.view.Load()
		if _, _, err := s.settle(c.ctx, now.approvedFiles, now.stagedFiles, s.shared.Load().files, l); err != nil {
			return nil, err
		}
		res := s.renewed(l)
		c.entry.Outcome, c.entry.Changes = audit.Reloaded, fileDiff(caFile, old, caText(res.NewSHA1, hosts))
		return *res, nil
	})
}

// proof.enroll needs a proof, or a root peer while no passkey can approve. Its
// run starts the registration on the approval page, sends the link, and waits
// for the phone. The key is not kept: the result carries the phone's address
// and a token for proof.confirm.
func prepareProofEnroll(s *Server, p Peer, args json.RawMessage) (prepared, error) {
	a, err := decode[EnrollArgs](args)
	if err != nil {
		return prepared{}, err
	}
	if a.Name == "" {
		a.Name = "phone"
	}
	if !passkeyRef.MatchString(a.Name) {
		return prepared{}, errors.New("a passkey name is 1 to 40 letters, digits, spaces, dots, dashes or underscores")
	}
	if s.paired() {
		return prepared{}, errPaired
	}
	if s.cfg.Party.Origin == "" {
		return prepared{}, errors.New("the approval page does not run: start serve with --approve-name and --approve-addr")
	}
	out := prepared{run: func(c *call) (any, error) {
		e, err := s.newEnrollment(a.Name, p.UID)
		if err != nil {
			return nil, err
		}
		defer s.dropEnrollment(e.ID)
		c.emit(Challenge{Text: "Open this link on the phone and register a passkey named " + a.Name + ".", Link: s.cfg.Party.Origin + "/enroll/" + e.ID, Expires: e.Expires})
		timer := time.NewTimer(time.Until(e.Expires))
		defer timer.Stop()
		select {
		case <-e.done:
			c.entry.Reason = "passkey " + a.Name + " from " + e.from.String() + ", not confirmed"
			return EnrollResult{Name: a.Name, From: e.from.String(), Confirm: e.confirm}, nil
		case <-timer.C:
			return nil, errors.New("the phone did not register in time")
		case <-c.gone:
			return nil, errors.New("the client left before the registration")
		case <-c.ctx.Done():
			return nil, c.ctx.Err()
		}
	}}
	if s.canApprove() || p.UID != 0 {
		out.text = "Enroll a new passkey named " + a.Name + ". The device that registers it becomes an approver device."
	}
	return out, nil
}

// proof.confirm keeps the passkey that the phone registered, or the device
// that signed a device link, with its address as an approver device. It needs
// no proof: the one-use token went to the peer that started the link, and only
// that uid or root may send it.
func prepareProofConfirm(s *Server, p Peer, args json.RawMessage) (prepared, error) {
	a, err := decode[ConfirmArgs](args)
	if err != nil {
		return prepared{}, err
	}
	return immediate(func(c *call) (any, error) {
		r, err := s.confirm(a.Confirm, p)
		if err != nil {
			return nil, err
		}
		res := ConfirmResult{Device: r.device.Name, From: r.device.From.String()}
		if r.key != nil {
			res.Passkey = r.key.Name
		}
		c.entry.Reason = fmt.Sprintf("passkey %q, approver device %s from %s", res.Passkey, res.Device, res.From)
		return res, nil
	})
}

// sessionName is what the client may send as the name of an agent session. It
// goes into the text that the phone shows, so it holds no space, newline or
// other character that could pass for more of the request.
var sessionName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// passkeyRef and passkeyID are what the client may send as a passkey name or
// ID. Each goes into the text the phone shows, so it holds no newline or other
// character that could pass for more of the request.
var (
	passkeyRef = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}$`)
	passkeyID  = regexp.MustCompile(`^[A-Za-z0-9_-]+$`) // base64url
)

// maxPasskeyID is the base64url length of the longest credential ID that
// WebAuthn allows, 1023 bytes.
var maxPasskeyID = base64.RawURLEncoding.EncodedLen(1023)

func prepareProofRemove(s *Server, _ Peer, args json.RawMessage) (prepared, error) {
	a, err := decode[RemoveArgs](args)
	if err != nil {
		return prepared{}, err
	}
	if !passkeyRef.MatchString(a.Ref) && !(passkeyID.MatchString(a.Ref) && len(a.Ref) <= maxPasskeyID) {
		return prepared{}, errors.New("give the name or the ID of the passkey")
	}
	return prepared{text: "Remove the passkey " + a.Ref + ".", run: func(c *call) (any, error) {
		n, err := s.keys.Remove(a.Ref)
		if err != nil {
			return nil, err
		}
		if n == 0 {
			return nil, errors.New("no passkey matches")
		}
		return map[string]int{"removed": n}, nil
	}}, nil
}

func prepareProofList(s *Server, _ Peer, _ json.RawMessage) (prepared, error) {
	return immediate(func(*call) (any, error) {
		keys, err := s.keys.Load()
		out := make([]PasskeyInfo, len(keys))
		for i, k := range keys {
			out[i] = PasskeyInfo{Name: k.Name, ID: base64.RawURLEncoding.EncodeToString(k.ID), Added: k.Added, SignCount: k.SignCount, OtherAddress: !s.cfg.Party.For(k)}
		}
		return out, err
	})
}

// proof.export gives the public half of each passkey that can sign here,
// or of the ones with this name, for proof.import on another gateway of the
// same passkey address.
func prepareProofExport(s *Server, _ Peer, args json.RawMessage) (prepared, error) {
	a, err := decode[ExportArgs](args)
	if err != nil {
		return prepared{}, err
	}
	return immediate(func(*call) (any, error) {
		keys, err := s.usableKeys()
		if err != nil {
			return nil, err
		}
		out := []ExportedKey{}
		for _, k := range keys {
			if a.Name != "" && k.Name != a.Name {
				continue
			}
			out = append(out, ExportedKey{
				Name: k.Name, ID: base64.RawURLEncoding.EncodeToString(k.ID), PublicKey: base64.RawURLEncoding.EncodeToString(k.PublicKey),
				RPID: s.cfg.Party.ID,
			})
		}
		switch {
		case len(out) > 0:
			return out, nil
		case a.Name != "":
			return nil, fmt.Errorf("no passkey named %q can sign here", a.Name)
		default:
			return nil, errors.New("no passkey can sign here, so there is none to export")
		}
	})
}

// proof.import adds passkeys that another gateway of the same passkey address
// exported. A new passkey gives the power to approve, so it needs a proof, or
// a root peer while no passkey can approve, as proof.enroll does. A passkey
// that is here already with the same public key is left as it is. The import
// adds no approver device: device.add does.
func prepareProofImport(s *Server, p Peer, args json.RawMessage) (prepared, error) {
	a, err := decode[ImportArgs](args)
	if err != nil {
		return prepared{}, err
	}
	if len(a.Keys) == 0 {
		return prepared{}, errors.New("give at least one passkey that proof export printed")
	}
	if s.cfg.Party.Origin == "" {
		return prepared{}, errors.New("the approval page does not run: start serve with --approve-name and --approve-addr")
	}
	if s.paired() {
		return prepared{}, errPaired
	}
	have, err := s.keys.Load()
	if err != nil {
		return prepared{}, err
	}
	var add []proof.Key
	var already, lines []string
	for _, e := range a.Keys {
		if !passkeyRef.MatchString(e.Name) {
			return prepared{}, errors.New("a passkey name is 1 to 40 letters, digits, spaces, dots, dashes or underscores")
		}
		id, idErr := base64.RawURLEncoding.DecodeString(e.ID)
		spki, keyErr := base64.RawURLEncoding.DecodeString(e.PublicKey)
		if idErr != nil || keyErr != nil {
			return prepared{}, fmt.Errorf("passkey %s: the id and the public key must be base64url", e.Name)
		}
		key, err := s.cfg.Party.Import(e.Name, id, spki, e.RPID, s.cfg.Now())
		if err != nil {
			return prepared{}, fmt.Errorf("passkey %s: %w", e.Name, err)
		}
		same := func(k proof.Key) bool { return bytes.Equal(k.ID, key.ID) }
		if slices.ContainsFunc(add, same) {
			return prepared{}, fmt.Errorf("passkey %s: the credential ID is given twice", e.Name)
		}
		if i := slices.IndexFunc(have, same); i >= 0 {
			if !bytes.Equal(have[i].PublicKey, key.PublicKey) {
				return prepared{}, fmt.Errorf("passkey %s: this gateway has the credential ID already, with another key", e.Name)
			}
			already = append(already, e.Name)
			continue
		}
		add = append(add, key)
		lines = append(lines, fmt.Sprintf("%s, ID %.12s...", e.Name, e.ID))
	}
	out := prepared{run: func(c *call) (any, error) {
		s.pmu.Lock() // a pairing takes the passkeys away under it
		defer s.pmu.Unlock()
		if s.paired() {
			return nil, errPaired
		}
		res := ImportResult{Already: already}
		for _, k := range add {
			if err := s.keys.Add(k); err != nil {
				return nil, fmt.Errorf("passkey %s: %w", k.Name, err)
			}
			res.Added = append(res.Added, k.Name)
		}
		c.entry.Reason = "imported passkey(s): " + strings.Join(lines, "; ")
		return res, nil
	}}
	if len(add) > 0 && (s.canApprove() || p.UID != 0) {
		out.text = "Add the passkeys that another gateway exported, so they can approve here:\n" + strings.Join(lines, "\n")
	}
	return out, nil
}

// device.add makes the address of a new device an approver device. The run
// sends a link; the device must sign its challenge with a passkey that can sign
// here, and the person at the CLI then confirms the address it signed from.
// It adds the power to approve, so it needs a proof, or root while no passkey
// can approve.
func prepareDeviceAdd(s *Server, p Peer, args json.RawMessage) (prepared, error) {
	a, err := decode[DeviceArgs](args)
	if err != nil {
		return prepared{}, err
	}
	if !passkeyRef.MatchString(a.Name) {
		return prepared{}, errors.New("a device name is 1 to 40 letters, digits, spaces, dots, dashes or underscores")
	}
	if s.cfg.Party.Origin == "" {
		return prepared{}, errors.New("the approval page does not run: start serve with --approve-name and --approve-addr")
	}
	if s.paired() {
		return prepared{}, errPaired
	}
	keys, err := s.usableKeys()
	if err != nil {
		return prepared{}, err
	}
	if len(keys) == 0 {
		return prepared{}, errors.New("no passkey can sign here: enroll one with vakhter proof enroll, or import one")
	}
	devices, err := s.approvers.Load()
	if err != nil {
		return prepared{}, err
	}
	if slices.ContainsFunc(devices, func(d proof.Approver) bool { return d.Name == a.Name }) {
		return prepared{}, fmt.Errorf("an approver device named %s exists already", a.Name)
	}
	out := prepared{run: func(c *call) (any, error) {
		l, err := s.newDeviceLink(a.Name, p.UID)
		if err != nil {
			return nil, err
		}
		defer s.dropDeviceLink(l.ID)
		c.emit(Challenge{Text: "Open this link on the device " + a.Name + " and sign with your passkey.", Link: s.cfg.Party.Origin + "/device/" + l.ID, Expires: l.Expires})
		timer := time.NewTimer(time.Until(l.Expires))
		defer timer.Stop()
		select {
		case <-l.done:
			c.entry.Reason = "approver device " + a.Name + " from " + l.from.String() + ", not confirmed"
			return EnrollResult{Name: a.Name, From: l.from.String(), Confirm: l.confirm}, nil
		case <-timer.C:
			return nil, errors.New("the device did not sign in time")
		case <-c.gone:
			return nil, errors.New("the client left before the device signed")
		case <-c.ctx.Done():
			return nil, c.ctx.Err()
		}
	}}
	if s.canApprove() || p.UID != 0 {
		out.text = "Add an approver device named " + a.Name + ". A passkey can then approve from it."
	}
	return out, nil
}

// device.remove takes the power to approve from an address, so the person
// that holds a passkey must agree: it needs a proof.
func prepareDeviceRemove(s *Server, _ Peer, args json.RawMessage) (prepared, error) {
	a, err := decode[DeviceArgs](args)
	if err != nil {
		return prepared{}, err
	}
	if !passkeyRef.MatchString(a.Name) {
		return prepared{}, errors.New("give the name of the approver device")
	}
	devices, err := s.approvers.Load()
	if err != nil {
		return prepared{}, err
	}
	i := slices.IndexFunc(devices, func(d proof.Approver) bool { return d.Name == a.Name })
	if i < 0 {
		return prepared{}, fmt.Errorf("no approver device is named %s", a.Name)
	}
	text := "Remove the approver device " + a.Name + " (" + devices[i].From.String() + ")."
	return prepared{text: text, run: func(c *call) (any, error) {
		gone, err := s.approvers.Remove(a.Name)
		if err != nil {
			return nil, err
		}
		c.entry.Reason = "approver device " + gone.Name + " from " + gone.From.String()
		return DeviceInfo{Name: gone.Name, From: gone.From.String(), Added: gone.Added}, nil
	}}, nil
}

func prepareDeviceList(s *Server, _ Peer, _ json.RawMessage) (prepared, error) {
	return immediate(func(*call) (any, error) {
		devices, err := s.approvers.Load()
		out := make([]DeviceInfo, len(devices))
		for i, d := range devices {
			out[i] = DeviceInfo{Name: d.Name, From: d.From.String(), Added: d.Added}
		}
		return out, err
	})
}

// audit.read gives the last lines of the audit log, which the owner cannot
// read as a file. The lines hold no secret and no gateway token.
func prepareAuditRead(s *Server, _ Peer, args json.RawMessage) (prepared, error) {
	a, err := decode[AuditArgs](args)
	if err != nil {
		return prepared{}, err
	}
	if a.Last <= 0 {
		a.Last = 20
	}
	return immediate(func(*call) (any, error) {
		data, err := os.ReadFile(filepath.Join(s.cfg.State, "audit.log"))
		if err != nil {
			return nil, err
		}
		lines := bytes.Split(bytes.TrimSpace(data), []byte("\n"))
		if len(lines) > a.Last {
			lines = lines[len(lines)-a.Last:]
		}
		out := []json.RawMessage{}
		for _, l := range lines {
			if json.Valid(l) {
				out = append(out, json.RawMessage(l))
			}
		}
		return out, nil
	})
}

// source.set is for root: sudo is its proof. It keeps the secret zero of a
// source and loads the secrets that failed for the want of it. The value is
// never in the audit log or in an error.
func prepareSourceSet(s *Server, _ Peer, args json.RawMessage) (prepared, error) {
	a, err := decode[SourceSetArgs](args)
	if err != nil {
		return prepared{}, err
	}
	return immediate(func(c *call) (any, error) {
		dir := filepath.Join(s.cfg.State, "secret-zeros")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		if err := secrets.WriteZero(dir, a.Name, a.Zero); err != nil {
			return nil, err
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		v, err := s.reload(c.ctx)
		if err != nil {
			return nil, err
		}
		c.entry.Reason = "source " + a.Name
		return map[string][]string{"not_loaded": v.notLoaded}, nil
	})
}

// policyVersion is the version part of status and policy.show.
func (s *Server) policyVersion() PolicyVersion {
	local, err := s.localChanges()
	if err != nil {
		s.logf("compare the policy with the shared one: %v", err)
	}
	out := PolicyVersion{Runs: s.runs.Load(), Local: local}
	if p := s.shared.Load(); len(p.chain) > 0 {
		out.Files = p.newest().Files.Short()
	}
	return out
}

package control

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/glebglazov/vakhter/internal/textdiff"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/approve"
	"github.com/glebglazov/vakhter/internal/audit"
	"github.com/glebglazov/vakhter/internal/gatewayca"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/proof"
	"github.com/glebglazov/vakhter/internal/proxy"
	"github.com/glebglazov/vakhter/internal/secrets"
)

const (
	proofWait  = 60 * time.Second // how long a prepared operation waits for its proof
	policyWait = 10 * time.Minute // the same for a policy change, whose text can be all files
	enrollWait = 5 * time.Minute  // how long a registration waits for the phone
	askWait    = 10 * time.Minute // how long a request for an approval on use waits for the phone
	useWait    = 30 * time.Second // how long a call holds for an approval on use
	maxRequest = 4 << 20          // a policy folder, base64 in JSON, fits
	ioTimeout  = 10 * time.Second
)

// Config is what the server needs from serve.
type Config struct {
	State   string // the private folder: policy.d, staged, tokens.json, keys, zeros, owner
	Public  string // the folder of ca.pem
	Socket  string
	Gateway *proxy.Gateway // with Callers and Audit set; the server swaps its state
	Audit   *audit.Log
	Resolve secrets.Resolver
	Party   proof.Party // zero Origin: the approval page does not run, and no passkey can prove
	// PageCert is the certificate file of the approval page. Empty: no page.
	PageCert string
	// Name is the gateway name, the tailnet machine name such as
	// macbook-tds-1. A secret whose gateways do not list it is not loaded
	// here. Empty: only the secrets with no gateways load.
	Name string
	Log  io.Writer
	// BinarySHA256 is what status says about the daemon's program file. The
	// caller hashes the file at start, before a later install can replace it.
	BinarySHA256 string
	// Program is the build of the daemon, which the other gateways may ask for.
	Program Program
	// Upgrade is the folder of the upgrader, which this gateway only reads.
	// Empty: this gateway has no upgrader.
	Upgrade string

	// PushClient reaches the push service of the phone's browser. Default: a
	// client with a 10-second timeout. Tests put one that never leaves the process.
	PushClient *http.Client
	// AppleClient reaches Apple's push service, with the same default.
	AppleClient *http.Client

	// Peer reads who is at the other end of a connection. Default: the kernel's
	// answer (LOCAL_PEERCRED and LOCAL_PEERPID). Tests put their own.
	Peer func(*net.UnixConn) (Peer, error)
	// CAWaits: a person must trust a new gateway CA before programs do, as on
	// macOS. The CA for the new hosts of a policy then waits beside the one
	// that runs, until vakhter ca trust. False: it runs at once.
	CAWaits bool

	ProofWait  time.Duration // default 60 s
	PolicyWait time.Duration // default 10 min
	AskWait    time.Duration // how long a request for an approval on use stays open; default 10 min
	UseWait    time.Duration // how long a call holds for an approval on use; default 30 s
	EnrollWait time.Duration // default 5 min
	// StartNoticeWait is how long after the start the gateway waits before it
	// tells the phones about secrets that are not loaded; default 30 s.
	StartNoticeWait time.Duration
	Now             func() time.Time

	// RelayClient reaches the approval page of another gateway. Default: a
	// client with a 30-second timeout that trusts the system's roots, which
	// sign the tailnet certificates. Tests put their own.
	RelayClient *http.Client
	// GatewayURL gives the approval page of another gateway by its name.
	// Default: the name in the tailnet domain of Party, at Party's port.
	GatewayURL func(name string) string
	// CarryRetry is the first wait before a signed policy goes again to a
	// gateway that did not take it; each wait after it is double, up to 10
	// minutes. Default 30 s.
	CarryRetry time.Duration
	// RelayRetry is the same for the secrets that one gateway sends another: the
	// first wait of who asks for them, and of a lead gateway. Default 30 s.
	RelayRetry time.Duration
	// PullWait is how long a pull of an app stays open with nothing new;
	// default 25 s.
	PullWait time.Duration
}

// Server owns the policy on disk, the state of the gateway, the pending
// proofs and the socket. It is also what the approval page talks to.
type Server struct {
	told struct {
		mu       sync.Mutex
		versions map[approval.Hash]bool // the policy versions with a notice
	}

	cfg   Config
	owner int
	keys  *proof.Keys
	// approvers are the approver devices: the addresses that the approval
	// page takes a proof from.
	approvers *proof.Approvers
	notices   notices
	apple     *apple
	// noticeKeys is there on each gateway, and apple works only on the hub.
	noticeKeys *noticeKeys
	// key signs what this gateway sends to another gateway, and the policy of
	// the other gateway lists its public half.
	key gatewaykey.Key

	mu      sync.Mutex // one change of the policy or the state at a time
	cur     proxy.State
	haveCur bool
	view    atomic.Pointer[view]
	// nextCA waits for vakhter ca trust; nil: none does. It changes only under mu.
	// The gateway state reads it without mu, which a slow read of secrets holds.
	nextCA atomic.Pointer[gatewayca.CA]

	pmu     sync.Mutex // the pending proofs and registrations
	pending map[string]*pendingOp
	enrolls map[string]*enrollment
	links   map[string]*deviceLink   // device links that wait for a signature
	waiting map[string]*registration // registered, not yet confirmed

	uses    *useApprovals // approvals on use: given, and being asked
	intents *intents      // what the commands that call tools said about themselves

	comparing sync.Mutex   // guards compared
	compared  *keptCompare // nil: no app asked yet

	rmu   sync.Mutex // the relay: sends that wait for a proof, and open asks
	askMu sync.Mutex // held while an ask goes out, so that both gateways agree which is the newest
	relay relayState

	hub hubLast // the last answer of the notice hub

	// shared is the policy versions that an app signed, and runs the number of
	// the version that runs. Only a holder of mu changes them.
	shared atomic.Pointer[sharedPolicy]
	runs   atomic.Uint64
	// carry wakes carryPolicy when there is a new signed policy to send.
	carry chan struct{}

	releases releases // the vakhter releases that an iPhone or iPad signed

	roots   roots   // the CAs that the iPhones and iPads signed
	rosters rosters // the roster of this gateway, and an open pairing
	apps    appCalls
	history history // what the owner was asked, for the apps
	wrong   wrongCodes
}

// New reads the owner's uid that install wrote into the state folder.
func New(cfg Config) (*Server, error) {
	data, err := os.ReadFile(filepath.Join(cfg.State, "owner"))
	if err != nil {
		return nil, fmt.Errorf("no owner: %w (sudo vakhter setup writes it)", err)
	}
	owner, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || owner <= 0 {
		return nil, fmt.Errorf("%s does not hold a uid", filepath.Join(cfg.State, "owner"))
	}
	if cfg.Peer == nil {
		cfg.Peer = ReadPeer
	}
	if cfg.ProofWait == 0 {
		cfg.ProofWait = proofWait
	}
	if cfg.PolicyWait == 0 {
		cfg.PolicyWait = policyWait
	}
	if cfg.AskWait == 0 {
		cfg.AskWait = askWait
	}
	if cfg.UseWait == 0 {
		cfg.UseWait = useWait
	}
	if cfg.StartNoticeWait == 0 {
		cfg.StartNoticeWait = startNoticeWait
	}
	if cfg.EnrollWait == 0 {
		cfg.EnrollWait = enrollWait
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Log == nil {
		cfg.Log = io.Discard
	}
	if cfg.RelayClient == nil {
		cfg.RelayClient = &http.Client{Timeout: relayTimeout}
	}
	if cfg.CarryRetry == 0 {
		cfg.CarryRetry = 30 * time.Second
	}
	if cfg.RelayRetry == 0 {
		cfg.RelayRetry = 30 * time.Second
	}
	if cfg.PullWait == 0 {
		cfg.PullWait = pullWait
	}
	n, err := newNotices(cfg)
	if err != nil {
		return nil, fmt.Errorf("notices: %w", err)
	}
	key, err := gatewaykey.LoadOrCreate(filepath.Join(cfg.State, "gateway-key.pem"))
	if err != nil {
		return nil, fmt.Errorf("gateway key: %w", err)
	}
	s := &Server{
		cfg: cfg, owner: owner, key: key, notices: n,
		keys:      proof.OpenKeys(filepath.Join(cfg.State, "proof-keys.json")),
		approvers: proof.OpenApprovers(filepath.Join(cfg.State, "approvers.json")),
		pending:   map[string]*pendingOp{}, enrolls: map[string]*enrollment{}, links: map[string]*deviceLink{}, waiting: map[string]*registration{},
		uses:    newUseApprovals(),
		intents: newIntents(),
		relay:   relayState{sends: map[string]*relaySend{}, asks: map[string]openAsk{}, seen: map[string]time.Time{}, compareKeys: map[[32]byte]openAsk{}, asked: map[string]askOfGateway{}, deliver: make(chan struct{}, 1)},
		wrong:   wrongCodes{at: map[string][]time.Time{}},
		carry:   make(chan struct{}, 1),
		apps:    newAppCalls(),
	}
	s.shared.Store(&sharedPolicy{})
	if s.apple, err = newApple(cfg, s.logf); err != nil {
		return nil, fmt.Errorf("notices through Apple: %w", err)
	}
	if s.noticeKeys, err = openNoticeKeys(cfg.State); err != nil {
		s.logf("notices: the keys of the apps: %v", err)
	}
	s.loadHistory()
	s.loadCompareWarnings()
	s.loadRelease()
	if err := s.loadSends(); err != nil {
		return nil, fmt.Errorf("sends of secrets: %w", err)
	}
	if err := s.loadRoster(); err != nil {
		return nil, fmt.Errorf("roster: %w", err)
	}
	if err := s.loadRoots(); err != nil {
		return nil, fmt.Errorf("roots: %w", err)
	}
	dropped, err := proof.MigrateApprovers(s.keys, s.approvers)
	if err != nil {
		return nil, fmt.Errorf("approver devices: %w", err)
	}
	for _, k := range dropped {
		cfg.Audit.Write(audit.Entry{
			Time: cfg.Now(), Op: "proof.migrate", Outcome: audit.Done,
			Reason: "removed the passkey " + k.Name + ", which had no address and could not approve",
		})
	}
	// A gateway of an older vakhter can have an app and passkeys.
	if s.paired() {
		gone, err := s.dropPasskeys()
		if err != nil {
			return nil, fmt.Errorf("remove the passkeys of a paired gateway: %w", err)
		}
		if !gone.empty() {
			cfg.Audit.Write(audit.Entry{
				Time: cfg.Now(), Op: "proof.migrate", Outcome: audit.Done,
				Reason: "this gateway approves with the vakhter app, so it removed " + gone.String(),
			})
		}
	}
	cfg.Gateway.Approver = s
	return s, nil
}

func (s *Server) logf(format string, args ...any) { fmt.Fprintf(s.cfg.Log, format+"\n", args...) }

// Listen makes the socket. A socket file that an earlier run left is removed
// first; any other file at that path is an error. Mode 0666 lets every user
// connect, and Serve answers only the owner and root.
func (s *Server) Listen() (*net.UnixListener, error) {
	if fi, err := os.Lstat(s.cfg.Socket); err == nil {
		if fi.Mode().Type() != os.ModeSocket {
			return nil, fmt.Errorf("%s exists and is not a socket", s.cfg.Socket)
		}
		if err := os.Remove(s.cfg.Socket); err != nil {
			return nil, err
		}
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: s.cfg.Socket, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(s.cfg.Socket, 0o666); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

// Serve answers connections until ctx ends, then removes the socket file.
func (s *Server) Serve(ctx context.Context, ln *net.UnixListener) error {
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	defer os.Remove(s.cfg.Socket)
	go s.noticeOnStart(ctx)
	go s.askLoop(ctx)
	go s.deliverLoop(ctx)
	go s.carryPolicy(ctx)
	go s.carryRoster(ctx)
	go s.carryRelease(ctx)
	go s.carryCAs(ctx)
	for {
		conn, err := ln.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go s.handle(ctx, conn)
	}
}

// call is what a running operation may use.
type call struct {
	ctx   context.Context
	peer  Peer
	gone  <-chan struct{} // closed when the client leaves
	entry *audit.Entry    // the audit entry of the request; an operation may fill it
	emit  func(Challenge) // sends one more line to the client
	proof given           // the proof that came, for an operation that asked one
}

func (s *Server) handle(ctx context.Context, conn *net.UnixConn) {
	defer conn.Close()
	start := s.cfg.Now()
	enc := json.NewEncoder(conn)
	send := func(r Reply) {
		conn.SetWriteDeadline(time.Now().Add(ioTimeout))
		enc.Encode(r)
	}
	entry := audit.Entry{Time: start}
	quiet := false
	// The audit line comes before the answer: a caller that has its answer finds
	// the line, and no answer goes out for work that a stop left unwritten.
	var answer Reply
	defer func() {
		entry.Duration = s.cfg.Now().Sub(start)
		if !quiet {
			s.cfg.Audit.Write(entry)
		}
		send(answer)
	}()

	peer, err := s.cfg.Peer(conn)
	if err == nil {
		entry.Peer = &peer
	}
	if err != nil || (peer.UID != 0 && peer.UID != s.owner) {
		entry.Outcome = audit.Refused
		answer = Reply{Error: "refused"}
		return
	}

	conn.SetReadDeadline(time.Now().Add(ioTimeout))
	br := bufio.NewReaderSize(conn, 64<<10)
	var req Request
	line, err := readLine(br)
	if err == nil {
		err = json.Unmarshal(line, &req)
	}
	conn.SetReadDeadline(time.Time{})
	if err != nil {
		entry.Outcome, entry.Reason = audit.Error, "bad request"
		answer = Reply{Error: "bad request"}
		return
	}
	entry.Op = req.Op
	spec, ok := ops[req.Op]
	switch {
	case !ok:
		entry.Outcome, entry.Reason = audit.Error, "unknown operation"
		answer = Reply{Error: "unknown operation " + strconv.Quote(req.Op)}
		return
	case spec.rootOnly && peer.UID != 0:
		entry.Outcome = audit.Refused
		answer = Reply{Error: "this operation is for root: run it with sudo"}
		return
	case !spec.onTrial && s.onTrial():
		entry.Outcome, entry.Reason = audit.Refused, errOnTrial.Error()
		answer = Reply{Error: errOnTrial.Error()}
		return
	}

	quiet = spec.quiet
	gone := make(chan struct{})
	go func() { // after the request the client sends nothing; a read that ends means it left
		io.Copy(io.Discard, br)
		close(gone)
	}()
	fail := func(outcome audit.Outcome, err error) {
		entry.Outcome, entry.Reason = outcome, err.Error()
		answer = Reply{Error: err.Error()}
	}

	prep, err := spec.prepare(s, peer, req.Args)
	if err != nil {
		fail(audit.Error, err)
		return
	}
	var proven given
	if prep.text != "" {
		if proven, err = s.awaitProof(ctx, prep, askedBy(peer), gone, send); err != nil {
			outcome := audit.Error
			switch {
			case errors.Is(err, errExpired):
				outcome = audit.Expired
			case errors.Is(err, errGone):
				outcome = audit.Cancelled
			}
			fail(outcome, err)
			return
		}
	}

	entry.Outcome = audit.Done
	c := &call{ctx: ctx, peer: peer, gone: gone, entry: &entry, emit: func(ch Challenge) { send(Reply{Challenge: &ch}) }, proof: proven}
	result, err := prep.run(c)
	if err != nil {
		fail(audit.Error, err)
		return
	}
	body, err := json.Marshal(result)
	if err != nil {
		fail(audit.Error, err)
		return
	}
	answer = Reply{Result: body}
}

// readLine reads one line of at most maxRequest bytes.
func readLine(br *bufio.Reader) ([]byte, error) {
	var line []byte
	for {
		chunk, err := br.ReadSlice('\n')
		line = append(line, chunk...)
		if len(line) > maxRequest {
			return nil, errors.New("request too long")
		}
		if err == nil {
			return line, nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return nil, err
		}
	}
}

// askedBy names the process that asked, so that the person can tell their own
// request from an agent's request that has the same text. It is a trailer, as
// in a git commit, after the text of the operation.
func askedBy(p Peer) string {
	who := "uid " + strconv.Itoa(p.UID)
	if p.UID == 0 {
		who = "root"
	}
	if name := processName(p.PID); name != "" {
		// A process names itself, so its name is escaped as a diff line is.
		return fmt.Sprintf("Asked-by: %s (pid %d, %s)", textdiff.Escape(name), p.PID, who)
	}
	return fmt.Sprintf("Asked-by: pid %d (%s)", p.PID, who)
}

// pendingOp is a prepared operation that waits for a proof.
type pendingOp struct {
	nonce     string
	challenge []byte
	text      string
	ask       *approval.Ask // for an approval on use; text says the same
	asked     time.Time
	expires   time.Time
	accepts   []policy.ProofKind
	proven    chan struct{}
	isProven  bool
	offer     *approve.PolicyOffer  // for a policy change
	release   *approve.ReleaseOffer // for a release
	send      *approval.Send        // for a send of a lead gateway
	batch     *approve.BatchOffer   // for a batch
	parts     []batchPart           // of batch
	// noticed gives the hub that took the notice of dispatch, or "", so that
	// dropPending takes it back: nil when no notice went out.
	noticed <-chan string
	given   given // set when proven closes
	// calls and tried are for an approval on use: the calls that wait on it now,
	// and when the last one came.
	calls int
	tried time.Time
}

// wait is what the owner sees of calls and tried. The caller holds pmu.
func (p *pendingOp) wait() *approve.RequestWait {
	if p.ask == nil {
		return nil
	}
	return &approve.RequestWait{Calls: p.calls, Tried: p.tried.Unix()}
}

// given is the proof that a pending operation got.
type given struct {
	kind policy.ProofKind
	by   string // the device or the passkey
	at   time.Time
	// versions are what an app gave for a policy change or a release: the version
	// that it signed, after those that this gateway may have missed.
	versions []approval.Signed
	// signed is what an app signed for any other operation.
	signed *approval.Signed
	// parts are for a batch: the proof of each part, by what the app signed.
	parts map[approval.Kind]given
}

var (
	errExpired = errors.New("no proof came in time; nothing was done")
	errGone    = errors.New("the client left before the proof; nothing was done")
)

// accepts are the proofs that the approved policy accepts and that can happen
// now. A paired gateway takes an app and nothing else, and an app needs no word
// in the policy. A passkey needs the approval page. The approved policy
// decides, never the staged one, so a change of the proofs is approved with the
// old proofs.
func (s *Server) accepts() []policy.ProofKind {
	if s.paired() {
		if s.appsReady() {
			return []policy.ProofKind{policy.App}
		}
		return nil
	}
	var out []policy.ProofKind
	for _, k := range s.view.Load().approved.Gateway.Proofs {
		if k == policy.Passkey && s.cfg.Party.Origin == "" {
			continue
		}
		out = append(out, k)
	}
	return out
}

// noProofReason says why none of the policy's proofs can happen now.
func (s *Server) noProofReason() string {
	if s.paired() {
		return "this gateway is not on its roster any more, so no app can approve here: sudo vakhter reset starts again"
	}
	var why []string
	for _, k := range s.view.Load().approved.Gateway.Proofs {
		switch {
		case k == policy.Passkey:
			why = append(why, "the policy accepts a passkey and the approval page does not run")
		}
	}
	if len(why) == 0 {
		return "the policy accepts no other proof for this"
	}
	return strings.Join(why, "; ")
}

// awaitProof sends the challenge of an operation and waits until a proof
// comes, the time is up, or the client leaves. It returns the proof.
//
// by names who asked; the person sees it after the text.
func (s *Server) awaitProof(ctx context.Context, prep prepared, by string, gone <-chan struct{}, send func(Reply)) (given, error) {
	text := prep.text + "\n\n" + by
	accepts := s.accepts()
	if len(accepts) == 0 {
		return given{}, errors.New("no proof can be given: " + s.noProofReason())
	}
	var offer *approve.PolicyOffer
	wait := s.cfg.ProofWait
	if prep.offer != nil {
		wait = s.cfg.PolicyWait
		offer = &approve.PolicyOffer{Files: prep.offer.Files, Here: append(slices.Clone(prep.offer.Here), by), CAs: prep.offer.CAs}
	}
	if prep.release != nil {
		wait = s.cfg.PolicyWait
	}
	var batch *approve.BatchOffer
	if prep.batch != nil {
		wait = s.cfg.PolicyWait
		b := *prep.batch
		b.AskedBy, batch = by, &b
	}
	p, err := s.addPending(&pendingOp{text: text, accepts: accepts, offer: offer, release: prep.release, batch: batch, parts: prep.parts}, wait)
	if err != nil {
		return given{}, err
	}
	defer s.dropPending(p)

	ch := Challenge{Nonce: p.nonce, Text: text, Accepts: accepts, Expires: p.expires}
	if slices.Contains(accepts, policy.Passkey) {
		ch.Link = s.cfg.Party.Origin + "/op/" + p.nonce
	}
	send(Reply{Challenge: &ch})
	s.dispatch(p)

	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-p.proven:
	case <-timer.C:
		return given{}, errExpired
	case <-gone:
		return given{}, errGone
	case <-ctx.Done():
		return given{}, ctx.Err()
	}
	select {
	case <-gone: // both are ready: the client's leaving wins
		return given{}, errGone
	default:
		return p.given, nil
	}
}

// newPending makes an operation that waits for a proof of one of accepts for
// ttl, and lists it where the approval page and the apps find it.
func (s *Server) newPending(text string, accepts []policy.ProofKind, ttl time.Duration) (*pendingOp, error) {
	return s.addPending(&pendingOp{text: text, accepts: accepts}, ttl)
}

// addPending is openPending with a challenge that is new each time.
func (s *Server) addPending(p *pendingOp, ttl time.Duration) (*pendingOp, error) {
	p.challenge = make([]byte, 32)
	if _, err := rand.Read(p.challenge); err != nil {
		return nil, err
	}
	return s.openPending(p, ttl), nil
}

// openPending gives p its nonce and its end, and shows it to the approvers. The
// proof is over its challenge, which no other operation may have.
func (s *Server) openPending(p *pendingOp, ttl time.Duration) *pendingOp {
	p.nonce = base64.RawURLEncoding.EncodeToString(p.challenge)
	p.asked = s.cfg.Now()
	p.expires, p.proven = p.asked.Add(ttl), make(chan struct{})
	s.pmu.Lock()
	defer s.pmu.Unlock()
	s.pending[p.nonce] = p
	s.apps.wake()
	return p
}

// dropPending ends a pending operation, and takes its notice back from each
// phone. The history keeps how it ended.
func (s *Server) dropPending(p *pendingOp) {
	s.pmu.Lock()
	delete(s.pending, p.nonce)
	given, proven := p.given, p.isProven
	s.pmu.Unlock()
	s.rememberPending(p, given, proven)
	s.apps.wake()
	if p.noticed != nil {
		go func() { s.noticeClose(p, <-p.noticed) }()
	}
}

// dispatch sends a notice of the operation to each phone and app.
func (s *Server) dispatch(p *pendingOp) {
	p.noticed = s.notify(p)
}

// markProven ends the wait of the pending operation, once, when its proof
// kind is accepted. The caller has checked the proof.
func (s *Server) markProven(nonce string, kind policy.ProofKind, check func(p *pendingOp) error) error {
	s.pmu.Lock()
	defer s.pmu.Unlock()
	p, ok := s.pending[nonce]
	if !ok || !s.cfg.Now().Before(p.expires) {
		return errors.New("no operation waits for this proof: it is unknown or expired")
	}
	if p.isProven {
		return errors.New("this operation is proven already")
	}
	if !slices.Contains(p.accepts, kind) {
		return fmt.Errorf("the policy does not accept %s for this operation", kind)
	}
	if check != nil {
		if err := check(p); err != nil {
			return err
		}
	}
	p.isProven = true
	p.given.kind, p.given.at = kind, s.cfg.Now()
	close(p.proven)
	s.apps.wake()
	return nil
}

// Pending lists the operations that wait for a passkey.
func (s *Server) Pending() []approve.Pending {
	s.pmu.Lock()
	defer s.pmu.Unlock()
	now := s.cfg.Now()
	var out []approve.Pending
	for _, p := range s.pending {
		if !p.isProven && now.Before(p.expires) && slices.Contains(p.accepts, policy.Passkey) {
			out = append(out, approve.Pending{Nonce: p.nonce, Text: p.text, Expires: p.expires, Wait: p.wait()})
		}
	}
	return out
}

// Prove is the passkey's proof: the approval page posts the assertion for the
// nonce of a pending operation. The assertion must be over that nonce, for the
// gateway's own name, from an enrolled key. A nonce is proven once.
func (s *Server) Prove(nonce string, a proof.Assertion) error {
	return s.markProven(nonce, policy.Passkey, func(p *pendingOp) error {
		keys, err := s.usableKeys()
		if err != nil {
			return err
		}
		key, err := s.cfg.Party.CheckAssertion(p.challenge, a, keys)
		if err != nil {
			return err
		}
		// The new sign count is kept before the operation runs, so a replay of
		// this assertion fails even if the gateway stops now.
		p.given.by = "passkey " + key.Name
		return s.keys.Update(key)
	})
}

// Party is the relying party that the passkeys are for.
func (s *Server) Party() proof.Party { return s.cfg.Party }

// usableKeys are the enrolled keys that can sign here: each was made for this
// gateway's passkey address.
func (s *Server) usableKeys() ([]proof.Key, error) {
	keys, err := s.keys.Load()
	if err != nil {
		return nil, err
	}
	var out []proof.Key
	for _, k := range keys {
		if s.cfg.Party.For(k) {
			out = append(out, k)
		}
	}
	return out, nil
}

// canApprove says whether the owner can approve here with a passkey or an app.
// While they cannot, root is the proof of the operations that add a passkey.
func (s *Server) canApprove() bool { return s.appsReady() || s.passkeyReady() }

// passkeyReady says whether a passkey can approve here: a key can sign, and an
// approver device can post.
func (s *Server) passkeyReady() bool {
	keys, err := s.usableKeys()
	if err != nil || len(keys) == 0 {
		return false
	}
	devices, err := s.approvers.Load()
	return err == nil && len(devices) > 0
}

// Credentials lists the IDs of the passkeys that can sign, for the page's
// allowCredentials.
func (s *Server) Credentials() [][]byte {
	keys, err := s.usableKeys()
	if err != nil {
		return nil
	}
	var out [][]byte
	for _, k := range keys {
		out = append(out, k.ID)
	}
	return out
}

// MayApprove says whether this address is an approver device. The approval
// page asks before it takes a proof.
func (s *Server) MayApprove(from netip.Addr) bool {
	ok, err := s.approvers.Has(from)
	return err == nil && ok
}

type enrollment struct {
	approve.Enrollment
	name string
	uid  int // the peer that asked; only it may confirm
	done chan struct{}
	// Set before done closes: the checked key, the address it came from, and
	// the token that confirms both.
	key     proof.Key
	from    netip.Addr
	confirm string
}

// registration is what a device registered or signed and nobody confirmed:
// a new passkey with the device that registered it, or only a device. Neither
// is kept yet, so it cannot approve anything.
type registration struct {
	key     *proof.Key // nil for a device link
	device  proof.Approver
	uid     int
	expires time.Time
}

// deviceLink is an open device add: a passkey that the gateway knows must sign
// its challenge on the new device.
type deviceLink struct {
	approve.DeviceLink
	name string
	uid  int
	done chan struct{}
	// Set before done closes.
	from    netip.Addr
	confirm string
}

// newEnrollment starts a registration for a passkey with this name.
func (s *Server) newEnrollment(name string, uid int) (*enrollment, error) {
	keys, err := s.usableKeys()
	if err != nil {
		return nil, err
	}
	random := make([]byte, 16+32+32)
	if _, err := rand.Read(random); err != nil {
		return nil, err
	}
	e := &enrollment{
		Enrollment: approve.Enrollment{
			ID:        base64.RawURLEncoding.EncodeToString(random[:16]),
			Challenge: random[16:48],
			UserID:    random[48:],
			Expires:   s.cfg.Now().Add(s.cfg.EnrollWait),
		},
		name: name,
		uid:  uid,
		done: make(chan struct{}),
	}
	for _, k := range keys {
		e.Exclude = append(e.Exclude, k.ID)
	}
	s.pmu.Lock()
	s.enrolls[e.ID] = e
	s.pmu.Unlock()
	return e, nil
}

func (s *Server) dropEnrollment(id string) {
	s.pmu.Lock()
	delete(s.enrolls, id)
	s.pmu.Unlock()
}

// Enrollment gives the registration that the page /enroll/<id> shows.
func (s *Server) Enrollment(id string) (approve.Enrollment, bool) {
	s.pmu.Lock()
	defer s.pmu.Unlock()
	e, ok := s.enrolls[id]
	if !ok || !s.cfg.Now().Before(e.Expires) {
		return approve.Enrollment{}, false
	}
	return e.Enrollment, true
}

// Enroll checks what the page posted for a registration and holds the key
// with the address it came from. The key counts only after confirm. A
// registration finishes once; a check that fails leaves it open until it
// expires.
func (s *Server) Enroll(id string, from netip.Addr, r proof.Registration) error {
	if err := s.mayKeep(); err != nil {
		return err
	}
	s.pmu.Lock()
	defer s.pmu.Unlock()
	now := s.cfg.Now()
	e, ok := s.enrolls[id]
	if !ok || !now.Before(e.Expires) {
		return errors.New("no registration waits for this link: it is unknown or expired")
	}
	key, err := s.cfg.Party.CheckRegistration(e.Challenge, r, e.name, now)
	if err != nil {
		return err
	}
	token, err := s.wait(&registration{key: &key, device: proof.Approver{Name: e.name, From: from, Added: now}, uid: e.uid, expires: e.Expires})
	if err != nil {
		return err
	}
	e.key, e.from, e.confirm = key, from, token
	delete(s.enrolls, id)
	close(e.done)
	return nil
}

// newDeviceLink starts a device add for an approver device with this name.
func (s *Server) newDeviceLink(name string, uid int) (*deviceLink, error) {
	random := make([]byte, 16+32)
	if _, err := rand.Read(random); err != nil {
		return nil, err
	}
	l := &deviceLink{
		DeviceLink: approve.DeviceLink{
			ID:        base64.RawURLEncoding.EncodeToString(random[:16]),
			Challenge: random[16:],
			Expires:   s.cfg.Now().Add(s.cfg.EnrollWait),
		},
		name: name, uid: uid, done: make(chan struct{}),
	}
	s.pmu.Lock()
	s.links[l.ID] = l
	s.pmu.Unlock()
	return l, nil
}

func (s *Server) dropDeviceLink(id string) {
	s.pmu.Lock()
	delete(s.links, id)
	s.pmu.Unlock()
}

// DeviceLink gives the device add that the page /device/<id> shows.
func (s *Server) DeviceLink(id string) (approve.DeviceLink, bool) {
	s.pmu.Lock()
	defer s.pmu.Unlock()
	l, ok := s.links[id]
	if !ok || !s.cfg.Now().Before(l.Expires) {
		return approve.DeviceLink{}, false
	}
	return l.DeviceLink, true
}

// AddDevice checks the signature that the new device posted, by a passkey
// that can sign here, and holds its address until the person at the CLI
// confirms it. An address that is an approver device already is refused.
func (s *Server) AddDevice(id string, from netip.Addr, a proof.Assertion) error {
	if err := s.mayKeep(); err != nil {
		return err
	}
	s.pmu.Lock()
	defer s.pmu.Unlock()
	now := s.cfg.Now()
	l, ok := s.links[id]
	if !ok || !now.Before(l.Expires) {
		return errors.New("no device add waits for this link: it is unknown or expired")
	}
	if s.MayApprove(from) {
		return errors.New("this device is an approver device already")
	}
	keys, err := s.usableKeys()
	if err != nil {
		return err
	}
	key, err := s.cfg.Party.CheckAssertion(l.Challenge, a, keys)
	if err != nil {
		return err
	}
	if err := s.keys.Update(key); err != nil {
		return err
	}
	token, err := s.wait(&registration{device: proof.Approver{Name: l.name, From: from, Added: now}, uid: l.uid, expires: l.Expires})
	if err != nil {
		return err
	}
	l.from, l.confirm = from, token
	delete(s.links, id)
	close(l.done)
	return nil
}

// wait holds a registration until confirm, under the token that it returns.
// The caller holds pmu.
func (s *Server) wait(r *registration) (string, error) {
	token := make([]byte, 32)
	if _, err := rand.Read(token); err != nil {
		return "", err
	}
	now := s.cfg.Now()
	for t, w := range s.waiting {
		if !now.Before(w.expires) {
			delete(s.waiting, t)
		}
	}
	confirm := base64.RawURLEncoding.EncodeToString(token)
	s.waiting[confirm] = r
	return confirm, nil
}

// confirm keeps the registration that the token names: the passkey, if there
// is one, and the device as an approver device, unless its address is one
// already. The peer must be the uid that started it, or root, and its time
// must not be over.
func (s *Server) confirm(token string, p Peer) (registration, error) {
	s.pmu.Lock()
	defer s.pmu.Unlock()
	w, ok := s.waiting[token]
	if !ok || !s.cfg.Now().Before(w.expires) {
		return registration{}, errors.New("no registration waits for this confirmation: it is unknown or expired")
	}
	if p.UID != w.uid && p.UID != 0 {
		return registration{}, errors.New("the user that started the enrollment must confirm it")
	}
	if s.paired() {
		return registration{}, errPaired
	}
	devices, err := s.approvers.Load()
	if err != nil {
		return registration{}, err
	}
	if w.key != nil {
		if err := s.keys.Add(*w.key); err != nil {
			return registration{}, err
		}
	}
	if !slices.ContainsFunc(devices, func(d proof.Approver) bool { return d.From == w.device.From }) {
		if slices.ContainsFunc(devices, func(d proof.Approver) bool { return d.Name == w.device.Name }) {
			if w.key == nil {
				return registration{}, fmt.Errorf("an approver device named %s exists already", w.device.Name)
			}
			w.device.Name = w.device.From.String()
		}
		if err := s.approvers.Add(w.device); err != nil {
			return registration{}, err
		}
	}
	delete(s.waiting, token)
	return *w, nil
}

package control

import (
	"bufio"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/glebglazov/vakhter/internal/audit"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/prompt"
	"github.com/glebglazov/vakhter/internal/proof"
)

// Touch ID is the second proof beside the passkey. The gateway asks both at
// once, and the first proof wins. The Mac side is the prompt program, which
// holds the Secure Enclave key and shows the dialog. It runs as the owner, as
// every agent does, so the user id of its connection proves nothing. The
// gateway accepts the connection only when the program's code is the code
// that setup pinned (see checkPrompt), and the program signs only what the
// gateway sent it: the nonce and the text of one operation.

// promptPinFile holds the code hash that setup pinned, in the state folder.
const promptPinFile = "prompt-pin"

// touchID is the Touch ID side of the server.
type touchID struct {
	keys *proof.TouchIDStore

	mu      sync.Mutex
	conn    *promptConn
	enrolls map[string]chan prompt.Message // enrollment nonce -> the program's answer
	failure string                         // why the key does not work, as the program last said; empty: no news
}

func newTouchID(state string) *touchID {
	return &touchID{keys: proof.OpenTouchIDStore(filepath.Join(state, "touchid-key.json")), enrolls: map[string]chan prompt.Message{}}
}

// promptConn is the attached program.
type promptConn struct {
	conn   *net.UnixConn
	wmu    sync.Mutex
	hasKey bool
}

func (p *promptConn) send(m prompt.Message) error {
	p.wmu.Lock()
	defer p.wmu.Unlock()
	p.conn.SetWriteDeadline(time.Now().Add(ioTimeout))
	return json.NewEncoder(p.conn).Encode(m)
}

// current is the attached program, or nil.
func (t *touchID) current() *promptConn {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.conn
}

// touchIDReady says whether a Touch ID dialog can open now: a key is enrolled
// and the program is connected.
func (s *Server) touchIDReady() bool {
	if s.touch.current() == nil {
		return false
	}
	key, err := s.touch.keys.Load()
	return err == nil && key != nil
}

// checkPrompt decides whether the process at the other end of conn is the
// prompt program that setup installed. All of these must hold:
//
//   - its running code has the hash that setup pinned, and the kernel still
//     agrees that the pages that run match the signature;
//   - the signature has the hardened runtime, so that no one injects a library
//     or attaches a debugger;
//   - it runs from the installed path, and that file, its folder and the
//     LaunchAgent plist belong to root and are not writable by anyone else, so
//     a process of the owner cannot replace what the next login starts.
func (s *Server) checkPrompt(conn *net.UnixConn) error {
	if s.cfg.PromptBinary == "" {
		return errors.New("no prompt program is installed")
	}
	pin, err := os.ReadFile(filepath.Join(s.cfg.State, promptPinFile))
	if err != nil {
		return errors.New("no prompt program is pinned")
	}
	id, err := s.cfg.Code(conn)
	if err != nil {
		return err
	}
	if !id.Runtime {
		return errors.New("the program does not have the hardened runtime")
	}
	if subtle.ConstantTimeCompare([]byte(id.CDHash), []byte(strings.TrimSpace(string(pin)))) != 1 {
		return errors.New("the code of the program is not the pinned code")
	}
	if !samePath(id.Path, s.cfg.PromptBinary) {
		return fmt.Errorf("the program runs from %s, not from the installed path", id.Path)
	}
	for _, path := range []string{s.cfg.PromptBinary, s.cfg.PromptPlist} {
		if err := s.rootOwned(path); err != nil {
			return err
		}
	}
	return nil
}

func samePath(a, b string) bool {
	ra, errA := filepath.EvalSymlinks(a)
	rb, errB := filepath.EvalSymlinks(b)
	return errA == nil && errB == nil && ra == rb
}

// rootOwned checks that path is a plain file that root owns and only root may
// write, in a folder that root owns and only root may write.
func (s *Server) rootOwned(path string) error {
	if path == "" {
		return errors.New("a path of the prompt program is not set")
	}
	for _, p := range []string{path, filepath.Dir(path)} {
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || int(st.Uid) != s.cfg.RootUID || fi.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("%s is not owned by root, or others may write it", p)
		}
		if p == path && !fi.Mode().IsRegular() {
			return fmt.Errorf("%s is not a plain file", p)
		}
	}
	return nil
}

// attachPrompt serves the program's connection until it ends. The request is
// read and the peer's user is checked already.
func (s *Server) attachPrompt(conn *net.UnixConn, br *bufio.Reader, peer Peer, args json.RawMessage, entry *audit.Entry) {
	refuse := func(why error) {
		entry.Outcome, entry.Reason = audit.Refused, "prompt program: "+why.Error()
		json.NewEncoder(conn).Encode(Reply{Error: "refused"}) // no reason: the caller learns nothing about the pin
	}
	if peer.UID != s.owner {
		refuse(errors.New("the user is not the owner"))
		return
	}
	if err := s.checkPrompt(conn); err != nil {
		refuse(err)
		return
	}
	a, err := decode[prompt.AttachArgs](args)
	if err != nil {
		refuse(err)
		return
	}
	pc := &promptConn{conn: conn, hasKey: a.HasKey}
	t := s.touch
	t.mu.Lock()
	old := t.conn
	t.conn = pc
	t.mu.Unlock()
	if old != nil {
		old.conn.Close()
	}
	entry.Outcome, entry.Reason = audit.Done, "prompt program attached"
	defer func() {
		t.mu.Lock()
		if t.conn == pc {
			t.conn = nil
		}
		t.mu.Unlock()
	}()
	for {
		line, err := readLine(br)
		if err != nil {
			return
		}
		var m prompt.Message
		if json.Unmarshal(line, &m) != nil {
			continue
		}
		s.fromPrompt(m)
	}
}

// fromPrompt handles one line from the attached program.
func (s *Server) fromPrompt(m prompt.Message) {
	t := s.touch
	switch m.Type {
	case prompt.Proof:
		err := s.markProven(m.Nonce, policy.TouchID, func(p *pendingOp) error {
			key, err := t.keys.Load()
			if err != nil {
				return err
			}
			if key == nil {
				return errors.New("no Touch ID key is enrolled")
			}
			return proof.CheckTouchID(*key, p.nonce, p.text, m.Signature)
		})
		if err != nil {
			s.logf("touch id: a signature was not accepted: %v", err)
			return
		}
		t.mu.Lock()
		t.failure = ""
		t.mu.Unlock()
	case prompt.Enrolled, prompt.Failed:
		t.mu.Lock()
		if m.Type == prompt.Failed && m.Reason != prompt.Cancelled {
			t.failure = m.Reason // a cancel is the owner's choice; a key that does not work is news
		}
		ch := t.enrolls[m.Nonce]
		t.mu.Unlock()
		if ch != nil {
			select {
			case ch <- m:
			default:
			}
		}
	}
}

// askMac puts the dialog of a pending operation on the Mac. A closed or absent
// program costs nothing: the phone asks as well.
func (s *Server) askMac(p *pendingOp) {
	pc := s.touch.current()
	if pc == nil {
		return
	}
	m := prompt.Message{Type: prompt.Ask, Nonce: p.nonce, Text: p.text, ExpiresMS: p.expires.UnixMilli()}
	if err := pc.send(m); err != nil {
		s.logf("touch id: the program did not get the ask: %v", err)
		return
	}
	p.prompted = true
}

// closeMac takes the dialog of an operation away.
func (s *Server) closeMac(p *pendingOp) {
	if pc := s.touch.current(); pc != nil {
		pc.send(prompt.Message{Type: prompt.Close, Nonce: p.nonce})
	}
}

// touchIDStatus is what status says about the Mac side.
func (s *Server) touchIDStatus() TouchIDStatus {
	key, _ := s.touch.keys.Load()
	_, pinErr := os.Stat(filepath.Join(s.cfg.State, promptPinFile))
	s.touch.mu.Lock()
	defer s.touch.mu.Unlock()
	return TouchIDStatus{Enrolled: key != nil, Attached: s.touch.conn != nil, Pinned: pinErr == nil, Failure: s.touch.failure}
}

// touchid.enroll makes a new Touch ID key in the program and keeps its public
// key. It needs a proof that is not a Touch ID proof: a new way to approve is
// approved the old way. The program signs the enrollment with the new key, so
// the gateway knows that the key is the program's and that a fingerprint was
// given for it. Enrolling again replaces the key; doctor names this after the
// fingerprints changed.
func prepareTouchIDEnroll(s *Server, _ Peer, _ json.RawMessage) (prepared, error) {
	if s.touch.current() == nil {
		return prepared{}, errors.New("the prompt program is not connected: run vakhter doctor")
	}
	return prepared{
		text:    "Enroll Touch ID on this Mac. Its fingerprint will then approve operations.",
		without: []policy.ProofKind{policy.TouchID},
		run: func(c *call) (any, error) {
			pc := s.touch.current()
			if pc == nil {
				return nil, errors.New("the prompt program is not connected: run vakhter doctor")
			}
			raw := make([]byte, 32)
			if _, err := rand.Read(raw); err != nil {
				return nil, err
			}
			nonce := base64.RawURLEncoding.EncodeToString(raw)
			const text = "Enroll Touch ID for vakhter. This fingerprint will approve operations."
			answer := make(chan prompt.Message, 1)
			s.touch.mu.Lock()
			s.touch.enrolls[nonce] = answer
			s.touch.mu.Unlock()
			defer func() {
				s.touch.mu.Lock()
				delete(s.touch.enrolls, nonce)
				s.touch.mu.Unlock()
				pc.send(prompt.Message{Type: prompt.Close, Nonce: nonce})
			}()
			wait := s.cfg.ProofWait
			if err := pc.send(prompt.Message{Type: prompt.Enroll, Nonce: nonce, Text: text, ExpiresMS: s.cfg.Now().Add(wait).UnixMilli()}); err != nil {
				return nil, fmt.Errorf("the prompt program did not get the request: %w", err)
			}
			timer := time.NewTimer(wait)
			defer timer.Stop()
			select {
			case m := <-answer:
				if m.Type == prompt.Failed {
					return nil, fmt.Errorf("Touch ID was not enrolled: %s", m.Reason)
				}
				key, err := proof.CheckTouchIDEnrollment(m.PublicKey, nonce, text, m.Signature, s.cfg.Now())
				if err != nil {
					return nil, err
				}
				if err := s.touch.keys.Set(key); err != nil {
					return nil, err
				}
				s.touch.mu.Lock()
				s.touch.failure = ""
				s.touch.mu.Unlock()
				c.entry.Reason = "touch id enrolled"
				return TouchIDEnrolled{Added: key.Added}, nil
			case <-timer.C:
				return nil, errors.New("no fingerprint came in time; Touch ID is not enrolled")
			case <-c.gone:
				return nil, errors.New("the client left before the enrollment")
			case <-c.ctx.Done():
				return nil, c.ctx.Err()
			}
		},
	}, nil
}

// Package audit owns the audit log: one JSON line for each API call and each
// SSH signature, and one for each policy reload, token issue and token revoke, and for each
// request on the control socket, with the peer's uid and pid. An Entry has no field
// for a header value, so no secret or gateway token of a call gets in. The
// words of a caller can hold a gateway token, so Write takes it out of them.
package audit

import (
	"encoding/json"
	"os"
	"sync"
	"time"

	"github.com/glebglazov/vakhter/internal/callers"
	"github.com/glebglazov/vakhter/internal/policy"
)

type Outcome string

const (
	Forwarded Outcome = "forwarded"
	Refused   Outcome = "refused"
	Tunnel    Outcome = "tunnel"
	Plain     Outcome = "plain"  // a plain HTTP call to a host of no tool, sent as it is
	Keys      Outcome = "keys"   // STS keys went to a caller; the keys are never logged
	Signed    Outcome = "signed" // an SSH signature went to a caller; the key and the signed data are never logged
	Error     Outcome = "error"
	Reloaded  Outcome = "reloaded" // Changes lists the grants that changed
	Issued    Outcome = "issued"   // a gateway token; Token is its ID
	Revoked   Outcome = "revoked"
	Done      Outcome = "done"      // a socket operation that ran
	Expired   Outcome = "expired"   // a socket operation whose proof did not come in time
	Cancelled Outcome = "cancelled" // a socket operation whose client left before the proof
	Asked     Outcome = "asked"     // a call waits for an approval on use; the owner's phone got a request
	Approved  Outcome = "approved"  // the owner approved a token's use of a grant
	Closed    Outcome = "closed"    // the owner ended such an approval before its time
)

// Peer is the process at the other end of the control socket.
type Peer struct {
	UID int `json:"uid"`
	PID int `json:"pid"`
}

type Entry struct {
	Time       time.Time
	Caller     string
	CallerKind policy.Kind
	Secret     string // name of the secret that was used, never its value
	Token      string // callers.TokenID: groups the entries of one agent session
	Session    string // the agent session that holds the token, when it said so
	Tool       string
	Host       string
	Method     string
	Path       string // without the query string
	Namespace  string // the sshsig namespace of an SSH signature, such as git
	Command    string // of an approval on use, and of a call that used one: the command line of the intent
	Because    string // beside Command: the reason that the caller gave, not checked
	Status     int
	Outcome    Outcome
	Reason     string
	Duration   time.Duration
	Expires    time.Time // of an issued token; zero: none
	Changes    []string  // of a reload: the lines of a unified diff of the policy files (ADR 0067)
	Peer       *Peer     // of a socket request; an API call has none
	Op         string    // the socket operation; its arguments are never logged
}

// line is the stored shape of an Entry.
type line struct {
	Time       time.Time   `json:"time"`
	Caller     string      `json:"caller,omitempty"`
	CallerKind policy.Kind `json:"caller_kind,omitempty"`
	Secret     string      `json:"secret,omitempty"`
	Token      string      `json:"token,omitempty"`
	Session    string      `json:"session,omitempty"`
	Tool       string      `json:"tool,omitempty"`
	Host       string      `json:"host,omitempty"`
	Method     string      `json:"method,omitempty"`
	Path       string      `json:"path,omitempty"`
	Namespace  string      `json:"namespace,omitempty"`
	Command    string      `json:"command,omitempty"`
	Because    string      `json:"because,omitempty"`
	Status     int         `json:"status,omitempty"`
	Outcome    Outcome     `json:"outcome"`
	Reason     string      `json:"reason,omitempty"`
	DurationMS int64       `json:"duration_ms"`
	Expires    *time.Time  `json:"expires,omitempty"`
	Changes    []string    `json:"changes,omitempty"`
	Peer       *Peer       `json:"peer,omitempty"`
	Op         string      `json:"op,omitempty"`
}

type Log struct {
	mu sync.Mutex
	f  *os.File
}

// Open opens the log for append, and makes it with mode 0600 when it is new.
func Open(path string) (*Log, error) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return &Log{f: f}, nil
}

// Write appends one entry. A write error cannot stop an API call that already
// happened, so it goes to stderr and not back to the caller of Write.
func (l *Log) Write(e Entry) {
	out := line{
		Time: e.Time.UTC(), Caller: e.Caller, CallerKind: e.CallerKind, Secret: e.Secret, Token: e.Token, Session: e.Session, Tool: e.Tool,
		Host: e.Host, Method: e.Method, Path: e.Path, Namespace: e.Namespace, Command: callers.Redact(e.Command), Because: callers.Redact(e.Because), Status: e.Status,
		Outcome: e.Outcome, Reason: e.Reason, DurationMS: e.Duration.Milliseconds(), Changes: e.Changes,
		Peer: e.Peer, Op: e.Op,
	}
	if !e.Expires.IsZero() {
		exp := e.Expires.UTC()
		out.Expires = &exp
	}
	b, err := json.Marshal(out)
	if err != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, err := l.f.Write(append(b, '\n')); err != nil {
		os.Stderr.WriteString("vakhter: audit log write failed: " + err.Error() + "\n")
	}
}

func (l *Log) Close() error { return l.f.Close() }

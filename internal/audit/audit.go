// Package audit owns the audit log: one JSON line for each API call. An Entry
// has no field for a header value, so a secret or a gateway token cannot get in.
package audit

import (
	"encoding/json"
	"os"
	"sync"
	"time"

	"github.com/glebglazov/vakhter/internal/policy"
)

type Outcome string

const (
	Forwarded Outcome = "forwarded"
	Refused   Outcome = "refused"
	Tunnel    Outcome = "tunnel"
	Error     Outcome = "error"
)

type Entry struct {
	Time       time.Time
	Caller     string
	CallerKind policy.Kind
	Secret     string // name of the secret that was used, never its value
	Token      string // callers.TokenID: groups the entries of one agent session
	Tool       string
	Host       string
	Method     string
	Path       string // without the query string
	Status     int
	Outcome    Outcome
	Reason     string
	Duration   time.Duration
}

// line is the stored shape of an Entry.
type line struct {
	Time       time.Time   `json:"time"`
	Caller     string      `json:"caller,omitempty"`
	CallerKind policy.Kind `json:"caller_kind,omitempty"`
	Secret     string      `json:"secret,omitempty"`
	Token      string      `json:"token,omitempty"`
	Tool       string      `json:"tool,omitempty"`
	Host       string      `json:"host"`
	Method     string      `json:"method,omitempty"`
	Path       string      `json:"path,omitempty"`
	Status     int         `json:"status,omitempty"`
	Outcome    Outcome     `json:"outcome"`
	Reason     string      `json:"reason,omitempty"`
	DurationMS int64       `json:"duration_ms"`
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
	b, err := json.Marshal(line{
		Time: e.Time.UTC(), Caller: e.Caller, CallerKind: e.CallerKind, Secret: e.Secret, Token: e.Token, Tool: e.Tool,
		Host: e.Host, Method: e.Method, Path: e.Path, Status: e.Status,
		Outcome: e.Outcome, Reason: e.Reason, DurationMS: e.Duration.Milliseconds(),
	})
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

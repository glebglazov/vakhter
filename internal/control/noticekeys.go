package control

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sync"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/approve"
	"github.com/glebglazov/vakhter/internal/audit"
	"github.com/glebglazov/vakhter/internal/roster"
)

// noticeKeys are the public keys that the notices of this gateway are
// encrypted with, one of each app. The file has no secret. With no file or a
// broken one, a notice only says that a request waits, and the app brings its
// key again at its next start.
type noticeKeys struct {
	path string

	mu   sync.Mutex
	keys map[approval.KeyID]approval.PublicKey // by the read key of the app
}

func openNoticeKeys(state string) (*noticeKeys, error) {
	k := &noticeKeys{path: filepath.Join(state, "notice-keys.json"), keys: map[approval.KeyID]approval.PublicKey{}}
	data, err := os.ReadFile(k.path)
	if errors.Is(err, os.ErrNotExist) {
		return k, nil
	}
	if err == nil {
		err = json.Unmarshal(data, &k.keys)
	}
	if err != nil || k.keys == nil { // JSON null gives nil
		k.keys = map[approval.KeyID]approval.PublicKey{}
	}
	return k, err
}

// take keeps the key of an app, and forgets those of apps off the roster. It
// says whether that is a change, for the app sends it again at each start.
func (k *noticeKeys) take(now roster.Roster, by approval.KeyID, key approval.PublicKey) (bool, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.keys[by] == key {
		return false, nil
	}
	next := maps.Clone(k.keys)
	next[by] = key
	maps.DeleteFunc(next, func(app approval.KeyID, _ approval.PublicKey) bool {
		_, listed := now.Reader(app)
		return !listed
	})
	if err := writeJSON(k.path, next); err != nil {
		return false, err
	}
	k.keys = next
	return true, nil
}

// seal encrypts the words of a notice for each app on the roster that gave its
// key.
func (k *noticeKeys) seal(now roster.Roster, a approval.Ask, gateway, nonce string) (map[approval.KeyID][]byte, error) {
	k.mu.Lock()
	keys := maps.Clone(k.keys)
	k.mu.Unlock()
	out := map[approval.KeyID][]byte{}
	for app, key := range keys {
		if _, listed := now.Reader(app); !listed {
			continue
		}
		words, err := approval.SealNotice(key, a, gateway, nonce)
		if err != nil {
			return nil, err
		}
		out[app] = words
	}
	return out, nil
}

// wantsNoticeKey says whether the notices of this gateway reach the apps.
func (s *Server) wantsNoticeKey() bool { return s.noticeHub() != "" || s.apple.ready() }

func (s *Server) takeNoticeKey(from roster.Approver, by approval.KeyID, body json.RawMessage) error {
	var in approve.NoticeKey
	err := approval.Decode(body, &in)
	if err == nil && in.Key.IsZero() {
		err = errors.New("the notice key is empty")
	}
	if err == nil {
		err = s.mayKeep()
	}
	changed := false
	if err == nil {
		changed, err = s.noticeKeys.take(s.rosterNow(), by, in.Key)
	}
	entry := audit.Entry{Time: s.cfg.Now(), Op: "app.notice-key", Outcome: audit.Done, Reason: from.Name + " gets the words of a notice encrypted"}
	if err != nil {
		entry.Outcome, entry.Reason = audit.Refused, fmt.Sprintf("%v (from %s)", err, from.Name)
	}
	if changed || err != nil {
		s.cfg.Audit.Write(entry)
	}
	return err
}

package control

import (
	"encoding/json"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/approve"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
)

func (a *app) state(url string, gw gatewaykey.PublicKey, compare string) AppState {
	a.t.Helper()
	ans, status := a.call(url, gw, approve.AppState, approve.StateRequest{Compare: compare})
	var out AppState
	if status != 200 || ans.Error != "" || json.Unmarshal(ans.Body, &out) != nil {
		a.t.Fatalf("state: %d %+v", status, ans)
	}
	return out
}

func TestAnAppGetsTheNamesOfMissingSecretsAndNoReference(t *testing.T) {
	p := newPairedPair(t)
	p.mustApprove(1, p.next)
	// Nobody ran vakhter secrets load, so the secrets of the owner are missing.
	got := p.phone.state(p.hzURL, p.hzKey.Public(), approve.CompareNo)
	status := result[Status](t, p.hz.open(p.hz.owner, "status", nil))
	if len(got.NotLoaded) == 0 || len(got.NotLoaded) != len(status.NotLoaded) || got.State.NotLoaded != len(got.NotLoaded) {
		t.Fatalf("status has %q, and the app gets %+v", status.NotLoaded, got)
	}
	for i, n := range got.NotLoaded {
		if !strings.HasPrefix(status.NotLoaded[i], n.Secret+" (") || n.Source == "" {
			t.Errorf("%+v, want the secret of %q", n, status.NotLoaded[i])
		}
	}
	if b, _ := json.Marshal(got); strings.Contains(string(b), "op://") {
		t.Errorf("the app gets a reference: %s", b)
	}
	if got.State.Name != "hetzner-workbench" || got.State.Policy != 1 || got.State.Roster != 2 {
		t.Errorf("%+v", got.State)
	}
	if ans, _ := p.phone.call(p.hzURL, p.hzKey.Public(), approve.AppState, approve.StateRequest{Compare: "always"}); ans.Error == "" {
		t.Error("an unknown compare worked")
	}
}

// While the secrets differ, each compare is a wrong code on the source, and
// enough of them warn the owner of an attack.
func TestAnAppComparesSecretsOnlyWhenTheOwnerAsks(t *testing.T) {
	p, pass := clockPair(t)
	p.phone.late = new(atomic.Int64)
	codes := func() int {
		return compareLines(t, p.mac, "holds the same values") + compareLines(t, p.mac, "holds other values")
	}
	ask := func(compare string, more int, want *bool) {
		t.Helper()
		before := codes()
		s := p.phone.state(p.hzURL, p.hzKey.Public(), compare).State
		if (s.SecretsSame == nil) != (want == nil) || want != nil && *s.SecretsSame != *want {
			t.Errorf("compare %q: %+v", compare, s)
		}
		if n := codes() - before; n != more {
			t.Errorf("compare %q sent %d codes, want %d", compare, n, more)
		}
	}
	yes, no := true, false
	ask(approve.CompareNo, 0, nil)
	ask(approve.CompareRecent, 1, &yes)
	p.loadOnMac("rotated-token")
	ask(approve.CompareRecent, 0, &yes) // of the last minute
	ask(approve.CompareNow, 1, &no)
	ask(approve.CompareRecent, 0, &no)
	ask(approve.CompareNo, 0, nil)
	p.phone.late.Add(int64(compareKept))
	pass(compareKept)
	ask(approve.CompareRecent, 1, &no)

	// Three apps open their lists together.
	p.phone.late.Add(int64(compareKept))
	pass(compareKept)
	before := codes()
	var all sync.WaitGroup
	for range 3 {
		all.Go(func() { p.phone.state(p.hzURL, p.hzKey.Public(), approve.CompareRecent) })
	}
	all.Wait()
	if n := codes() - before; n != 1 {
		t.Errorf("three apps together sent %d codes, want 1", n)
	}

	// A load here makes the kept answer old at once.
	p.sync()
	p.approve(p.waiting("Send "))
	p.holds("rotated-token")
	ask(approve.CompareRecent, 1, &yes)
}

func TestAnAppGetsTheStateWhileTheGatewayReadsSecrets(t *testing.T) {
	p := newSyncPair(t)
	p.hz.srv.mu.Lock()
	defer p.hz.srv.mu.Unlock()
	start := time.Now()
	if s := p.phone.state(p.hzURL, p.hzKey.Public(), approve.CompareNow).State; s.SecretsSame != nil || time.Since(start) > 2*compareWait {
		t.Errorf("%+v after %s", s, time.Since(start))
	}
}

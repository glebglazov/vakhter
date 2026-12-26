package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/apns"
	"github.com/glebglazov/vakhter/internal/control"
)

func TestNoticesKeyReadsTheKeyFromStdinAndDoesNotPrintIt(t *testing.T) {
	g := startFakeGateway(t, func(control.Request) []control.Reply {
		return []control.Reply{result(control.AppleStatus{KeyID: "KEY0000001"})}
	})
	var out strings.Builder
	c := &cli{out: &out, errOut: &out, in: strings.NewReader("the text of the p8 file")}
	if err := run(t.Context(), []string{"notices", "key", "--team", "TEAM000001", "--key-id", "KEY0000001", "--socket", g.socket}, c); err != nil {
		t.Fatal(err)
	}
	var sent apns.Key
	json.Unmarshal(g.got[0].Args, &sent)
	if g.got[0].Op != "notices.key" || sent.Team != "TEAM000001" || sent.ID != "KEY0000001" || sent.PEM != "the text of the p8 file" {
		t.Errorf("sent %s %+v", g.got[0].Op, sent)
	}
	if !strings.Contains(out.String(), "stored the Apple push key KEY0000001") || strings.Contains(out.String(), "p8 file") {
		t.Errorf("%s", out.String())
	}
	if err := run(t.Context(), []string{"notices", "key", "--team", "TEAM000001", "--socket", g.socket}, c); err == nil {
		t.Error("no key ID, and no error")
	}
}

func TestDoctorChecksTheNoticesThroughApple(t *testing.T) {
	mark := func(v verdict) string { return map[verdict]string{pass: "pass", fail: "fail", warn: "warn"}[v] }
	check := func(st control.Status) (out []string) {
		for _, f := range (&doctor{status: st}).checkNoticeHub() {
			out = append(out, mark(f.verdict)+" "+f.name+": "+f.detail)
		}
		return out
	}
	apps := &control.AppleStatus{KeyID: "KEY0000001", Apps: []string{"iPhone"}}
	if got := check(control.Status{NoticesFor: []string{"laptop"}, Apple: apps}); len(got) != 2 || !strings.HasPrefix(got[0], mark(pass)) || got[1] != mark(pass)+" notices through Apple: to iPhone" {
		t.Errorf("a hub with one app: %q", got)
	}
	if got := check(control.Status{NoticesFor: []string{"laptop"}}); len(got) != 1 || !strings.HasPrefix(got[0], mark(fail)) {
		t.Errorf("a hub with nobody: %q", got)
	}
	apps.Last = &control.HubAnswer{Time: time.Now(), Error: "Apple answered 403 InvalidProviderToken"}
	if got := check(control.Status{Apple: apps}); len(got) != 1 || !strings.HasPrefix(got[0], mark(warn)) || !strings.Contains(got[0], "InvalidProviderToken") {
		t.Errorf("a key that Apple refuses: %q", got)
	}
}

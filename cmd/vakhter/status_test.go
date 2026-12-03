package main

import (
	"strings"
	"testing"

	"github.com/glebglazov/vakhter/internal/control"
)

func TestStatusSaysHowManyDevicesGetNotices(t *testing.T) {
	for _, tc := range []struct {
		page    bool
		notices int
		want    string
	}{
		{true, 2, "devices with notices: 2\n"},
		{true, 0, "devices with notices: 0\n"},
		{false, 0, ""},
	} {
		g := startFakeGateway(t, func(control.Request) []control.Reply {
			return []control.Reply{result(control.Status{ApprovePage: tc.page, Notices: tc.notices})}
		})
		var out, errOut strings.Builder
		c := &cli{out: &out, errOut: &errOut}
		if err := run(t.Context(), []string{"status", "--socket", g.socket}, c); err != nil {
			t.Fatal(err)
		}
		if has := strings.Contains(out.String(), "devices with notices"); has != (tc.want != "") || !strings.Contains(out.String(), tc.want) {
			t.Errorf("page %v, notices %d:\n%s", tc.page, tc.notices, out.String())
		}
	}
}

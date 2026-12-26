package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/control"
)

func TestPairShowsTheCodeAndSendsTheDigits(t *testing.T) {
	const secret = "GAYTEMZUGU3DOOBZMFRGGZDFMY"
	g := startFakeGateway(t, func(r control.Request) []control.Reply {
		if r.Op == "pair.start" {
			return []control.Reply{
				{Challenge: &control.Challenge{Expires: time.Now().Add(time.Minute), Invite: &control.InviteText{Code: "VAKHTER-GATEWAY/1 laptop:7843 key " + secret, Host: "laptop:7843", Secret: secret}}},
				result(control.PairOffer{Expires: time.Now().Add(time.Minute)}),
			}
		}
		return []control.Reply{result(control.RosterStatus{Version: 1, Hash: "abc", Listed: true, Approvers: []control.ApproverStatus{{Name: "iPhone"}}, Gateways: []string{"laptop"}})}
	})
	var out, errOut strings.Builder
	c := &cli{out: &out, errOut: &errOut, in: strings.NewReader("012 345\n")}
	if err := run(t.Context(), []string{"pair", "--replace", "--socket", g.socket}, c); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"█", "laptop:7843", "GAYT-EMZU-GU3D-OOBZ-MFRG-GZDF-MY", "Type the 6 digits"} {
		if !strings.Contains(errOut.String(), want) {
			t.Errorf("no %q in:\n%s", want, errOut.String())
		}
	}
	if want := "paired. roster: version 1 (abc), approvers: iPhone, gateways: laptop\n"; out.String() != want {
		t.Errorf("got %q, want %q", out.String(), want)
	}
	var start control.PairArgs
	var confirm control.PairConfirmArgs
	json.Unmarshal(g.got[0].Args, &start)
	json.Unmarshal(g.got[1].Args, &confirm)
	if !start.Replace || confirm.Digits != "012345" {
		t.Errorf("sent %+v and %+v", start, confirm)
	}
}

func TestDoctorWarnsBeforeAnAppStops(t *testing.T) {
	d := &doctor{status: control.Status{Roster: &control.RosterStatus{Version: 1, Listed: true, Approvers: []control.ApproverStatus{
		{Name: "iPhone", Ends: time.Now().Add(20 * 24 * time.Hour)},
		{Name: "iPad", Ends: time.Now().Add(200 * 24 * time.Hour)},
		{Name: "old iPad"},
	}}}}
	got := d.checkRoster()
	if len(got) != 2 || got[1].verdict != warn || !strings.Contains(got[1].detail, "iPhone") {
		t.Errorf("%+v", got)
	}
}

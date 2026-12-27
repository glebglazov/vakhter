package main

import (
	"strings"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/control"
)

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

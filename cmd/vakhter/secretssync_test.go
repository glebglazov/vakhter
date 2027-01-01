package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/glebglazov/vakhter/internal/control"
)

func syncGateway(t *testing.T, res control.SyncResult) *fakeGateway {
	return startFakeGateway(t, func(control.Request) []control.Reply { return []control.Reply{result(res)} })
}

func fakeRefuseAgent(t *testing.T, err error) {
	t.Helper()
	old := refuseAgent
	refuseAgent = func() error { return err }
	t.Cleanup(func() { refuseAgent = old })
}

func TestSecretsSyncNamesEachGatewayThatWaitsAndEachThatFailed(t *testing.T) {
	fakeRefuseAgent(t, nil)
	g := syncGateway(t, control.SyncResult{Waiting: []string{"server"}, Failed: []string{"laptop: it does not answer"}})
	out, errOut, err := runCLI(g, "secrets", "sync")
	if err == nil || !strings.Contains(out, "✓ server: approve the send") || !strings.Contains(errOut, "not sent: laptop: it does not answer") {
		t.Errorf("%v\n%s\n%s", err, out, errOut)
	}
}

func TestSecretsSyncOnALeadAsksForOneApproval(t *testing.T) {
	fakeRefuseAgent(t, nil)
	g := syncGateway(t, control.SyncResult{Lead: true, Waiting: []string{"mac", "server"}})
	out, _, err := runCLI(g, "secrets", "sync")
	if err != nil || strings.Count(out, "approve") != 1 || !strings.Contains(out, "one request in the vakhter app, for mac, server") {
		t.Errorf("%v\n%s", err, out)
	}
}

func TestAnAgentCannotRunSecretsSync(t *testing.T) {
	fakeRefuseAgent(t, errors.New("pid 7 is an agent process"))
	g := syncGateway(t, control.SyncResult{})
	if _, _, err := runCLI(g, "secrets", "sync"); err == nil || !strings.Contains(err.Error(), "not an agent") {
		t.Errorf("%v", err)
	}
	if len(g.asked("secrets.sync")) != 0 {
		t.Error("the gateway got the request of an agent")
	}
}

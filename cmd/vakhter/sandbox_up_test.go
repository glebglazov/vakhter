package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/approve"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/sharedpolicy"
)

// Each gateway of this test is a real daemon. One command on a lead gateway and
// one touch change the policy of all three, and give each its new secret.
func TestUpInTheSandboxDoesItAllWithOneTouch(t *testing.T) {
	b := startSandbox(t, "--leads")
	at := map[string]sandboxPhone{}
	for _, name := range []string{"one", "two", "three"} {
		at[name] = b.pair(name)
	}
	at["one"].call(approve.AppApprove, b.versions[len(b.versions)-1])
	waitFor(t, "each gateway has the roster", func() bool { return !strings.Contains(b.run("one", "status"), "old roster") })

	// up approves the batch that the command on name makes, and gives its words.
	up := func(name string) (string, approve.BatchOffer) {
		t.Helper()
		var out syncBuf
		cmd := b.command(name, "up")
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		var batch approve.BatchOffer
		waitFor(t, "a batch on "+name, func() bool {
			for _, r := range b.requests(at[name]) {
				if r.Batch == nil {
					continue
				}
				batch = *r.Batch
				a := approve.BatchApproval{Nonce: r.Nonce}
				if p := batch.Policy; p != nil {
					a.Parts = append(a.Parts, approve.Approval{Signed: b.phone.approve.Sign(approval.KindPolicy, sharedpolicy.Body{Version: 1, Files: policy.HashFiles(p.Files)})})
				}
				if batch.Send != nil {
					a.Parts = append(a.Parts, approve.Approval{Signed: b.phone.approve.Sign(approval.KindSend, *batch.Send)})
				}
				if batch.Load != "" {
					a.Parts = append(a.Parts, approve.Approval{Signed: b.phone.approve.Sign(approval.KindRequest, approval.Request{Gateway: at[name].key, Nonce: r.Nonce, Text: batch.Load})})
				}
				at[name].call(approve.AppApproveBatch, a)
				return true
			}
			return false
		})
		if err := cmd.Wait(); err != nil {
			t.Fatalf("up on %s: %v\n%s", name, err, out.String())
		}
		t.Logf("vakhter up on %s:\n%s", name, out.String())
		return out.String(), batch
	}
	ready := func(name string) func() bool {
		return func() bool {
			s := b.run(name, "status")
			return strings.Contains(s, "policy version: 1 ") && !strings.Contains(s, "not loaded")
		}
	}

	var now []string // the policy file of one
	err := filepath.WalkDir(filepath.Join(b.dir, "gateways", "one"), func(p string, _ os.DirEntry, err error) error {
		if strings.HasSuffix(p, "policy.d/policy.yaml") {
			now = append(now, p)
		}
		return err
	})
	if err != nil || len(now) != 1 {
		t.Fatalf("the policy of one: %v %v", now, err)
	}
	old, err := os.ReadFile(now[0])
	if err != nil {
		t.Fatal(err)
	}
	next := strings.Replace(string(old), "      token: {", "      extra: {source: mine, reference: op://Sandbox/extra/token, gateways: [one, two, three]}\n      token: {", 1)
	next = strings.ReplaceAll(next, "{demo/token: command}", "{demo/token: command, demo/extra: command}")
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "policy.yaml"), []byte(next), 0o600); err != nil {
		t.Fatal(err)
	}
	b.run("one", "policy", "stage", dir)

	out, batch := up("one")
	if batch.Policy == nil || batch.Send == nil || len(batch.Send.To) != 2 || batch.Load != "" || batch.Release != nil {
		t.Fatalf("the batch is %+v", batch)
	}
	if code := batch.Code(); !strings.Contains(out, "Code: "+code[:4]+" "+code[4:8]) {
		t.Errorf("no code %s in:\n%s", code, out)
	}
	for _, name := range []string{"one", "two", "three"} {
		waitFor(t, name+" has all of it", ready(name))
	}
	// The sandbox has a short certificate and a program of no commit, and up says
	// so. Each gateway must have nothing else.
	out = b.run("one", "up")
	if strings.Contains(out, "nothing waits") || strings.Count(out, "the rest is up to date (policy version 1, no gateway CA waits, secrets in sync") != 3 {
		t.Errorf("the second run:\n%s", out)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, ": ") && strings.Count(line, ";") != 2 || strings.Contains(line, "request") {
			t.Errorf("something else waits: %s", line)
		}
	}

	// A server that restarted has no secret any more.
	b.run("three", "off")
	b.run("three", "on")
	if _, batch := up("one"); batch.Policy != nil || batch.Load != "" || len(batch.Send.To) != 1 {
		t.Errorf("after a restart the batch is %+v", batch)
	}
	waitFor(t, "three has its secrets again", ready("three"))
}

package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base32"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/apns"
	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/approval/approvaltest"
	"github.com/glebglazov/vakhter/internal/approve"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/roster"
	"github.com/glebglazov/vakhter/internal/sharedpolicy"
)

// TestTheSandboxPairsAndApproves runs the sandbox as `make sandbox` does,
// with a phone of this test in place of the app: pair, call, approve, stop.
func TestTheSandboxPairsAndApproves(t *testing.T) {
	box := startSandbox(t)
	out, dir, phone := box.out, box.dir, box.phone
	command := func(stdin io.Reader, stderr io.Writer, extra string, args ...string) *exec.Cmd {
		cmd := box.command("one", args...)
		cmd.Env, cmd.Stdin, cmd.Stderr = append(cmd.Env, extra), stdin, stderr
		return cmd
	}
	if out, err := command(nil, nil, "", "reset").CombinedOutput(); err == nil {
		t.Errorf("reset without sudo: %s", out)
	}
	for _, args := range [][]string{{"sudo", "setup"}, {"doctor"}} {
		if err := command(nil, nil, "", args...).Run(); err == nil {
			t.Errorf("the sandbox ran %q on this computer", args)
		}
	}

	// Pair both: two sends the notices of one.
	atOne := box.pair("one")
	atTwo := box.pair("two")
	versions := box.versions
	newest := versions[len(versions)-1]
	atOne.call(approve.AppApprove, newest)

	// Two real daemons tell each other what they run.
	status, err := command(nil, nil, "", "status").Output()
	_, gateways, _ := strings.Cut(string(status), "gateways:\n")
	t.Logf("gateways:\n%s", gateways)
	if err != nil || !regexp.MustCompile(`^  one +\S.*\n  two +\S`).MatchString(gateways) || strings.Contains(gateways, "unknown:") || strings.Contains(gateways, "too old") {
		t.Errorf("status: %v\n%s", err, status)
	}

	if got := string(atTwo.call(approve.AppPush, apns.Address{Token: strings.Repeat("ab", 32), App: "dev.vakhter.sandbox"})); got != "" && got != "null" {
		t.Fatalf("the push address: %s", got)
	}

	// A call waits for the phone, and then has the secret.
	var answer, callErr syncBuf
	call := command(nil, &callErr, "DEMO=vakhter://demo", "run", "--", "sh", "-c", `curl -sS -H "Authorization: Bearer $DEMO" https://api.sandbox.test/hello`)
	call.Stdout = &answer
	if err := call.Start(); err != nil {
		t.Fatal(err)
	}
	var waits approve.PullAnswer
	waitFor(t, "the request", func() bool {
		if err := json.Unmarshal(atOne.call(approve.AppPull, approve.PullRequest{Roster: newest.Hash()}), &waits); err != nil {
			t.Fatal(err)
		}
		return len(waits.Requests) == 1
	})
	waitFor(t, "a notice", func() bool { return strings.Contains(out.String(), `"body":"A request waits for you."`) })
	r := waits.Requests[0]
	atOne.call(approve.AppApprove, phone.approve.Sign(approval.KindRequest, approval.Request{Gateway: atOne.key, Nonce: r.Nonce, Text: r.Text}))
	if err := call.Wait(); err != nil || !strings.Contains(answer.String(), `"secret_arrived":true`) {
		t.Fatalf("the call: %v\n%s%s", err, answer.String(), callErr.String())
	}

	var past approve.HistoryAnswer
	if err := json.Unmarshal(atOne.call(approve.AppHistory, struct{}{}), &past); err != nil || len(past.Past) < 2 || past.Past[0].Outcome != approve.PastApproved || past.Past[0].ID != r.Nonce {
		t.Errorf("the history: %v %+v", err, past)
	}
	// The mark of the sandbox is command, and the command ended.
	if got := string(atOne.call(approve.AppOpen, struct{}{})); got != `{"open":[]}` {
		t.Errorf("open accesses: %s", got)
	}

	if err := box.stop(); err != nil {
		t.Errorf("stop: %v\n%s", err, out.String())
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("%s is still there: %v", dir, err)
	}
}

// sandboxBox is a sandbox that runs, with a phone of this test in place of the
// app.
type sandboxBox struct {
	t        *testing.T
	proc     *exec.Cmd
	stopped  bool
	out      *syncBuf
	dir      string
	phone    sandboxPhone
	now      roster.Roster
	versions []approval.Signed
}

func startSandbox(t *testing.T, args ...string) *sandboxBox {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "vakhter-sandbox")
	if out, err := exec.Command("go", "build", "-tags", "sandbox", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	b := &sandboxBox{t: t, proc: exec.Command(bin, append([]string{"sandbox"}, args...)...), out: &syncBuf{}}
	b.proc.Stdout, b.proc.Stderr = b.out, b.out
	if err := b.proc.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.stop() })
	waitFor(t, "the sandbox is ready", func() bool { return strings.Contains(b.out.String(), "The sandbox is ready.") })
	b.dir = regexp.MustCompile(`/tmp/vks\d+`).FindString(b.out.String())
	roots := x509.NewCertPool()
	pem, _ := os.ReadFile(filepath.Join(b.dir, "ca.pem"))
	roots.AppendCertsFromPEM(pem)
	b.phone = sandboxPhone{
		t: t, approve: approvaltest.NewKey(t), read: approvaltest.NewKey(t),
		client: &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}},
	}
	b.now = roster.Roster{
		Version:   1,
		Approvers: []roster.Approver{{Name: "iphone", Kind: roster.Phone, Approve: b.phone.approve.Public(), Read: b.phone.read.Public()}},
	}
	return b
}

// stop lets the sandbox delete its folder.
func (b *sandboxBox) stop() error {
	if b.stopped {
		return nil
	}
	b.stopped = true
	b.proc.Process.Signal(os.Interrupt)
	return b.proc.Wait()
}

// command has the shell of an owner with an installed vakhter: none of it is
// used.
func (b *sandboxBox) command(name string, args ...string) *exec.Cmd {
	cmd := exec.Command(filepath.Join(b.dir, name), args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=/nowhere", "VAKHTER_TOKEN=vkt_real", "VAKHTER_SOCKET=/nowhere/s", "HTTPS_PROXY=http://127.0.0.1:1"}
	return cmd
}

func (b *sandboxBox) run(name string, args ...string) string {
	b.t.Helper()
	out, err := b.command(name, args...).CombinedOutput()
	if err != nil {
		b.t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return string(out)
}

func (b *sandboxBox) pair(name string) sandboxPhone {
	t := b.t
	t.Helper()
	status, err := b.command(name, "status").Output()
	if err != nil {
		t.Fatalf("status of %s: %v", name, err)
	}
	key, err := gatewaykey.ParsePublic(regexp.MustCompile(`gateway key: (\S+)`).FindStringSubmatch(string(status))[1])
	if err != nil {
		t.Fatal(err)
	}
	var shown syncBuf
	digits, typed := io.Pipe()
	defer typed.Close()
	cmd := b.command(name, "sudo", "reset", "--with", "app")
	cmd.Stdin, cmd.Stderr = digits, &shown
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "a code", func() bool { return strings.Contains(shown.String(), "Waiting for the app") })
	m := regexp.MustCompile(`computer +(\S+)\n +code +(\S+)`).FindStringSubmatch(shown.String())
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ReplaceAll(m[2], "-", ""))
	if err != nil {
		t.Fatal(err)
	}
	if len(b.versions) > 0 {
		b.now.Version, b.now.Prev = b.now.Version+1, []approval.Hash{b.versions[len(b.versions)-1].Hash()}
	}
	b.now.Gateways = append(b.now.Gateways, roster.Gateway{Name: name, Key: key})
	newest := b.phone.approve.Sign(approval.KindRoster, b.now)
	b.versions = append(b.versions, newest)
	at := b.phone
	at.url, at.key = "https://"+m[1], key
	invite := approval.Invite{Host: m[1], Key: key, Secret: [16]byte(secret)}
	at.post("/app/pair", approval.Welcome{Roster: b.versions, Check: invite.WelcomeCheck(b.versions)})
	fmt.Fprintln(typed, newest.Hash().Digits())
	typed.Close() // Wait waits for the end of the input
	if err := cmd.Wait(); err != nil {
		t.Fatalf("pair %s: %v\n%s", name, err, shown.String())
	}
	return at
}

func (b *sandboxBox) requests(at sandboxPhone) []approve.AppRequest {
	b.t.Helper()
	var waits approve.PullAnswer
	if err := json.Unmarshal(at.call(approve.AppPull, approve.PullRequest{Roster: b.versions[len(b.versions)-1].Hash()}), &waits); err != nil {
		b.t.Fatal(err)
	}
	return waits.Requests
}

// Each gateway of this test is a real daemon. A lead gateway goes off, the
// server restarts, and the other lead gateway sends the secret after one
// approval. Then one sync reaches a gateway that was off.
func TestEitherLeadGatewayOfTheSandboxSendsTheSecret(t *testing.T) {
	b := startSandbox(t, "--leads")
	at := map[string]sandboxPhone{}
	for _, name := range []string{"one", "two", "three"} {
		at[name] = b.pair(name)
	}
	at["one"].call(approve.AppApprove, b.versions[len(b.versions)-1])
	waitFor(t, "each gateway has the roster", func() bool {
		return strings.Count(b.run("one", "status"), "policy version") > 0 && !strings.Contains(b.run("one", "status"), "old roster")
	})
	load := func(name string, flags ...string) {
		t.Helper()
		cmd := b.command(name, append([]string{"secrets", "load"}, flags...)...)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		approved := false
		waitFor(t, "the load on "+name, func() bool {
			for _, r := range b.requests(at[name]) {
				if r.Send == nil {
					at[name].call(approve.AppApprove, b.phone.approve.Sign(approval.KindRequest, approval.Request{Gateway: at[name].key, Nonce: r.Nonce, Text: r.Text}))
					approved = true
				}
			}
			return approved
		})
		if err := cmd.Wait(); err != nil {
			t.Fatalf("load on %s: %v", name, err)
		}
	}
	// send approves the one send that waits on the lead.
	send := func(name string) {
		t.Helper()
		done := false
		waitFor(t, "a send on "+name, func() bool {
			for _, r := range b.requests(at[name]) {
				if r.Send != nil {
					t.Logf("%s asks:\n%s", name, r.Text)
					at[name].call(approve.AppApprove, approve.Approval{Nonce: r.Nonce, Signed: b.phone.approve.Sign(approval.KindSend, *r.Send)})
					done = true
				}
			}
			return done
		})
	}
	works := func() bool {
		cmd := b.command("three", "run", "--", "true")
		return cmd.Run() == nil && !strings.Contains(b.run("three", "status"), "not loaded")
	}
	load("one")
	load("two")

	for _, off := range []string{"one", "two"} {
		on := map[string]string{"one": "two", "two": "one"}[off]
		b.run(off, "off")
		b.run("three", "off")
		b.run("three", "on")
		send(on)
		waitFor(t, "three has its secret from "+on, works)
		b.run(off, "on")
		load(off)
	}

	load("one", "--refresh") // two loaded last, and would keep its newer value
	b.run("three", "off")
	t.Logf("secrets sync:\n%s", b.run("one", "secrets", "sync"))
	send("one")
	waitFor(t, "two took the secret again", func() bool { return strings.Contains(b.run("two", "audit"), "received 1 secrets from one") })
	b.run("three", "on")
	waitFor(t, "three has its secret with no second approval", works)
	t.Logf("status of one:\n%s", b.run("one", "status"))
	if log := b.run("one", "audit"); !strings.Contains(log, "sent 1 secret: mine 1 to three") {
		t.Errorf("the audit log of one:\n%s", log)
	}
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("no sign of: %s", what)
		}
	}
}

// sandboxPhone is a vakhter app that is not on a phone.
type sandboxPhone struct {
	t             *testing.T
	client        *http.Client
	url           string
	key           gatewaykey.PublicKey
	approve, read approvaltest.Key
}

func (p sandboxPhone) post(route string, v any) []byte {
	p.t.Helper()
	b, _ := json.Marshal(v)
	res, err := p.client.Post(p.url+route, "application/json", bytes.NewReader(b))
	if err != nil {
		p.t.Fatal(err)
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK {
		p.t.Fatalf("%s: %d %s", route, res.StatusCode, out)
	}
	return out
}

func (p sandboxPhone) call(route string, body any) json.RawMessage {
	p.t.Helper()
	b, _ := json.Marshal(body)
	now := time.Now()
	out := p.post(route, p.read.Call(approval.Call{Gateway: p.key, Route: route, Time: now.Unix(), Nonce: fmt.Sprint(now.UnixNano()), Body: b}))
	var s gatewaykey.Signed
	var ans approval.Answer
	if err := json.Unmarshal(out, &s); err != nil {
		p.t.Fatal(err)
	}
	payload, err := s.Open(p.key)
	if err != nil || json.Unmarshal(payload, &ans) != nil || ans.Error != "" {
		p.t.Fatalf("%s: %v %s", route, err, payload)
	}
	return ans.Body
}

// Each gateway of this test is a real daemon. one stages a policy and goes off,
// and the owner approves it on two.
func TestAPolicyStagedInTheSandboxIsApprovedOnAnotherGateway(t *testing.T) {
	b := startSandbox(t, "--leads")
	at := map[string]sandboxPhone{}
	for _, name := range []string{"one", "two", "three"} {
		at[name] = b.pair(name)
	}
	at["one"].call(approve.AppApprove, b.versions[len(b.versions)-1])
	waitFor(t, "each gateway has the roster", func() bool { return !strings.Contains(b.run("one", "status"), "old roster") })

	doc, err := os.ReadFile(filepath.Join(b.dir, "gateways", "one", layout.State, "policy.d", "policy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var signed []approval.Signed
	stage := func(name, ttl string) string {
		t.Helper()
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "policy.yaml"), bytes.Replace(doc, []byte("session_ttl: 1h"), []byte("session_ttl: "+ttl), 1), 0o600); err != nil {
			t.Fatal(err)
		}
		return b.run(name, "policy", "stage", dir)
	}
	approveOn := func(name string) {
		t.Helper()
		var out syncBuf
		cmd := b.command(name, "policy", "approve")
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		done := false
		waitFor(t, "the request on "+name, func() bool {
			for _, r := range b.requests(at[name]) {
				if r.Policy == nil {
					continue
				}
				body := sharedpolicy.Body{Version: uint64(len(signed)) + 1, Files: policy.HashFiles(r.Policy.Files)}
				for _, s := range signed {
					body.Prev = append(body.Prev, s.Hash())
				}
				signed = append(signed, b.phone.approve.Sign(approval.KindPolicy, body))
				at[name].call(approve.AppApprove, approve.Approval{Nonce: r.Nonce, Signed: signed[len(signed)-1]})
				done = true
			}
			return done
		})
		cmd.Wait() // an error: the sandbox has no 1Password, so the secret does not load
		if !strings.Contains(out.String(), fmt.Sprintf("policy version %d is signed", len(signed))) {
			t.Fatalf("approve on %s:\n%s", name, out.String())
		}
	}
	runs := func(name, version string) func() bool {
		return func() bool {
			s := b.run(name, "status")
			return strings.Contains(s, "policy version: "+version+" ") && !strings.Contains(s, "waiting for approval")
		}
	}
	stage("one", "2h")
	approveOn("one")
	for _, name := range []string{"one", "two", "three"} {
		waitFor(t, name+" runs version 1", runs(name, "1"))
	}

	t.Logf("one stages:\n%s", stage("one", "3h"))
	for _, name := range []string{"two", "three"} {
		waitFor(t, "the change waits on "+name, func() bool {
			s := b.run(name, "policy", "show")
			return strings.Contains(s, "waiting for approval, staged on one:") && strings.Contains(s, "+    session_ttl: 3h")
		})
	}
	t.Logf("status of two:\n%s", b.run("two", "status"))
	b.run("one", "off")
	approveOn("two")
	waitFor(t, "three runs version 2", runs("three", "2"))
	b.run("one", "on")
	waitFor(t, "one runs version 2, and nothing waits", runs("one", "2"))
}

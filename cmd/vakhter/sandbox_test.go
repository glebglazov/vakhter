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
	"github.com/glebglazov/vakhter/internal/roster"
)

// TestTheSandboxPairsAndApproves runs the sandbox as `make sandbox` does,
// with a phone of this test in place of the app: pair, call, approve, stop.
func TestTheSandboxPairsAndApproves(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "vakhter-sandbox")
	if out, err := exec.Command("go", "build", "-tags", "sandbox", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var out syncBuf
	sandbox := exec.Command(bin, "sandbox")
	sandbox.Stdout, sandbox.Stderr = &out, &out
	if err := sandbox.Start(); err != nil {
		t.Fatal(err)
	}
	stopped := false
	defer func() {
		if !stopped {
			sandbox.Process.Signal(os.Interrupt) // so that it deletes its folder
			sandbox.Wait()
		}
	}()
	waitFor(t, "the sandbox is ready", func() bool { return strings.Contains(out.String(), "The sandbox is ready.") })
	dir := regexp.MustCompile(`/tmp/vks\d+`).FindString(out.String())
	one := filepath.Join(dir, "one")

	// The shell of an owner with an installed vakhter: none of it is used.
	env := []string{"PATH=/usr/bin:/bin", "HOME=/nowhere", "VAKHTER_TOKEN=vkt_real", "VAKHTER_SOCKET=/nowhere/s", "HTTPS_PROXY=http://127.0.0.1:1"}
	command := func(stdin io.Reader, stderr io.Writer, extra string, args ...string) *exec.Cmd {
		cmd := exec.Command(one, args...)
		cmd.Env, cmd.Stdin, cmd.Stderr = append(env, extra), stdin, stderr
		return cmd
	}
	if out, err := command(nil, nil, "", "reset").CombinedOutput(); err == nil {
		t.Errorf("reset without sudo: %s", out)
	}
	for _, args := range [][]string{{"sudo", "setup"}, {"doctor"}, {"secrets", "load"}} {
		if err := command(nil, nil, "", args...).Run(); err == nil {
			t.Errorf("the sandbox ran %q on this computer", args)
		}
	}

	// Pair both: two sends the notices of one.
	roots := x509.NewCertPool()
	pem, _ := os.ReadFile(filepath.Join(dir, "ca.pem"))
	roots.AppendCertsFromPEM(pem)
	phone := sandboxPhone{
		t: t, approve: approvaltest.NewKey(t), read: approvaltest.NewKey(t),
		client: &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}},
	}
	now := roster.Roster{
		Version:   1,
		Approvers: []roster.Approver{{Name: "iphone", Kind: roster.Phone, Approve: phone.approve.Public(), Read: phone.read.Public()}},
	}
	var versions []approval.Signed
	pair := func(name string) sandboxPhone {
		t.Helper()
		command := func(args ...string) *exec.Cmd {
			cmd := exec.Command(filepath.Join(dir, name), args...)
			cmd.Env = env
			return cmd
		}
		status, err := command("status").Output()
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
		cmd := command("sudo", "reset", "--with", "app")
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
		if len(versions) > 0 {
			now.Version, now.Prev = now.Version+1, []approval.Hash{versions[len(versions)-1].Hash()}
		}
		now.Gateways = append(now.Gateways, roster.Gateway{Name: name, Key: key})
		newest := phone.approve.Sign(approval.KindRoster, now)
		versions = append(versions, newest)
		at := phone
		at.url, at.key = "https://"+m[1], key
		invite := approval.Invite{Host: m[1], Key: key, Secret: [16]byte(secret)}
		at.post("/app/pair", approval.Welcome{Roster: versions, Check: invite.WelcomeCheck(versions)})
		fmt.Fprintln(typed, newest.Hash().Digits())
		typed.Close() // Wait waits for the end of the input
		if err := cmd.Wait(); err != nil {
			t.Fatalf("pair %s: %v\n%s", name, err, shown.String())
		}
		return at
	}
	atOne := pair("one")
	atTwo := pair("two")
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

	sandbox.Process.Signal(os.Interrupt)
	stopped = true
	if err := sandbox.Wait(); err != nil {
		t.Errorf("stop: %v\n%s", err, out.String())
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("%s is still there: %v", dir, err)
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

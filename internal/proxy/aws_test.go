package proxy

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/policy"
)

const (
	stsAccessKeyID = "ASIAFAKESTSKEYID001"
	stsSecretKey   = "stsSecretAccessKey/0123456789abcdefghijkl"
	stsSessionTok  = "stsSessionToken+0123456789abcdefghijklmnopqrstuvwxyz"
)

// fakeSTS is the STS double behind the gateway's upstream transport.
type fakeSTS struct {
	mu       sync.Mutex
	requests []*http.Request
	fail     string // an error code to answer with, or empty
	expires  func() time.Time
}

func (f *fakeSTS) handle(w http.ResponseWriter, r *http.Request, _ *upstreamSeen) {
	r.ParseForm()
	f.mu.Lock()
	f.requests = append(f.requests, r)
	f.mu.Unlock()
	if f.fail != "" {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprintf(w, `<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><Error><Type>Sender</Type><Code>%s</Code><Message>User is not authorized, key %s</Message></Error></ErrorResponse>`, f.fail, "SHOULD-NOT-BE-ECHOED")
		return
	}
	action := r.PostForm.Get("Action") // each call answers in its own element
	fmt.Fprintf(w, `<%[1]sResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><%[1]sResult><Credentials>
<AccessKeyId>%[2]s</AccessKeyId><SecretAccessKey>%[3]s</SecretAccessKey><SessionToken>%[4]s</SessionToken><Expiration>%[5]s</Expiration>
</Credentials></%[1]sResult></%[1]sResponse>`, action, stsAccessKeyID, stsSecretKey, stsSessionTok, f.expires().UTC().Format("2006-01-02T15:04:05.000Z"))
}

func (f *fakeSTS) seen() []*http.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*http.Request(nil), f.requests...)
}

func newAWSRig(t *testing.T) (*rig, *fakeSTS) {
	t.Helper()
	sts := &fakeSTS{expires: func() time.Time { return time.Now().Add(time.Hour) }}
	return newRig(t, sts.handle), sts
}

func (r *rig) credentials(t *testing.T, path, authorization string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", r.gateway.URL+path, nil)
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func TestCredentialsAnswerWithSTSKeysAndKeepThemForTheNextCall(t *testing.T) {
	r, sts := newAWSRig(t)
	resp, body := r.credentials(t, "/credentials/aws/tds", "Bearer "+r.token)
	if resp.StatusCode != 200 || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %v %q", resp.StatusCode, resp.Header, body)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatal(err)
	}
	exp, err := time.Parse(time.RFC3339, fmt.Sprint(got["Expiration"]))
	if err != nil || time.Until(exp) < 59*time.Minute ||
		got["Version"] != float64(1) || got["AccessKeyId"] != stsAccessKeyID || got["SecretAccessKey"] != stsSecretKey || got["SessionToken"] != stsSessionTok {
		t.Fatalf("answer %v", got)
	}

	reqs := sts.seen()
	if len(reqs) != 1 {
		t.Fatalf("STS saw %d requests", len(reqs))
	}
	q := reqs[0].PostForm
	if reqs[0].Host != "sts.amazonaws.com" || q.Get("Action") != "AssumeRole" || q.Get("Version") != "2011-06-15" ||
		q.Get("RoleArn") != "arn:aws:iam::123456789012:role/agent" || q.Get("DurationSeconds") != "3600" || q.Get("RoleSessionName") != "vakhter-gleb" {
		t.Fatalf("STS request %s %v", reqs[0].Host, q)
	}
	auth := reqs[0].Header.Get("Authorization")
	if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=AKIALONGLIVEDKEYID01/") || !strings.Contains(auth, "/us-east-1/sts/aws4_request") || strings.Contains(auth, awsSecret) {
		t.Fatalf("STS authorization %q", auth)
	}

	if _, again := r.credentials(t, "/credentials/aws/tds", "Bearer "+r.token); again != body {
		t.Fatalf("second answer %q", again)
	}
	if n := len(sts.seen()); n != 1 {
		t.Fatalf("the second call reached STS: %d requests", n)
	}

	entries := readAudit(t, r.auditLog)
	if len(entries) != 2 || entries[0]["outcome"] != "keys" || entries[0]["reason"] != "sts" || entries[1]["reason"] != "cached" ||
		entries[0]["caller"] != "gleb" || entries[0]["tool"] != "aws" || entries[0]["secret"] != "tds" || entries[0]["status"] != float64(200) {
		t.Fatalf("audit %v", entries)
	}
	raw, _ := os.ReadFile(r.auditLog)
	for _, leak := range []string{awsSecret, stsSecretKey, stsSessionTok, stsAccessKeyID, r.token} {
		if strings.Contains(string(raw), leak) {
			t.Fatalf("audit log holds %q", leak)
		}
	}
}

func TestCachedKeysEndFiveMinutesBeforeTheyExpire(t *testing.T) {
	r, sts := newAWSRig(t)
	now := time.Now()
	r.gw.Now = func() time.Time { return now }
	sts.expires = func() time.Time { return now.Add(time.Hour) }
	call := func() { r.credentials(t, "/credentials/aws/tds", "Bearer "+r.token) }

	call()
	now = now.Add(54 * time.Minute)
	call()
	if n := len(sts.seen()); n != 1 {
		t.Fatalf("%d STS requests at 54 minutes", n)
	}
	now = now.Add(2 * time.Minute)
	call()
	if n := len(sts.seen()); n != 2 {
		t.Fatalf("%d STS requests at 56 minutes", n)
	}
}

func TestEachSessionAndCallerAsksSTSForItsOwnKeys(t *testing.T) {
	r, sts := newAWSRig(t)
	for _, session := range []string{"s-1", "s-2"} {
		token, err := r.tokens.Issue("gleb", session, "", time.Hour, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		r.credentials(t, "/credentials/aws/tds", "Bearer "+token)
	}
	reqs := sts.seen()
	if len(reqs) != 2 || reqs[0].PostForm.Get("RoleSessionName") != "vakhter-gleb-s-1" || reqs[1].PostForm.Get("RoleSessionName") != "vakhter-gleb-s-2" {
		t.Fatalf("STS saw %d requests", len(reqs))
	}
}

func TestCredentialsRefuseACallThatHasNoRightToThem(t *testing.T) {
	r, sts := newAWSRig(t)
	for _, c := range []struct {
		name, path, auth string
		status           int
	}{
		{"no grant", "/credentials/aws/tds", "Bearer " + r.issue(t, "coding"), 403},
		{"secret not granted", "/credentials/aws/other", "Bearer " + r.token, 403},
		{"an http tool", "/credentials/github/you", "Bearer " + r.token, 404},
		{"no such tool", "/credentials/nope/tds", "Bearer " + r.token, 404},
		{"no grant, no secret in the path", "/credentials/aws", "Bearer " + r.issue(t, "coding"), 403},
		{"an http tool with no secret, no token", "/credentials/github", "", 404},
		{"unknown token", "/credentials/aws/tds", "Bearer vkt_nope", 401},
		{"no token", "/credentials/aws/tds", "", 401},
		{"not a bearer token", "/credentials/aws/tds", "token " + r.token, 401},
	} {
		t.Run(c.name, func(t *testing.T) {
			resp, body := r.credentials(t, c.path, c.auth)
			if resp.StatusCode != c.status || !strings.HasPrefix(body, "vakhter: ") {
				t.Fatalf("%d %q", resp.StatusCode, body)
			}
		})
	}
	if n := len(sts.seen()); n != 0 {
		t.Fatalf("STS saw %d requests", n)
	}
}

func TestCredentialsWithNoSecretInThePathGiveTheCallersOneGrant(t *testing.T) {
	r, sts := newAWSRig(t)
	resp, body := r.credentials(t, "/credentials/aws", "Bearer "+r.issue(t, "tfagent"))
	var got map[string]any
	if resp.StatusCode != 200 || json.Unmarshal([]byte(body), &got) != nil || got["AccessKeyId"] != stsAccessKeyID {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	if reqs := sts.seen(); len(reqs) != 1 || reqs[0].PostForm.Get("Action") != "GetFederationToken" {
		t.Fatalf("STS saw %d requests", len(reqs))
	}
	if e := readAudit(t, r.auditLog)[0]; e["caller"] != "tfagent" || e["tool"] != "aws" || e["secret"] != "agent" || e["outcome"] != "keys" {
		t.Fatalf("audit %v", e)
	}
}

func TestCredentialsWithNoSecretInThePathAskACallerWithSeveralGrantsToNameOne(t *testing.T) {
	r, sts := newAWSRig(t)
	resp, body := r.credentials(t, "/credentials/aws", "Bearer "+r.token)
	if resp.StatusCode != 403 || body != "vakhter: this caller may use several secrets of tool aws; name one: aws/tds or aws/user\n" {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	if n := len(sts.seen()); n != 0 {
		t.Fatalf("STS saw %d requests", n)
	}
	if e := readAudit(t, r.auditLog)[0]; e["caller"] != "gleb" || e["tool"] != "aws" || e["outcome"] != "refused" || e["reason"] != "pick required" || e["status"] != float64(403) {
		t.Fatalf("audit %v", e)
	}
}

func TestAnSTSRefusalIsA502ThatNamesTheCodeAndIsNotKept(t *testing.T) {
	r, sts := newAWSRig(t)
	sts.fail = "AccessDenied"
	for i := 0; i < 2; i++ {
		resp, body := r.credentials(t, "/credentials/aws/tds", "Bearer "+r.token)
		if resp.StatusCode != 502 || body != "vakhter: STS refused AssumeRole: AccessDenied\n" {
			t.Fatalf("%d %q", resp.StatusCode, body)
		}
	}
	if n := len(sts.seen()); n != 2 {
		t.Fatalf("a refusal was kept: %d STS requests", n)
	}
	e := readAudit(t, r.auditLog)[0]
	if e["outcome"] != "error" || e["status"] != float64(502) || e["reason"] != "sts refused: AccessDenied" {
		t.Fatalf("audit %v", e)
	}
	raw, _ := os.ReadFile(r.auditLog)
	if strings.Contains(string(raw), "SHOULD-NOT-BE-ECHOED") || strings.Contains(string(raw), awsSecret) {
		t.Fatal("audit log holds what STS wrote or the secret")
	}
}

func TestAMarkedAWSGrantAsksTheApproverBeforeSTSOrTheCache(t *testing.T) {
	r, sts := newAWSRig(t)
	ap := &fakeApprover{err: ErrWaiting}
	r.gw.Approver = ap
	token, err := r.tokens.Issue("awsagent", "s-9", "", time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	resp, body := r.credentials(t, "/credentials/aws/agent", "Bearer "+token)
	if resp.StatusCode != 403 || !strings.Contains(body, "aws/agent needs an approval: the request waits on the owner's phone") || len(sts.seen()) != 0 {
		t.Fatalf("%d %q, STS saw %d", resp.StatusCode, body, len(sts.seen()))
	}
	if len(ap.seen) != 1 {
		t.Fatalf("approver saw %+v", ap.seen)
	}
	got := ap.seen[0]
	if got.Caller != "awsagent" || got.Session != "s-9" || got.Secret != (policy.SecretID{Tool: "aws", Name: "agent"}) ||
		got.Method != "GET" || got.Host != "sts.amazonaws.com" || got.Path != "/credentials/aws/agent" || got.TokenID == "" {
		t.Fatalf("approver saw %+v", got)
	}

	ap.err = nil
	if resp, _ := r.credentials(t, "/credentials/aws/agent", "Bearer "+token); resp.StatusCode != 200 {
		t.Fatalf("approved call: %d", resp.StatusCode)
	}
	if e := readAudit(t, r.auditLog)[1]; e["reason"] != "approval on use, sts" {
		t.Fatalf("the approved call's audit reason is %v", e["reason"])
	}
	// The approval lapses while the keys are still cached: the next call asks again.
	ap.err = ErrWaiting
	if resp, _ := r.credentials(t, "/credentials/aws/agent", "Bearer "+token); resp.StatusCode != 403 {
		t.Fatalf("cached keys went out with no approval: %d", resp.StatusCode)
	}
	if n := len(sts.seen()); n != 1 {
		t.Fatalf("%d STS requests", n)
	}
}

func TestACredentialsPathOfAnotherMethodOrPrefixStaysAPlainRequest(t *testing.T) {
	r, _ := newAWSRig(t)
	req, _ := http.NewRequest("POST", r.gateway.URL+"/credentials/aws/tds", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST: %d", resp.StatusCode)
	}
}

func TestASecretWithNoRoleGetsTheUsersOwnKeysFromGetSessionToken(t *testing.T) {
	r, sts := newAWSRig(t)
	// Keys that end inside the reuse margin are not kept, so the second call asks STS again.
	sts.expires = func() time.Time { return time.Now().Add(4 * time.Minute) }
	resp, body := r.credentials(t, "/credentials/aws/user", "Bearer "+r.token)
	if resp.StatusCode != 200 {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(body), &got); err != nil || got["AccessKeyId"] != stsAccessKeyID || got["SessionToken"] != stsSessionTok {
		t.Fatalf("answer %v (%v)", got, err)
	}
	q := sts.seen()[0].PostForm
	if q.Get("Action") != "GetSessionToken" || q.Get("DurationSeconds") != "3600" || q.Has("RoleArn") || q.Has("RoleSessionName") {
		t.Fatalf("STS request %v", q)
	}
	if auth := sts.seen()[0].Header.Get("Authorization"); !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=AKIALONGLIVEDKEYID02/") {
		t.Fatalf("STS authorization %q", auth)
	}

	sts.fail = "AccessDenied"
	if resp, body := r.credentials(t, "/credentials/aws/user", "Bearer "+r.token); resp.StatusCode != 502 || !strings.Contains(body, "STS refused GetSessionToken: AccessDenied") {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
}

func TestASecretWithASessionPolicyGetsFederationKeysNamedForTheCallerAndSession(t *testing.T) {
	r, sts := newAWSRig(t)
	const session = "5f1c9a2e-0b7d-4c1e-9a55-3f0f2d8e6b11"
	token, err := r.tokens.Issue("awsagent", session, "", time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	r.gw.Approver = &fakeApprover{}
	resp, body := r.credentials(t, "/credentials/aws/agent", "Bearer "+token)
	if resp.StatusCode != 200 {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(body), &got); err != nil || got["AccessKeyId"] != stsAccessKeyID || got["SecretAccessKey"] != stsSecretKey || got["SessionToken"] != stsSessionTok {
		t.Fatalf("answer %v (%v)", got, err)
	}
	req := sts.seen()[0]
	q := req.PostForm
	wantPolicy := `{"Version":"2012-10-17","Statement":[{"Action":"s3:GetObject","Effect":"Allow","Resource":"arn:aws:s3:::state/github/*"}]}`
	if req.Method != "POST" || q.Get("Action") != "GetFederationToken" || q.Get("Name") != "vakhter-awsagent-5f1c9a2e" ||
		q.Get("Policy") != wantPolicy || q.Get("DurationSeconds") != "3600" || q.Has("RoleArn") || q.Has("RoleSessionName") || len(req.URL.RawQuery) != 0 {
		t.Fatalf("STS request %s %v %q", req.Method, q, req.URL.RawQuery)
	}
	if e := readAudit(t, r.auditLog)[0]; e["session"] != session || e["outcome"] != "keys" {
		t.Fatalf("audit %v", e)
	}

	sts.fail = "AccessDenied"
	r.gw.Approver = &fakeApprover{}
	other, _ := r.tokens.Issue("awsagent", "another", "", time.Hour, time.Now())
	if resp, body := r.credentials(t, "/credentials/aws/agent", "Bearer "+other); resp.StatusCode != 502 || body != "vakhter: STS refused GetFederationToken: AccessDenied\n" {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
}

func TestARoleWithASessionPolicySendsItWithAssumeRole(t *testing.T) {
	r, sts := newAWSRig(t)
	if resp, body := r.credentials(t, "/credentials/aws/scoped", "Bearer "+r.issue(t, "awsagent")); resp.StatusCode != 200 {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	q := sts.seen()[0].PostForm
	if q.Get("Action") != "AssumeRole" || q.Get("RoleArn") != "arn:aws:iam::123456789012:role/admin" || q.Has("Name") ||
		q.Get("Policy") != `{"Version":"2012-10-17","Statement":[{"Action":["s3:GetObject","s3:ListBucket"],"Effect":"Allow","Resource":"*"}]}` {
		t.Fatalf("STS request %v", q)
	}
	if r.credentials(t, "/credentials/aws/tds", "Bearer "+r.token); sts.seen()[1].PostForm.Has("Policy") {
		t.Fatal("a secret with no session policy sends one")
	}
}

func TestAFederatedUserNameFitsIn32Characters(t *testing.T) {
	for _, c := range []struct{ caller, session, want string }{
		{"coding", "5f1c9a2e-0b7d-4c1e-9a55-3f0f2d8e6b11", "vakhter-coding-5f1c9a2e"},
		{"a-very-long-caller-name-of-agents", "5f1c9a2e-0b7d", "vakhter-a-very-long-cal-5f1c9a2e"},
		{"a-very-long-caller-name-of-agents", "", "vakhter-a-very-long-caller-name-"},
		{"gleb", "", "vakhter-gleb"},
		{"gleb", "s p/ü!x", "vakhter-gleb-s-p---x"},
	} {
		got := federatedUserName(c.caller, c.session)
		if got != c.want || len(got) > 32 || len(got) < 2 {
			t.Errorf("federatedUserName(%q, %q) = %q (%d), want %q", c.caller, c.session, got, len(got), c.want)
		}
	}
}

func TestTheAWSHelperSendsItsIntentInAHeader(t *testing.T) {
	r, _ := newAWSRig(t)
	ap := &fakeApprover{err: ErrWaiting}
	r.gw.Approver = ap
	token, err := r.tokens.Issue("awsagent", "s-9", "", time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest("GET", r.gateway.URL+"/credentials/aws/agent", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set(IntentHeader, "i77")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(ap.seen) != 1 || ap.seen[0].Intent != "i77" {
		t.Fatalf("approver saw %+v", ap.seen)
	}
}

package proxy

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

// mfaSeedURI is the seed of the RFC 6238 SHA-1 test vectors, as 1Password
// gives it for a one-time password field. At 1111111109 its code is 081804.
const mfaSeedURI = "otpauth://totp/AWS:gleb?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=AWS"

func TestMFAKeysSendTheDeviceAndANewCodeForEachSTSCall(t *testing.T) {
	r, sts := newAWSRig(t)
	ap := &fakeApprover{}
	r.gw.Approver = ap
	now := time.Unix(1111111109, 0)
	r.gw.Now = func() time.Time { return now }
	sts.expires = func() time.Time { return now.Add(15 * time.Minute) }
	var slept []time.Duration
	r.gw.sleep = func(_ context.Context, d time.Duration) error {
		slept = append(slept, d)
		now = now.Add(d)
		return nil
	}

	var codes []string
	for _, session := range []string{"s-1", "s-2"} {
		token, err := r.tokens.Issue("owner", session, "", time.Hour, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		resp, body := r.credentials(t, "/credentials/aws/admin", "Bearer "+token)
		if resp.StatusCode != 200 {
			t.Fatalf("%s: %d %q", session, resp.StatusCode, body)
		}
		reqs := sts.seen()
		q := reqs[len(reqs)-1].PostForm
		if q.Get("Action") != "GetSessionToken" || q.Get("SerialNumber") != "arn:aws:iam::412041701469:mfa/1Password" || q.Get("DurationSeconds") != "900" || q.Has("RoleArn") {
			t.Fatalf("%s: STS request %v", session, q)
		}
		codes = append(codes, q.Get("TokenCode"))
	}
	// The second session is in the same 30-second step, so it waits for the
	// next step, 1 s later, and sends that step's code (RFC 6238 at 1111111111).
	if codes[0] != "081804" || codes[1] != "050471" || len(slept) != 1 || slept[0] != time.Second {
		t.Fatalf("codes %q, waits %v", codes, slept)
	}
	if len(ap.seen) != 2 {
		t.Fatalf("%d approvals asked", len(ap.seen))
	}

	entries := readAudit(t, r.auditLog)
	if len(entries) != 2 || entries[0]["reason"] != "approval on use, sts with MFA" || entries[0]["outcome"] != "keys" {
		t.Fatalf("audit %v", entries)
	}
	raw, _ := os.ReadFile(r.auditLog)
	for _, leak := range []string{codes[0], codes[1], "GEZDGNBVGY3TQOJQ", awsSecret} {
		if strings.Contains(string(raw), leak) {
			t.Fatalf("audit log holds %q", leak)
		}
	}
}

func TestMFAKeysFailWhenTheRequestEndsBeforeAnUnusedStep(t *testing.T) {
	r, sts := newAWSRig(t)
	r.gw.Approver = &fakeApprover{}
	now := time.Unix(1111111109, 0)
	r.gw.Now = func() time.Time { return now }
	r.gw.sleep = func(context.Context, time.Duration) error { return context.DeadlineExceeded }
	for i, session := range []string{"s-1", "s-2"} {
		token, _ := r.tokens.Issue("owner", session, "", time.Hour, time.Now())
		resp, body := r.credentials(t, "/credentials/aws/admin", "Bearer "+token)
		if i == 1 && (resp.StatusCode != 503 || !strings.Contains(body, "other keys used the MFA code of this 30-second step")) {
			t.Fatalf("%d %q", resp.StatusCode, body)
		}
	}
	if n := len(sts.seen()); n != 1 {
		t.Fatalf("STS saw %d requests", n)
	}
	if e := readAudit(t, r.auditLog)[1]; e["outcome"] != "error" || e["reason"] != "mfa step used, request ended" {
		t.Fatalf("audit %v", e)
	}
}

func TestMFAKeysNeedTheSeedLoaded(t *testing.T) {
	r, sts := newAWSRig(t)
	r.gw.Approver = &fakeApprover{}
	state := r.gw.State()
	for id := range state.Vault {
		if id.Part != "" {
			delete(state.Vault, id)
		}
	}
	r.gw.Use(state)
	resp, body := r.credentials(t, "/credentials/aws/admin", "Bearer "+r.issue(t, "owner"))
	if resp.StatusCode != 503 || body != "vakhter: the MFA seed of aws/admin is not loaded\n" || len(sts.seen()) != 0 {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
}

func TestMFAKeysWaitForTheApproval(t *testing.T) {
	r, sts := newAWSRig(t)
	r.gw.Approver = &fakeApprover{err: ErrWaiting}
	resp, body := r.credentials(t, "/credentials/aws/admin", "Bearer "+r.issue(t, "owner"))
	if resp.StatusCode != 403 || !strings.Contains(body, "aws/admin needs your approval") || len(sts.seen()) != 0 {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
}

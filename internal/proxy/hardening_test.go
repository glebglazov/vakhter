package proxy

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/secrets"
)

// pathScript finds the gateway token in the second segment of the path:
// /gw/TOKEN/v1/items. apply is the body of its apply function.
func pathScript(apply string) string {
	return `
def find_token(req):
    parts = req.path.split("/")
    if len(parts) > 2 and parts[1] == "gw":
        return parts[2] + "#you"
    return None

def apply(req, secret):
    ` + apply + "\n"
}

const stripGw = `req.path = "/" + "/".join(req.path.split("/")[3:])`

func TestAGatewayTokenInThePathNeverReachesTheUpstreamOrTheAuditLog(t *testing.T) {
	for name, c := range map[string]struct {
		apply  string
		status int
	}{
		"script removes it":        {stripGw, 200},
		"script leaves it":         {"pass", 502},
		"script leaves it escaped": {`req.path = req.path.replace("vkt_", "%76kt_")`, 502},
		"script moves it":          {`req.path = "/again" + req.path`, 502},
	} {
		r, rc := signedRig(t, "", pathScript(c.apply))
		resp, _ := r.do(t, "GET", "https://api.signed.example/gw/"+r.token+"/v1/items", "", nil)
		if resp.StatusCode != c.status {
			t.Errorf("%s: status %d, want %d", name, resp.StatusCode, c.status)
		}
		got := rc.all()
		switch {
		case c.status == 200 && (len(got) != 1 || got[0].path != "/v1/items"):
			t.Errorf("%s: upstream got %+v", name, got)
		case c.status != 200 && len(got) != 0:
			t.Errorf("%s: upstream got %+v", name, got)
		}
		log := auditText(t, r)
		if strings.Contains(log, r.token) || !strings.Contains(log, Redacted) {
			t.Errorf("%s: audit %s", name, log)
		}
	}
}

func TestAnAdapterThatSetsThePathSendsTheEscapedPathUpstream(t *testing.T) {
	r, rc := signedRig(t, "", `
def find_token(req):
    return req.headers.get("x-gw")

def apply(req, secret):
    req.headers.delete("X-Gw")
    req.path = "/v2" + req.path + "/a%2Fb"
`)
	resp, _ := r.do(t, "GET", "https://api.signed.example/items?x=1", "", map[string]string{"X-Gw": r.token + "#you"})
	got := rc.all()
	if resp.StatusCode != 200 || len(got) != 1 || got[0].path != "/v2/items/a/b" || got[0].query != "x=1" {
		t.Fatalf("status %d upstream %+v", resp.StatusCode, got)
	}
}

func TestAValueMarkedPublicIsInTheAnswerAndAnotherIsStillScrubbed(t *testing.T) {
	script := `
def find_token(req):
    return req.headers.get("x-gw")

def apply(req, secret):
    req.headers.delete("X-Gw")
    req.headers.set("Accept", "application/json", public=True)
    req.headers.set("X-Short", "12345678")
    req.headers.set("X-Forgotten", "application/vnd.private")
`
	r := newRigFiles(t, map[string]string{"all.yaml": signedPolicy(""), "adapters/sig.star": script}, signedResolver(t),
		func(w http.ResponseWriter, req *http.Request, _ *upstreamSeen) {
			io.WriteString(w, "accept="+req.Header.Get("Accept")+" short="+req.Header.Get("X-Short")+" forgotten="+req.Header.Get("X-Forgotten"))
		})
	_, answer := r.do(t, "GET", "https://api.signed.example/v1", "", map[string]string{"X-Gw": r.token + "#you"})
	want := "accept=application/json short=" + Redacted + " forgotten=" + Redacted
	if answer != want {
		t.Fatalf("answer %q, want %q", answer, want)
	}
}

const credentialsPolicy = `
tools:
  drive:
    hosts: [api.drive.example]
    header: Authorization
    exchange:
      url: https://api.drive.example/oauth/token
      form:
        grant_type: client_credentials
        client_secret: "{secret}"
    secrets:
      you: op://Gateway/drive/refresh
callers:
  gleb:
    kind: human
    grants: {drive/you: free}
`

func TestAClientCredentialsExchangeNeverUsesAReturnedRefreshTokenAsTheSecret(t *testing.T) {
	srv := &tokenServer{expiresIn: 3600, rotate: true}
	resolver := func(_ context.Context, at secrets.Location) (string, error) { return driveRefresh, nil }
	r := newRigWith(t, credentialsPolicy, resolver, srv.handle)
	clk := newClock(r)
	r.drive(t)
	clk.advance(56 * time.Minute)
	r.drive(t)
	forms := srv.exchanges()
	if len(forms) != 2 || forms[0].Get("client_secret") != driveRefresh || forms[1].Get("client_secret") != driveRefresh {
		t.Fatalf("client_secret of the exchanges: %v", forms)
	}
}

func TestARotatedRefreshTokenSurvivesAChangeOfTheExchangeSettingsAndNotOfTheSecret(t *testing.T) {
	srv := &tokenServer{expiresIn: 3600, rotate: true}
	r := driveRig(t, srv)
	clk := newClock(r)
	r.drive(t)
	clk.advance(56 * time.Minute)
	r.drive(t) // sends rotated 1, gets rotated 2

	reload := func(policyText string, vault secrets.Vault) {
		dir := filepath.Join(t.TempDir(), "policy.d")
		os.MkdirAll(dir, 0o700)
		os.WriteFile(filepath.Join(dir, "all.yaml"), []byte(policyText), 0o600)
		pol, err := policy.Load(dir)
		if err != nil {
			t.Fatal(err)
		}
		st := r.gw.State()
		r.gw.Use(State{Policy: pol, Vault: vault, CA: st.CA})
	}
	st := r.gw.State()
	reload(strings.Replace(drivePolicy, "        client_id:", "        scope: files\n        client_id:", 1), st.Vault)
	r.drive(t)
	forms := srv.exchanges()
	if len(forms) != 3 || forms[2].Get("refresh_token") != "rt-rotated-2-0123456789abcdef" || forms[2].Get("scope") != "files" {
		t.Fatalf("after a change of the form: %v", forms)
	}

	// A new value of the secret itself starts from the secret.
	vault := secrets.Vault{}
	for id, v := range st.Vault {
		vault[id] = v
		if id.Part == "" {
			vault[id] = secrets.NewSecret("rt-loaded-again-0123456789abcdef")
		}
	}
	reload(strings.Replace(drivePolicy, "        client_id:", "        scope: more\n        client_id:", 1), vault)
	r.drive(t)
	forms = srv.exchanges()
	if len(forms) != 4 || forms[3].Get("refresh_token") != "rt-loaded-again-0123456789abcdef" {
		t.Fatalf("after a change of the value: %v", forms)
	}
}

func TestAnExpiryThatIsNotFiniteOrNegativeIsNotKeptAndAHugeOneEndsAfterADay(t *testing.T) {
	for _, expires := range []string{`"Infinity"`, `"NaN"`, `-5`, `"-Infinity"`} {
		srv := &tokenServer{body: `{"access_token":"ya29.tok-0123456789","expires_in":` + expires + `}`}
		r := driveRig(t, srv)
		r.drive(t)
		r.drive(t)
		if n := len(srv.exchanges()); n != 2 {
			t.Errorf("expires_in %s: %d exchanges, want 2", expires, n)
		}
	}
	a, err := parseAnswer([]byte(`{"access_token":"x","expires_in":1000000000}`), "access_token")
	if err != nil || a.expiresIn != 24*time.Hour {
		t.Fatalf("a huge expiry: %v %v", a.expiresIn, err)
	}
}

func TestTheAuditReasonOfAnExchangeWithNoTokenNamesNoFieldOfTheScript(t *testing.T) {
	script := strings.Replace(tokenScript, `"token": "tok"`, `"token": "field-from-the-script"`, 1)
	up := &tokenUpstream{ttl: 3600}
	r := newRigFiles(t, map[string]string{"all.yaml": signedPolicy(""), "adapters/sig.star": script}, signedResolver(t), up.handle)
	resp, _ := r.do(t, "GET", "https://api.signed.example/v1/items", "", map[string]string{"X-Gw": r.token + "#you"})
	log := auditText(t, r)
	if resp.StatusCode != 502 || strings.Contains(log, "field-from-the-script") || !strings.Contains(log, "exchange answer has no token") {
		t.Fatalf("status %d audit %s", resp.StatusCode, log)
	}
}

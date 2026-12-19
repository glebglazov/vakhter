package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const credentialsJSON = `{"Version":1,"AccessKeyId":"ASIAEXAMPLE","SecretAccessKey":"sts-secret","SessionToken":"sts-token","Expiration":"2026-12-04T15:00:00Z"}` + "\n"

// lastIntent is the Vakhter-Intent header of the last call to awsGateway.
var lastIntent string

// awsGateway answers /credentials/aws/tds as the tool gateway does, and seen
// holds the Authorization header and the path of the last call.
func awsGateway(t *testing.T, status int, body string) (addr string, seen *[2]string) {
	t.Helper()
	seen = &[2]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen[0], seen[1] = r.Header.Get("Authorization"), r.URL.Path
		lastIntent = r.Header.Get("Vakhter-Intent")
		w.WriteHeader(status)
		w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://"), seen
}

func TestAWSCredentialsPrintsOnlyTheGatewaysJSON(t *testing.T) {
	t.Setenv("CLAUDECODE", "")
	t.Setenv("VAKHTER_TOKEN", "vkt_abc")
	addr, seen := awsGateway(t, 200, credentialsJSON)
	out, errOut, err := run0(t, "aws", "credentials", "--gateway", addr, "aws/tds")
	if err != nil || out != credentialsJSON || errOut != "" {
		t.Fatalf("out %q err out %q err %v", out, errOut, err)
	}
	if seen[0] != "Bearer vkt_abc" || seen[1] != "/credentials/aws/tds" {
		t.Fatalf("gateway saw %q", *seen)
	}
}

func TestAWSCredentialsWithOnlyAToolLetTheGatewayPick(t *testing.T) {
	t.Setenv("CLAUDECODE", "")
	t.Setenv("VAKHTER_TOKEN", "vkt_abc")
	addr, seen := awsGateway(t, 200, credentialsJSON)
	out, _, err := run0(t, "aws", "credentials", "--gateway", addr, "aws")
	if err != nil || out != credentialsJSON || seen[1] != "/credentials/aws" {
		t.Fatalf("out %q err %v, gateway saw %q", out, err, *seen)
	}
}

func TestAWSCredentialsFailWithTheGatewaysMessageAndNoStdout(t *testing.T) {
	t.Setenv("CLAUDECODE", "")
	t.Setenv("VAKHTER_TOKEN", "vkt_abc")
	for name, c := range map[string]struct {
		status int
		body   string
		want   string
	}{
		"no grant":        {403, "vakhter: this caller has no grant for this tool\n", "this caller has no grant for this tool"},
		"STS refused":     {502, "vakhter: STS refused AssumeRole: AccessDenied\n", "STS refused AssumeRole: AccessDenied"},
		"another program": {500, "<html>secret stuff</html>", "answered HTTP 500"},
		"not the JSON":    {200, `{"hello":1}`, "did not answer with credential_process JSON"},
		"no expiry":       {200, `{"Version":1,"AccessKeyId":"A"}`, "did not answer with credential_process JSON"},
		"another version": {200, `{"Version":2,"Expiration":"2026-12-04T15:00:00Z"}`, "did not answer with credential_process JSON"},
		"a long refusal":  {403, "vakhter: " + strings.Repeat("x", 600), "answered HTTP 403"},
	} {
		t.Run(name, func(t *testing.T) {
			addr, _ := awsGateway(t, c.status, c.body)
			out, _, err := run0(t, "aws", "credentials", "--gateway", addr, "aws/tds")
			if err == nil || !strings.Contains(err.Error(), c.want) || out != "" {
				t.Fatalf("out %q err %v", out, err)
			}
			if strings.Contains(err.Error(), "vkt_abc") || strings.Contains(err.Error(), "secret stuff") {
				t.Fatalf("error holds the token or foreign text: %v", err)
			}
		})
	}
}

func TestAWSCredentialsCheckTheirInput(t *testing.T) {
	t.Setenv("CLAUDECODE", "")
	t.Setenv("VAKHTER_TOKEN", "")
	addr, seen := awsGateway(t, 200, credentialsJSON)
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"no token":   {[]string{"--gateway", addr, "aws/tds"}, "VAKHTER_TOKEN is not set"},
		"no secret":  {[]string{"--gateway", addr}, "usage"},
		"no tool":    {[]string{"--gateway", addr, "/tds"}, "write tool/secret"},
		"a seed":     {[]string{"--gateway", addr, "aws/tds/mfa"}, "write tool/secret"},
		"no gateway": {[]string{"--gateway", "127.0.0.1:1", "aws/tds"}, "cannot reach the tool gateway at 127.0.0.1:1"},
	} {
		t.Run(name, func(t *testing.T) {
			if name == "no gateway" {
				t.Setenv("VAKHTER_TOKEN", "vkt_abc")
			}
			_, _, err := run0(t, append([]string{"aws", "credentials"}, c.args...)...)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err %v", err)
			}
		})
	}
	if seen[0] != "" {
		t.Fatalf("the gateway was called: %q", *seen)
	}
}

func TestAWSCredentialsUseTheTokenOfTheAgentSession(t *testing.T) {
	t.Setenv("CLAUDECODE", "1")
	t.Setenv("CLAUDE_CODE_SESSION_ID", "s-1")
	t.Setenv("VAKHTER_TOKEN", "vkt_owner")
	gw := newTokenGatewayDouble(t)
	old := newGateway
	newGateway = func(string) tokenGateway { return gw }
	t.Cleanup(func() { newGateway = old })

	addr, seen := awsGateway(t, 200, credentialsJSON)
	if _, _, err := run0(t, "aws", "credentials", "--gateway", addr, "--sessions", t.TempDir(), "aws/tds"); err != nil {
		t.Fatal(err)
	}
	token := strings.TrimPrefix(seen[0], "Bearer ")
	if who, err := gw.store.Identify(token, time.Now()); err != nil || who.Name != "coding" || who.Session != "s-1" || token == "vkt_owner" {
		t.Fatalf("gateway saw %q: %+v %v", seen[0], who, err)
	}
}

func TestAWSCredentialsSendTheIntentOfTheAWSCommand(t *testing.T) {
	t.Setenv("VAKHTER_TOKEN", "vkt_abc")
	t.Setenv("VAKHTER_REASON", "find the logs")
	got := fakeIntents(t, "i77", nil)
	addr, _ := awsGateway(t, 200, credentialsJSON)
	if _, _, err := run0(t, "aws", "credentials", "--gateway", addr, "aws/tds"); err != nil {
		t.Fatal(err)
	}
	if lastIntent != "i77" || len(*got) != 1 || !(*got)[0].Parent || (*got)[0].Reason != "find the logs" || len((*got)[0].Command) == 0 {
		t.Fatalf("header %q, gateway got %+v", lastIntent, *got)
	}
}

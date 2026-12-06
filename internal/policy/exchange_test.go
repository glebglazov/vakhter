package policy

import (
	"slices"
	"strings"
	"testing"

	"github.com/glebglazov/vakhter/internal/secrets"
)

const driveDoc = `tools:
  drive:
    hosts: [www.googleapis.com, oauth2.googleapis.com]
    header: Authorization
    exchange:
      url: https://oauth2.googleapis.com/token
      form: {grant_type: refresh_token, refresh_token: "{secret}", client_id: "{client_id}", client_secret: "{client_secret}"}
    secrets:
      you:
        reference: op://Gateway/drive/refresh
        with: {client_id: op://Gateway/drive/id, client_secret: op://Gateway/drive/secret}
callers:
  gleb: {kind: human, grants: {drive: you}}
`

func TestAnExchangeAndWithValuesLoad(t *testing.T) {
	p := mustLoad(t, driveDoc)
	tool := p.Tools[0]
	ex := tool.Token.Exchange
	if ex.URL != "https://oauth2.googleapis.com/token" || ex.Token != "access_token" || ex.Form["grant_type"] != "refresh_token" {
		t.Fatalf("%+v", ex)
	}
	if !slices.Equal(ex.Names(), []string{"client_id", "client_secret", "secret"}) {
		t.Fatalf("names %v", ex.Names())
	}
	granted := p.GrantedLocations()
	id := SecretID{Tool: "drive", Name: "you"}
	if granted[id.With("client_id")].Reference != "op://Gateway/drive/id" || granted[id.With("client_secret")].Reference != "op://Gateway/drive/secret" || len(granted) != 3 {
		t.Fatalf("granted %v", granted)
	}
}

func TestAnExchangeAndWithValuesRoundTripThroughFiles(t *testing.T) {
	p := mustLoad(t, driveDoc)
	files, err := Files(p)
	if err != nil {
		t.Fatal(err)
	}
	back, err := LoadFiles(files)
	if err != nil || !Equal(p, back) {
		t.Fatalf("%v\n%s", err, files["a.yaml"])
	}
}

func TestABadExchangeDoesNotLoad(t *testing.T) {
	const form = "form: {grant_type: refresh_token, refresh_token: '{secret}'}"
	tool := func(exchange, secret string) string {
		return "tools:\n  t:\n    hosts: [api.example.com]\n    header: Authorization\n" + exchange + "\n    secrets:\n      you: " + secret + "\n"
	}
	good := "    exchange:\n      url: https://api.example.com/token\n      " + form
	for name, c := range map[string]struct{ doc, want string }{
		"another host":      {tool(strings.Replace(good, "api.example.com", "evil.example.org", 1), "op://a/b/c"), "host evil.example.org is not a host of the tool"},
		"http":              {tool(strings.Replace(good, "https", "http", 1), "op://a/b/c"), "must be an https URL"},
		"port":              {tool(strings.Replace(good, "api.example.com/", "api.example.com:8443/", 1), "op://a/b/c"), "no user and no port"},
		"user":              {tool(strings.Replace(good, "https://", "https://u:p@", 1), "op://a/b/c"), "no user and no port"},
		"no form":           {tool("    exchange: {url: https://api.example.com/token}", "op://a/b/c"), "form: is required"},
		"no secret":         {tool("    exchange: {url: https://api.example.com/token, form: {grant_type: client_credentials}}", "op://a/b/c"), "no value uses {secret}"},
		"undeclared value":  {tool("    exchange: {url: https://api.example.com/token, form: {a: '{secret}', b: '{client_id}'}}", "op://a/b/c"), "the secret has no with: client_id"},
		"with, no exchange": {tool("", "{reference: op://a/b/c, with: {x: op://a/b/d}}"), "with: needs an exchange"},
		"with named secret": {tool(good, "{reference: op://a/b/c, with: {secret: op://a/b/d}}"), "not a valid name"},
		"with bad name":     {tool(good, "{reference: op://a/b/c, with: {a-b: op://a/b/d}}"), "not a valid name"},
		"with bad ref":      {tool(good, "{reference: op://a/b/c, with: {x: nonsense}}"), "with: x: reference"},
		"unknown key":       {tool("    exchange: {url: https://api.example.com/token, "+form[:len(form)-1]+"}, scope: x}", "op://a/b/c"), "field scope not found"},
	} {
		_, err := LoadFiles(map[string][]byte{"a.yaml": []byte(c.doc)})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", name, err, c.want)
		}
	}
}

func TestWithIsRefusedOnAnAWSToolSecret(t *testing.T) {
	doc := strings.Replace(awsTool, "        duration: 1h\n", "        duration: 1h\n        with: {x: op://a/b/c}\n", 1)
	_, err := LoadFiles(map[string][]byte{"a.yaml": []byte("tools:\n" + doc)})
	if err == nil || !strings.Contains(err.Error(), "with is for tools of kind http") {
		t.Fatal(err)
	}
}

func TestAChangeOfTheExchangeIsAnAdditionAndMeetKeepsTheOldOne(t *testing.T) {
	old := mustLoad(t, driveDoc)
	other := mustLoad(t, strings.Replace(driveDoc, "grant_type: refresh_token,", "grant_type: refresh_token, audience: x,", 1))
	d := Compare(old, other)
	if len(d.Removals) != 0 || len(d.Additions) != 1 || !strings.HasPrefix(d.Additions[0], "~tool drive: exchange https://oauth2.googleapis.com/token with form") || !strings.Contains(d.Additions[0], "audience=x") {
		t.Fatalf("%+v", d)
	}
	if m := Meet(old, other); m.Tools[0].Token.Exchange.Form["audience"] != "" {
		t.Fatalf("meet took the exchange: %+v", m.Tools[0].Token)
	}
	if !Equal(Meet(old, old), old) {
		t.Fatal("meet of a policy with itself is another policy")
	}
}

func TestDroppingTheExchangeIsAnAdditionToo(t *testing.T) {
	// Without it the refresh token goes to the API as it is.
	old := mustLoad(t, driveDoc)
	bare := mustLoad(t, `tools:
  drive:
    hosts: [www.googleapis.com, oauth2.googleapis.com]
    header: Authorization
    secrets: {you: op://Gateway/drive/refresh}
callers:
  gleb: {kind: human, grants: {drive: you}}
`)
	d := Compare(old, bare)
	if !slices.ContainsFunc(d.Additions, func(l string) bool {
		return strings.HasPrefix(l, "~tool drive: exchange https://") && strings.HasSuffix(l, "-> (none)")
	}) {
		t.Fatalf("%+v", d)
	}
	if m := Meet(old, bare); m.Tools[0].Token.Exchange.IsZero() {
		t.Fatal("meet dropped the exchange")
	}
}

func TestAChangeOfAWithValueIsAnAdditionAndMeetKeepsTheOldReference(t *testing.T) {
	old := mustLoad(t, driveDoc)
	moved := mustLoad(t, strings.Replace(driveDoc, "op://Gateway/drive/id", "op://Gateway/other/id", 1))
	d := Compare(old, moved)
	if !slices.Equal(d.Additions, []string{"~tool drive: secret you with client_id now reads op://Gateway/other/id"}) || len(d.Removals) != 0 {
		t.Fatalf("%+v", d)
	}
	if ref := Meet(old, moved).Tools[0].With["you"]["client_id"]; ref != "op://Gateway/drive/id" {
		t.Fatalf("meet took %s", ref)
	}
	dropped := mustLoad(t, strings.Replace(strings.Replace(driveDoc, `, client_id: "{client_id}"`, "", 1), "client_id: op://Gateway/drive/id, ", "", 1))
	if d := Compare(old, dropped); !slices.Contains(d.Additions, "~tool drive: secret you with client_id dropped") {
		t.Fatalf("%+v", d)
	}
	if m := Meet(old, dropped); len(m.Tools[0].With["you"]) != 2 {
		t.Fatalf("meet dropped a with value: %v", m.Tools[0].With)
	}
}

func TestANewToolWithAnExchangeShowsItsExchangeAndWithValues(t *testing.T) {
	tool := strings.TrimPrefix(strings.SplitN(driveDoc, "callers:", 2)[0], "tools:\n")
	next := strings.Replace(base, "callers:", tool+"callers:", 1)
	text := strings.Join(Compare(mustLoad(t, base), mustLoad(t, next)).Additions, "\n")
	for _, want := range []string{"+tool drive: exchange at https://oauth2.googleapis.com/token", "+tool drive: secret you reads op://Gateway/drive/refresh, with client_id reads op://Gateway/drive/id, with client_secret reads op://Gateway/drive/secret"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in\n%s", want, text)
		}
	}
}

func TestWithValuesAndMFASeedsShareOneMechanismOfParts(t *testing.T) {
	if got := mustLoad(t, driveDoc).Tools[0].Parts("you"); len(got) != 2 || got[secrets.Part("client_id")] != "op://Gateway/drive/id" {
		t.Fatalf("%v", got)
	}
	tool, _ := mustLoad(t, "tools:\n  aws:\n    kind: aws\n    secrets:\n      tds:\n        reference: op://TDS/aws/key\n        access_key_id: AKIAEXAMPLEKEYID0001\n"+mfa).Tool("aws")
	if got := tool.Parts("tds"); len(got) != 1 || got[secrets.MFASeed] != "op://TDS/aws-mfa/one-time password" {
		t.Fatalf("%v", got)
	}
}

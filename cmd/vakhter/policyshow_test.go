package main

import (
	"bytes"
	"crypto/ed25519"
	"strings"
	"testing"

	"github.com/glebglazov/vakhter/internal/policy"
	"golang.org/x/crypto/ssh"
)

const awsPolicy = testPolicy + `  awshuman:
    kind: human
    grants: {aws/tds: session, aws/other: free, aws/user: free}
  awsagent:
    kind: agent
    grants: {aws/agent: session, aws/scoped: free}
  none:
    kind: human
`

func awsToolPolicy(t *testing.T) policy.Policy {
	t.Helper()
	doc := strings.Replace(awsPolicy, "callers:", `  aws:
    kind: aws
    secrets:
      tds: {reference: op://TDS/aws/key, access_key_id: AKIAEXAMPLEKEYID0001, role_arn: "arn:aws:iam::123456789012:role/agent"}
      other: {reference: op://TDS/aws/other, access_key_id: AKIAEXAMPLEKEYID0002, role_arn: "arn:aws:iam::123456789012:role/read", duration: 15m}
      user: {reference: op://TDS/aws/user, access_key_id: AKIAEXAMPLEKEYID0003}
      agent:
        reference: op://TDS/aws/user
        access_key_id: AKIAEXAMPLEKEYID0003
        session_policy:
          - {Effect: Allow, Action: s3:GetObject, Resource: "arn:aws:s3:::state/github/*"}
          - {Effect: Allow, Action: s3:ListBucket, Resource: "arn:aws:s3:::state"}
      scoped:
        reference: op://TDS/aws/user
        access_key_id: AKIAEXAMPLEKEYID0003
        role_arn: "arn:aws:iam::123456789012:role/admin"
        session_policy: [{Effect: Allow, Action: "s3:*", Resource: "*"}]
callers:`, 1)
	p, err := policy.LoadFiles(map[string][]byte{"all.yaml": []byte(doc)})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPolicyShowPrintsAnAWSToolWithNoHost(t *testing.T) {
	p := awsToolPolicy(t)
	var all bytes.Buffer
	printPolicy(p, &all)
	for _, want := range []string{
		"  aws (all.yaml)\n    kind: aws\n    secrets:\n",
		"      tds: op://TDS/aws/key (access key ID AKIAEXAMPLEKEYID0001, AssumeRole arn:aws:iam::123456789012:role/agent, 1h)\n",
		"      other: op://TDS/aws/other (access key ID AKIAEXAMPLEKEYID0002, AssumeRole arn:aws:iam::123456789012:role/read, 15m)\n",
		"      user: op://TDS/aws/user (access key ID AKIAEXAMPLEKEYID0003, GetSessionToken, 1h)\n",
		"      agent: op://TDS/aws/user (access key ID AKIAEXAMPLEKEYID0003, GetFederationToken with a session policy (2 statements), 1h)\n",
		"      scoped: op://TDS/aws/user (access key ID AKIAEXAMPLEKEYID0003, AssumeRole arn:aws:iam::123456789012:role/admin with a session policy (1 statement), 1h)\n",
	} {
		if !strings.Contains(all.String(), want) {
			t.Errorf("missing %q in\n%s", want, all.String())
		}
	}
	if strings.Contains(all.String(), "hosts: \n") {
		t.Errorf("an aws tool shows an empty host list:\n%s", all.String())
	}

	as := func(name string) string {
		var out bytes.Buffer
		if err := showPolicyAs(p, name, &out); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	got := as("awshuman")
	for _, want := range []string{
		"aws/tds: credential_process → STS AssumeRole arn:aws:iam::123456789012:role/agent, 1h; ask: tds (session)\n",
		"aws/other: credential_process → STS AssumeRole arn:aws:iam::123456789012:role/read, 15m\n",
		"aws/user: credential_process → STS GetSessionToken, 1h\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	got = as("awsagent")
	for _, want := range []string{
		"aws/agent: credential_process → STS GetFederationToken with a session policy (2 statements), 1h; ask: agent (session)\n",
		"aws/scoped: credential_process → STS AssumeRole arn:aws:iam::123456789012:role/admin with a session policy (1 statement), 1h\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	if got := as("none"); !strings.Contains(got, "aws: 403, no grant\n") {
		t.Errorf("no grant:\n%s", got)
	}
}

func TestPolicyShowNamesTheMFADeviceAndItsSeedReference(t *testing.T) {
	p, err := policy.LoadFiles(map[string][]byte{"all.yaml": []byte(`tools:
  aws-admin:
    kind: aws
    secrets:
      tds:
        reference: op://TDS/aws/key
        access_key_id: AKIAEXAMPLEKEYID0001
        duration: 15m
        mfa:
          serial: arn:aws:iam::412041701469:mfa/1Password
          reference: op://TDS/aws-mfa/one-time password
callers:
  gleb: {kind: human, grants: {aws-admin/tds: 15m}}
`)})
	if err != nil {
		t.Fatal(err)
	}
	var all, as bytes.Buffer
	printPolicy(p, &all)
	if want := "      tds: op://TDS/aws/key (access key ID AKIAEXAMPLEKEYID0001, GetSessionToken with MFA arn:aws:iam::412041701469:mfa/1Password, 15m, MFA seed op://TDS/aws-mfa/one-time password)\n"; !strings.Contains(all.String(), want) {
		t.Errorf("missing %q in\n%s", want, all.String())
	}
	if err := showPolicyAs(p, "gleb", &as); err != nil {
		t.Fatal(err)
	}
	if want := "aws-admin/tds: credential_process → STS GetSessionToken with MFA arn:aws:iam::412041701469:mfa/1Password, 15m; ask: tds (15m)\n"; !strings.Contains(as.String(), want) {
		t.Errorf("missing %q in\n%s", want, as.String())
	}
}

func TestPolicyShowNamesTheGatewaysOfASecret(t *testing.T) {
	p, err := policy.LoadFiles(map[string][]byte{"all.yaml": []byte(`tools:
  github:
    hosts: [api.github.com]
    header: Authorization
    secrets:
      you: {reference: op://Gateway/github-you/token, gateways: [macbook-tds-1]}
callers:
  gleb: {kind: human, grants: {github/you: free}}
`)})
	if err != nil {
		t.Fatal(err)
	}
	var all bytes.Buffer
	printPolicy(p, &all)
	if want := "      you: op://Gateway/github-you/token (only on macbook-tds-1)\n"; !strings.Contains(all.String(), want) {
		t.Errorf("missing %q in\n%s", want, all.String())
	}
}

func TestPolicyShowPrintsTheKeyAndTheLimitsOfAnSSHTool(t *testing.T) {
	pub := func(seed byte) string {
		k, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(append(make([]byte, 31), seed)).Public())
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
	}
	github, signing, host := pub(1), pub(2), pub(3)
	doc := strings.Replace(testPolicy+`  sshuser:
    kind: human
    grants: {ssh/github: free, ssh/signing: 15m}
`, "callers:", `  ssh:
    kind: ssh
    secrets:
      github: {reference: op://Private/github/key, public_key: `+github+`, hosts: {github.com: ["`+host+`"]}}
      signing: {reference: op://Private/signing/key, public_key: `+signing+`, namespaces: [git]}
callers:`, 1)
	p, err := policy.LoadFiles(map[string][]byte{"all.yaml": []byte(doc)})
	if err != nil {
		t.Fatal(err)
	}
	tool, _ := p.Tool("ssh")
	githubFP, signingFP := tool.SSH["github"].Fingerprint(), tool.SSH["signing"].Fingerprint()
	if !strings.HasPrefix(githubFP, "ssh-ed25519 SHA256:") || githubFP == signingFP {
		t.Fatalf("fingerprints %q %q", githubFP, signingFP)
	}
	var all, as bytes.Buffer
	printPolicy(p, &all)
	if err := showPolicyAs(p, "sshuser", &as); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"    kind: ssh\n    secrets:\n",
		"      github: op://Private/github/key (key " + githubFP + ", logins to github.com)\n        public key: " + github + "\n",
		"      signing: op://Private/signing/key (key " + signingFP + ", sshsig in namespace git)\n        public key: " + signing + "\n",
	} {
		if !strings.Contains(all.String(), want) {
			t.Errorf("show lacks %q:\n%s", want, all.String())
		}
	}
	for _, want := range []string{
		"ssh/github: SSH agent → key " + githubFP + ", logins to github.com\n",
		"ssh/signing: SSH agent → key " + signingFP + ", sshsig in namespace git; ask: signing (15m)\n",
	} {
		if !strings.Contains(as.String(), want) {
			t.Errorf("show --as lacks %q:\n%s", want, as.String())
		}
	}
}

func TestPolicyShowNamesTheQueryParameterOfAQueryTool(t *testing.T) {
	p, err := policy.LoadFiles(map[string][]byte{"all.yaml": []byte(`tools:
  weather:
    hosts: [api.weather.example]
    token: {query: api_key}
    secrets: {you: op://Gateway/weather/key, work: op://Gateway/weather/work}
callers:
  gleb: {kind: human, grants: {weather/you: free, weather/work: free}}
  coding: {kind: agent, grants: {weather/you: free}}
`)})
	if err != nil {
		t.Fatal(err)
	}
	var all, human, agent bytes.Buffer
	printPolicy(p, &all)
	if want := "    hosts: api.weather.example\n    query: api_key\n"; !strings.Contains(all.String(), want) {
		t.Errorf("missing %q in\n%s", want, all.String())
	}
	showPolicyAs(p, "gleb", &human)
	showPolicyAs(p, "coding", &agent)
	if want := "api.weather.example: gateway token in query parameter api_key → weather/<pick>, pick #work or #you\n"; !strings.Contains(human.String(), want) {
		t.Errorf("missing %q in\n%s", want, human.String())
	}
	if want := "api.weather.example: gateway token in query parameter api_key → weather/you\n"; !strings.Contains(agent.String(), want) {
		t.Errorf("missing %q in\n%s", want, agent.String())
	}
}

func TestPolicyShowNamesTheExchangeAndTheWithValuesOfASecret(t *testing.T) {
	p, err := policy.LoadFiles(map[string][]byte{"all.yaml": []byte(`tools:
  drive:
    hosts: [www.googleapis.com, oauth2.googleapis.com]
    header: Authorization
    exchange:
      url: https://oauth2.googleapis.com/token
      form: {grant_type: refresh_token, refresh_token: "{secret}", client_id: "{client_id}"}
    secrets:
      you: {reference: op://Gateway/drive/refresh, with: {client_id: op://Gateway/drive/id}}
callers:
  gleb: {kind: human, grants: {drive/you: free}}
`)})
	if err != nil {
		t.Fatal(err)
	}
	var all, as bytes.Buffer
	printPolicy(p, &all)
	showPolicyAs(p, "gleb", &as)
	for _, want := range []string{
		"    exchange: https://oauth2.googleapis.com/token with form client_id={client_id}, grant_type=refresh_token, refresh_token={secret}, token field access_token\n",
		"      you: op://Gateway/drive/refresh (with client_id op://Gateway/drive/id)\n",
	} {
		if !strings.Contains(all.String(), want) {
			t.Errorf("missing %q in\n%s", want, all.String())
		}
	}
	if want := "www.googleapis.com, oauth2.googleapis.com: gateway token in Authorization → drive/you, exchanged at https://oauth2.googleapis.com/token\n"; !strings.Contains(as.String(), want) {
		t.Errorf("missing %q in\n%s", want, as.String())
	}
}

func TestPolicyShowNamesTheAdapterOfATool(t *testing.T) {
	p, err := policy.LoadFiles(map[string][]byte{
		"all.yaml": []byte(`tools:
  signed:
    hosts: [api.signed.example]
    adapter: sig
    adapter_body: true
    secrets: {you: op://Gateway/signed/key}
callers:
  gleb: {kind: human, grants: {signed/you: free}}
`),
		"adapters/sig.star": []byte("def find_token(req):\n    return None\ndef apply(req, secret):\n    pass\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	var all, as bytes.Buffer
	printPolicy(p, &all)
	showPolicyAs(p, "gleb", &as)
	if want := "    hosts: api.signed.example\n    adapter: sig\n    adapter_body: true\n"; !strings.Contains(all.String(), want) {
		t.Errorf("missing %q in\n%s", want, all.String())
	}
	if want := "api.signed.example: gateway token found by adapter sig (reads the body) → signed/you\n"; !strings.Contains(as.String(), want) {
		t.Errorf("missing %q in\n%s", want, as.String())
	}
}

func TestPolicyShowNamesTheConnectAddressOnTheHostsLine(t *testing.T) {
	doc := strings.Replace(testPolicy, "    header: Authorization\n", "    header: Authorization\n    connect: va.example.net\n", 1)
	p, err := policy.LoadFiles(map[string][]byte{"all.yaml": []byte(doc)})
	if err != nil {
		t.Fatal(err)
	}
	var all, as bytes.Buffer
	printPolicy(p, &all)
	if !strings.Contains(all.String(), "    hosts: api.github.com via va.example.net:443\n") {
		t.Errorf("no connect address in\n%s", all.String())
	}
	if err := showPolicyAs(p, "coding", &as); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(as.String(), "api.github.com via va.example.net:443: gateway token in Authorization") {
		t.Errorf("--as line %q", as.String())
	}
}

func TestPolicyShowListsTheDenyRulesOfAGrant(t *testing.T) {
	doc := strings.Replace(testPolicy, "    grants: {github/agent: free}\n", "    grants: {github/agent: {default: free, POST /user/repos: deny, POST /graphql createRepository: deny, POST /orgs/*/repos: deny}}\n", 1)
	p, err := policy.LoadFiles(map[string][]byte{"all.yaml": []byte(doc)})
	if err != nil {
		t.Fatal(err)
	}
	var all, as bytes.Buffer
	printPolicy(p, &all)
	if want := "    grants:\n      github/agent:\n        default: free\n        POST /graphql createRepository: deny\n        POST /orgs/*/repos: deny\n        POST /user/repos: deny\n"; !strings.Contains(all.String(), want) {
		t.Fatalf("policy show:\n%s\nwant\n%s", all.String(), want)
	}
	if err := showPolicyAs(p, "coding", &as); err != nil {
		t.Fatal(err)
	}
	if want := "api.github.com: gateway token in Authorization → github/agent; deny: agent refuses POST /graphql createRepository, POST /orgs/*/repos, POST /user/repos\n"; !strings.Contains(as.String(), want) {
		t.Fatalf("--as coding:\n%s\nwant\n%s", as.String(), want)
	}
	as.Reset()
	showPolicyAs(p, "gleb", &as)
	if strings.Contains(as.String(), "deny") {
		t.Fatalf("--as gleb:\n%s", as.String())
	}
}

func TestPolicyShowListsTheAskRulesOfAGrant(t *testing.T) {
	doc := strings.Replace(testPolicy, "    grants: {github/agent: free}\n", "    grants: {github/agent: {default: free, POST /orgs/*/repos: command, POST /graphql createRepository: reason 30m, POST /repos/*/*/transfer: deny}}\n", 1)
	p, err := policy.LoadFiles(map[string][]byte{"all.yaml": []byte(doc)})
	if err != nil {
		t.Fatal(err)
	}
	var all, as bytes.Buffer
	printPolicy(p, &all)
	if want := "    grants:\n      github/agent:\n        default: free\n        POST /graphql createRepository: reason 30m\n        POST /orgs/*/repos: command\n        POST /repos/*/*/transfer: deny\n"; !strings.Contains(all.String(), want) {
		t.Fatalf("policy show:\n%s\nwant\n%s", all.String(), want)
	}
	if err := showPolicyAs(p, "coding", &as); err != nil {
		t.Fatal(err)
	}
	if want := "api.github.com: gateway token in Authorization → github/agent; ask: agent asks before POST /graphql createRepository (reason 30m), POST /orgs/*/repos (command); deny: agent refuses POST /repos/*/*/transfer\n"; !strings.Contains(as.String(), want) {
		t.Fatalf("--as coding:\n%s\nwant\n%s", as.String(), want)
	}
}

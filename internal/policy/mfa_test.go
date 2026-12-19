package policy

import (
	"strings"
	"testing"

	"github.com/glebglazov/vakhter/internal/secrets"
)

const mfaPolicy = `sources:
  personal: {kind: 1password, read_by: owner, account: my.1password.com}
tools:
  aws-admin:
    kind: aws
    secrets:
      tds:
        source: personal
        reference: op://TDS/aws/secret access key
        access_key_id: AKIAEXAMPLEKEYID0001
        duration: 15m
        mfa:
          serial: arn:aws:iam::412041701469:mfa/1Password
          reference: op://TDS/aws-mfa/one-time password
callers:
  gleb: {kind: human, grants: {aws-admin: tds}, approvals: {aws-admin/tds: 15m}}
`

func TestAnAWSSecretWithMFALoadsItsSeedFromTheSecretsSource(t *testing.T) {
	p := parse(t, mfaPolicy)
	key := p.Tools[0].AWS["tds"]
	if key.Call() != "GetSessionToken" || !key.HasMFA() || key.MFA.Serial != "arn:aws:iam::412041701469:mfa/1Password" {
		t.Fatalf("%+v", key)
	}
	locs := p.GrantedLocations()
	seed := locs[SecretID{Tool: "aws-admin", Name: "tds", Part: secrets.MFASeed}]
	if len(locs) != 2 || seed.Reference != "op://TDS/aws-mfa/one-time password" || seed.Source.Name != "personal" || seed.Source.ReadBy != secrets.ByOwner {
		t.Fatalf("%v", locs)
	}
	files, err := Files(p)
	if err != nil {
		t.Fatal(err)
	}
	if back, err := LoadFiles(files); err != nil || !Equal(back, p) {
		t.Fatalf("written and read back: %v\n%s", err, files["policy.yaml"])
	}
}

func TestAnAWSSecretWithMFARejects(t *testing.T) {
	cases := map[string]struct {
		pairs []string
		want  string
	}{
		"a role": {[]string{"        duration: 15m\n", "        duration: 15m\n        role_arn: arn:aws:iam::123456789012:role/admin\n"},
			"secret tds: mfa: is for GetSessionToken, and a secret with a role_arn gets AssumeRole"},
		"a session policy": {[]string{"        duration: 15m\n", "        duration: 15m\n        session_policy: [{Effect: Allow, Action: s3:GetObject, Resource: '*'}]\n"},
			"mfa: is for GetSessionToken, and a secret with a session_policy gets GetFederationToken"},
		"a role as serial":   {[]string{"mfa/1Password", "role/admin"}, "mfa: serial: must be the ARN of an IAM MFA device"},
		"a short account":    {[]string{"412041701469", "4120"}, "mfa: serial: must be the ARN"},
		"no seed reference":  {[]string{"          reference: op://TDS/aws-mfa/one-time password\n", ""}, "mfa: reference: is required"},
		"not a 1P reference": {[]string{"op://TDS/aws-mfa", "TDS/aws-mfa"}, "secret tds: mfa: reference: a 1Password reference starts with op://"},
		"no approval": {[]string{", approvals: {aws-admin/tds: 15m}", ""},
			"caller gleb: grant aws-admin/tds: secret tds of tool aws-admin (p.yaml) has mfa, so the grant needs an approval on use"},
		"an approval of the seed": {[]string{"approvals: {aws-admin/tds: 15m}", "approvals: {aws-admin/tds: 15m, aws-admin/tds/mfa: 15m}"},
			"aws-admin/tds/mfa is not a grant of this caller"},
		"an agent with no approval": {[]string{"gleb: {kind: human,", "gleb: {kind: agent,", ", approvals: {aws-admin/tds: 15m}", ""},
			"a caller of kind agent may use an aws secret only with a session_policy or an approval on use"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := LoadFiles(map[string][]byte{"p.yaml": []byte(edit(t, mfaPolicy, c.pairs...))})
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want an error with %q, got %v", c.want, err)
			}
		})
	}
	if _, err := LoadFiles(map[string][]byte{"p.yaml": []byte(edit(t, mfaPolicy, "gleb: {kind: human,", "gleb: {kind: agent,"))}); err != nil {
		t.Fatalf("an agent grant to a secret with mfa and an approval on use does not load: %v", err)
	}
	http := "tools:\n a: {hosts: [x.com], header: Authorization, secrets: {s: {reference: op://a/b/c, mfa: {serial: 'arn:aws:iam::123456789012:mfa/x', reference: op://a/b/d}}}}\n"
	if _, err := LoadFiles(map[string][]byte{"a.yaml": []byte(http)}); err == nil || !strings.Contains(err.Error(), "mfa is for tools of kind aws") {
		t.Fatalf("mfa on an http tool: %v", err)
	}
}

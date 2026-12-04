package control

import (
	"strings"
	"testing"

	"github.com/glebglazov/vakhter/internal/secrets"
)

const mfaPolicy = `
sources:
  personal: {kind: 1password, account: my.1password.com, read_by: owner}
tools:
  aws-admin:
    kind: aws
    secrets:
      tds:
        reference: op://TDS/aws/secret access key
        access_key_id: AKIAEXAMPLEKEYID0001
        mfa:
          serial: arn:aws:iam::412041701469:mfa/1Password
          reference: op://TDS/aws-mfa/one-time password
callers:
  gleb: {kind: human, grants: {aws-admin: tds}, approvals: {aws-admin/tds: 15m}}
`

func TestTheMFASeedLoadsAsASecondValueOfItsSecretAndASeedThatGivesNoCodeIsRefused(t *testing.T) {
	r := newRig(t, map[string]string{"all.yaml": mfaPolicy}, func(c *Config) { c.Resolve = (&readLog{}).resolve })
	needs := r.needs(NeedsArgs{})
	if len(needs.Sources) != 1 || len(needs.Sources[0].Needs) != 2 ||
		needs.Sources[0].Needs[1] != (Need{ID: "aws-admin/tds/mfa", Reference: "op://TDS/aws-mfa/one-time password"}) {
		t.Fatalf("needs: %+v", needs)
	}
	seed := secrets.ID{Tool: "aws-admin", Name: "tds", Part: secrets.MFASeed}
	const badSeed = "otpauth://totp/AWS?secret=GEZDGNBVGY3TQOJQ&digits=8"
	key := LoadValue{Source: "personal", Reference: "op://TDS/aws/secret access key", Value: "aws-secret-key"}
	res, _ := r.load(t, LoadArgs{Values: []LoadValue{key, {Source: "personal", Reference: "op://TDS/aws-mfa/one-time password", Value: badSeed}}})
	if res.Loaded["personal"] != 1 || len(res.Failed) != 1 ||
		!strings.HasPrefix(res.Failed[0], "aws-admin/tds/mfa (op://TDS/aws-mfa/one-time password in personal): the otpauth URI has digits=8") ||
		strings.Contains(res.Failed[0], "GEZDGNBVGY3TQOJQ") {
		t.Fatalf("result: %+v", res)
	}
	if _, ok := r.held(seed); ok {
		t.Fatal("a seed that gives no code is held")
	}
	const goodSeed = "otpauth://totp/AWS?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	res, _ = r.load(t, LoadArgs{Values: []LoadValue{{Source: "personal", Reference: "op://TDS/aws-mfa/one-time password", Value: goodSeed}}})
	if v, ok := r.held(seed); !ok || v != goodSeed || len(res.Failed) != 0 {
		t.Fatalf("held %v, result %+v", ok, res)
	}
}

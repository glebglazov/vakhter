package control

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/glebglazov/vakhter/internal/gatewayca"
)

// newHostPolicy adds uploads.github.com, a host that the first gateway CA of
// basePolicy does not cover.
var newHostPolicy = strings.Replace(basePolicy, "hosts: [api.github.com]", "hosts: [api.github.com, uploads.github.com]", 1)

// diskCA is the gateway CA that a gateway with these folders has on disk.
func diskCA(t *testing.T, state, public string) *gatewayca.CA {
	t.Helper()
	ca, err := gatewayca.Open(state, public)
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

// runningCA is the SHA-1 of the gateway CA that signs the leaves of the calls.
func runningCA(s *Server) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cur.CA.SHA1()
}

func TestOneProofApprovesANewHostAndMakesTheCAThatCoversIt(t *testing.T) {
	r := newRig(t, defaultFiles())
	first := diskCA(t, r.state, r.public).SHA1()
	r.stage(map[string]string{"all.yaml": newHostPolicy})
	s := r.open(r.owner, "policy.approve", nil)
	ch := s.challenge()
	if err := r.srv.Prove(ch.Nonce, r.assertion(ch.Nonce)); err != nil {
		t.Fatal(err)
	}
	res := result[StageResult](t, s)
	if !res.Applied || r.policyFile(t) != newHostPolicy {
		t.Fatalf("the policy is not applied: %+v", res)
	}
	ca := diskCA(t, r.state, r.public)
	if res.CA == nil || res.CA.NewSHA1 != ca.SHA1() || res.CA.OldSHA1 != first || res.CA.CertPath != filepath.Join(r.public, "ca.pem") {
		t.Fatalf("the result does not name the new CA and the old one: %+v", res.CA)
	}
	if err := ca.Covers([]string{"api.github.com", "uploads.github.com"}); err != nil {
		t.Fatal(err)
	}
	if runningCA(r.srv) != ca.SHA1() {
		t.Fatal("the gateway signs with the old CA")
	}
	if _, err := os.Stat(filepath.Join(r.state, "old-ca", first, "ca-key.pem")); err != nil {
		t.Fatalf("the old CA is not kept aside: %v", err)
	}
	var approved map[string]any
	for _, l := range auditLines(t, r.state) {
		if l["op"] == "policy.approve" {
			approved = l
		}
	}
	if approved == nil || !slices.Contains(anyStrings(approved["changes"]), "+sha1: "+ca.SHA1()) {
		t.Fatalf("the audit does not name the new CA: %v", approved)
	}
}

func anyStrings(v any) []string {
	var out []string
	list, _ := v.([]any)
	for _, x := range list {
		s, _ := x.(string)
		out = append(out, s)
	}
	return out
}

func TestTheApproveTextNamesTheNewCAOnlyWhenTheChangeNeedsOne(t *testing.T) {
	r := newRig(t, defaultFiles())
	r.stage(map[string]string{"all.yaml": newHostPolicy})
	text := r.open(r.owner, "policy.approve", nil).challenge().Text
	want := "--- a/gateway-ca\n+++ b/gateway-ca\n@@ -1,3 +1,4 @@\n-sha1: " + r.srv.cur.CA.SHA1() + "\n+sha1: (made after the tap)\n covers:\n   - api.github.com\n+  - uploads.github.com"
	if !strings.Contains(text, want) {
		t.Fatalf("the text does not have the diff of the CA:\n%s", text)
	}

	r = newRig(t, defaultFiles())
	r.stage(map[string]string{"all.yaml": strings.Replace(basePolicy, "grants: {github: agent}", "grants: {github: [agent, you]}", 1)})
	if text := r.open(r.owner, "policy.approve", nil).challenge().Text; strings.Contains(text, "gateway-ca") {
		t.Fatalf("a change with no new host names a CA:\n%s", text)
	}
}

func TestANewCAWaitsBesideTheOldOneUntilTheOwnerTrustsIt(t *testing.T) {
	r := newRig(t, defaultFiles(), func(c *Config) { c.CAWaits = true })
	first := runningCA(r.srv)
	r.stage(map[string]string{"all.yaml": newHostPolicy})
	res, _ := r.approve(t, ApproveArgs{})
	if !res.Applied || res.CA == nil || !res.CA.Waits || res.CA.OldSHA1 != "" || runningCA(r.srv) != first {
		t.Fatalf("%+v, and %s runs", res.CA, runningCA(r.srv))
	}
	next := func() *NextCA { return result[Status](t, r.open(r.owner, "status", nil)).NextCA }
	n := next()
	if n == nil || n.SHA1 != res.CA.NewSHA1 || !slices.Equal(n.Hosts, []string{"uploads.github.com"}) {
		t.Fatalf("status: %+v", n)
	}
	if info, err := os.Stat(filepath.Join(r.state, "next-ca", "ca-key.pem")); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the key of the CA that waits: %v %v", info, err)
	}

	// It waits through a start, and through a change with no new host.
	if err := r.srv.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	r.stage(map[string]string{"all.yaml": strings.Replace(newHostPolicy, "grants: {github: agent}", "grants: {github: [agent, you]}", 1)})
	if res, _ := r.approve(t, ApproveArgs{}); !res.Applied || res.CA != nil {
		t.Fatalf("%+v", res)
	}
	if got := next(); got == nil || got.SHA1 != n.SHA1 {
		t.Fatalf("status: %+v", got)
	}

	if got := r.open(r.owner, "ca.trust", CATrustArgs{SHA1: first}).errorText(); got == "" {
		t.Error("a CA that does not wait was taken")
	}
	done := result[CARenewResult](t, r.open(r.owner, "ca.trust", CATrustArgs{SHA1: n.SHA1}))
	if done.NewSHA1 != n.SHA1 || done.OldSHA1 != first || runningCA(r.srv) != n.SHA1 || diskCA(t, r.state, r.public).SHA1() != n.SHA1 {
		t.Fatalf("%+v, and %s runs", done, runningCA(r.srv))
	}
	if next() != nil {
		t.Error("the CA waits after the switch")
	}
	if _, err := os.Stat(filepath.Join(r.state, "next-ca", "ca-key.pem")); err == nil {
		t.Error("the key of the CA that waited is still beside")
	}
	if got := r.open(r.owner, "ca.trust", CATrustArgs{SHA1: n.SHA1}).errorText(); got == "" {
		t.Error("a second switch")
	}
}

// A stop between two writes leaves a part of the CA that waits.
func TestAPartOfACAThatWaitsStopsNothing(t *testing.T) {
	for _, broken := range []string{"no key", "no certificate", "an empty certificate"} {
		t.Run(broken, func(t *testing.T) {
			r := newRig(t, defaultFiles(), func(c *Config) { c.CAWaits = true })
			r.stage(map[string]string{"all.yaml": newHostPolicy})
			first, _ := r.approve(t, ApproveArgs{})
			key, cert := filepath.Join(r.state, "next-ca", "ca-key.pem"), filepath.Join(r.public, "next-ca", "ca.pem")
			breakIt := func() {
				t.Helper()
				var err error
				switch broken {
				case "no key":
					err = os.Remove(key)
				case "no certificate":
					err = os.Remove(cert)
				default:
					err = os.WriteFile(cert, nil, 0o644)
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			breakIt()
			if err := r.srv.Load(context.Background()); err != nil {
				t.Fatalf("the gateway does not start: %v", err)
			}
			n := result[Status](t, r.open(r.owner, "status", nil)).NextCA
			if n == nil || n.SHA1 == first.CA.NewSHA1 {
				t.Fatalf("no new CA waits: %+v", n)
			}
			breakIt()
			r.stage(map[string]string{"all.yaml": strings.Replace(newHostPolicy, "uploads.github.com", "uploads.github.com, gist.github.com", 1)})
			if res, _ := r.approve(t, ApproveArgs{}); res.CA == nil || !res.CA.Waits {
				t.Fatalf("%+v", res)
			}
		})
	}
}

func TestASignedPolicyWithANewHostRenewsTheCAOfEachGateway(t *testing.T) {
	p := newPairedPair(t)
	next := strings.Replace(p.next, "tools:\n", "tools:\n  github:\n    hosts: [api.github.com]\n    header: Authorization\n    secrets:\n      agent: {reference: op://TDS/github/token, gateways: [macbook-tds-1, hetzner-workbench]}\n", 1)
	before := map[*rig]string{}
	for _, r := range []*rig{p.mac, p.hz} {
		before[r] = diskCA(t, r.state, r.public).SHA1()
	}
	p.mustApprove(1, next)
	eventually(t, "hetzner-workbench applies the signed policy", func() bool { return p.hz.show().Version.Runs == 1 })
	for name, r := range map[string]*rig{"Mac": p.mac, "hetzner-workbench": p.hz} {
		ca := diskCA(t, r.state, r.public)
		if ca.SHA1() == before[r] || runningCA(r.srv) != ca.SHA1() {
			t.Fatalf("%s: no new CA runs", name)
		}
		if err := ca.Covers([]string{"api.github.com"}); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	var taken map[string]any
	for _, l := range auditLines(t, p.hz.state) {
		if l["op"] == "policy.signed" && l["outcome"] == "reloaded" {
			taken = l
		}
	}
	if taken == nil || !slices.Contains(anyStrings(taken["changes"]), "+sha1: "+runningCA(p.hz.srv)) {
		t.Fatalf("the audit of hetzner-workbench does not name its new CA: %v", taken)
	}
}

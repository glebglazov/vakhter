package policy

import (
	"slices"
	"strings"
	"testing"
)

// gatewaysPolicy is withAWS with aws/tds on awsGateways, github/work on the
// Mac and hetzner-workbench, and agent2 granted both, aws/tds with an
// approval on use.
func gatewaysPolicy(t *testing.T, awsGateways string) string {
	t.Helper()
	return edit(t, withAWS,
		"        duration: 1h\n", "        duration: 1h\n        gateways: "+awsGateways+"\n",
		"      work: op://Gateway/github-work/token\n", "      work: {reference: op://Gateway/github-work/token, gateways: [macbook-tds-1, hetzner-workbench]}\n",
		"grants: {aws: tds}}", "grants: {aws: tds, github: work}, ask: {aws/tds: 15m}}",
	)
}

func TestASecretLoadsOnlyOnTheGatewaysThatItLists(t *testing.T) {
	p := parse(t, gatewaysPolicy(t, "[macbook-tds-1]"))

	if mac := p.OnGateway("macbook-tds-1"); !Equal(mac, p) {
		t.Fatalf("the Mac lost a secret that is for it: %+v", mac)
	}
	hz := p.OnGateway("hetzner-workbench")
	if _, ok := hz.Tool("aws"); ok {
		t.Fatal("hetzner-workbench serves the aws tool, whose one secret is only for the Mac")
	}
	if gh, _ := hz.Tool("github"); len(gh.Secrets) != 2 {
		t.Fatalf("github on hetzner-workbench: %+v", gh.Secrets)
	}
	agent2, _ := hz.Caller("agent2")
	if !slices.Equal(agent2.SecretNames("github"), []string{"work"}) || len(agent2.Grants) != 1 || len(approvalsOf(agent2)) != 0 {
		t.Fatalf("agent2 on hetzner-workbench: grants %v approvals %v", agent2.Grants, approvalsOf(agent2))
	}
	if other := p.OnGateway("zavod"); func() bool { gh, _ := other.Tool("github"); _, ok := gh.Secrets["work"]; return ok }() {
		t.Fatal("a gateway that no list names got github/work")
	}
	if !Equal(p, parse(t, gatewaysPolicy(t, "[macbook-tds-1]"))) {
		t.Fatal("OnGateway changed the policy that it read")
	}
}

func TestTheGatewaysOfASecretGoBackToFiles(t *testing.T) {
	p := parse(t, gatewaysPolicy(t, "[macbook-tds-1]"))
	files, err := Files(p)
	if err != nil {
		t.Fatal(err)
	}
	back, err := LoadFiles(files)
	if err != nil {
		t.Fatal(err)
	}
	if !Equal(back, p) {
		t.Fatalf("got %+v\nwant %+v\n%s", back, p, files["p.yaml"])
	}
}

func TestAddingAGatewayToASecretIsAnAdditionOnEachGateway(t *testing.T) {
	old := parse(t, gatewaysPolicy(t, "[macbook-tds-1]"))
	next := parse(t, gatewaysPolicy(t, "[macbook-tds-1, hetzner-workbench]"))

	// The Mac may be the gateway that sends the secret to hetzner-workbench.
	macOld, macNext := old.Holds("macbook-tds-1"), next.Holds("macbook-tds-1")
	if !Equal(Meet(macOld, macNext), macOld) {
		t.Fatal("the Mac gives the secret to one more gateway with no proof")
	}
	hzOld, hzNext := old.OnGateway("hetzner-workbench"), next.OnGateway("hetzner-workbench")
	if hz := waits(t, hzOld, hzNext); !hasLines(hz, "+  aws:", "+        reference: op://TDS/aws/secret_access_key") {
		t.Fatalf("on hetzner-workbench the aws secret must wait for a proof:\n%s", strings.Join(hz, "\n"))
	}
	if back := waits(t, hzNext, hzOld); len(back) != 0 || len(applied(t, hzNext, hzOld)) == 0 {
		t.Fatalf("taking hetzner-workbench out is a removal there:\n%s", strings.Join(back, "\n"))
	}
}

func TestTheMeetKeepsASecretOnlyForTheGatewaysOfBothPolicies(t *testing.T) {
	const all = "" // no list: every gateway
	with := func(list string) Policy {
		if list == all {
			return parse(t, strings.Replace(gatewaysPolicy(t, "[a]"), "        gateways: [a]\n", "", 1))
		}
		return parse(t, gatewaysPolicy(t, list))
	}
	for _, c := range []struct {
		old, next string
		want      []string // nil: no list
		gone      bool
	}{
		{old: "[a]", next: "[a, b]", want: []string{"a"}},
		{old: "[a, b]", next: "[a]", want: []string{"a"}},
		{old: "[a, b]", next: "[b, c]", want: []string{"b"}},
		{old: "[a, b]", next: "[b, a]", want: []string{"a", "b"}},
		{old: "[a]", next: "[b]", gone: true}, // an empty list would mean every gateway
		{old: "[a]", next: all, want: []string{"a"}},
		{old: all, next: "[a]", want: []string{"a"}},
		{old: all, next: all},
	} {
		aws, ok := Meet(with(c.old), with(c.next)).Tool("aws")
		if ok == c.gone || !slices.Equal(aws.Gateways["tds"], c.want) {
			t.Errorf("%q to %q: kept %v for %v, want %v", c.old, c.next, ok, aws.Gateways["tds"], c.want)
		}
	}
}

func TestAGatewaysListMustNameGateways(t *testing.T) {
	for list, want := range map[string]string{
		"[]":                                "at least one gateway",
		"[Macbook]":                         "is not a gateway name",
		"[macbook-tds-1.tail7b22fc.ts.net]": "is not a gateway name",
		"[macbook-tds-1, macbook-tds-1]":    "listed twice",
	} {
		_, err := LoadFiles(map[string][]byte{"p.yaml": []byte(gatewaysPolicy(t, list))})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("gateways: %s: got %v, want %q", list, err, want)
		}
	}
}

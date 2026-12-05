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
		"grants: {aws: tds}}", "grants: {aws: tds, github: work}, approvals: {aws/tds: 15m}}",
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
	if !slices.Equal(agent2.Grants["github"], []string{"work"}) || len(agent2.Grants) != 1 || len(agent2.Approvals) != 0 {
		t.Fatalf("agent2 on hetzner-workbench: grants %v approvals %v", agent2.Grants, agent2.Approvals)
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

func TestAddingAGatewayToASecretWaitsOnlyOnThatGateway(t *testing.T) {
	old := parse(t, gatewaysPolicy(t, "[macbook-tds-1]"))
	next := parse(t, gatewaysPolicy(t, "[macbook-tds-1, hetzner-workbench]"))

	mac := Meet(old.OnGateway("macbook-tds-1"), next.OnGateway("macbook-tds-1"))
	if !Equal(mac, next.OnGateway("macbook-tds-1")) {
		t.Fatal("on the Mac the change gives no right, so it must apply at once")
	}
	hz := Compare(old.OnGateway("hetzner-workbench"), next.OnGateway("hetzner-workbench"))
	if !slices.ContainsFunc(hz.Additions, func(a string) bool { return strings.Contains(a, "tool aws") }) {
		t.Fatalf("on hetzner-workbench the aws secret must wait for a proof: %+v", hz)
	}
	back := Compare(next.OnGateway("hetzner-workbench"), old.OnGateway("hetzner-workbench"))
	if len(back.Additions) != 0 || len(back.Removals) == 0 {
		t.Fatalf("taking hetzner-workbench out is a removal there: %+v", back)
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

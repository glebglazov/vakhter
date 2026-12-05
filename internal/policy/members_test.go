package policy

import (
	"slices"
	"strings"
	"testing"
)

const (
	key1 = "ed25519:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
	key2 = "ed25519:AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="
	key3 = "ed25519:AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM="
)

// withMembers is base with the Mac and hetzner-workbench, which gets its
// owner secrets from the Mac.
var withMembers = `gateways:
  macbook-tds-1: {key: ` + key1 + `}
  hetzner-workbench: {key: ` + key2 + `, secrets_from: macbook-tds-1}
` + base

func memberPairs(t *testing.T) []pair {
	return []pair{
		{name: "gateways added", old: base, next: withMembers,
			additions: []string{"+gateway hetzner-workbench (key " + key2 + ")", "+gateway macbook-tds-1 (key " + key1 + ")"}},
		{name: "gateways removed", old: withMembers, next: base,
			removals: []string{"-gateway hetzner-workbench", "-gateway macbook-tds-1"}},
		{name: "key changed", old: withMembers, next: edit(t, withMembers, key2, key3),
			additions: []string{"~gateway hetzner-workbench: key " + key2 + " -> " + key3}},
		{name: "secrets_from taken away", old: withMembers, next: edit(t, withMembers, ", secrets_from: macbook-tds-1", ""),
			removals: []string{"~gateway hetzner-workbench: secrets_from macbook-tds-1 -> none"}},
		{name: "secrets_from given", old: edit(t, withMembers, ", secrets_from: macbook-tds-1", ""), next: withMembers,
			additions: []string{"~gateway hetzner-workbench: secrets_from none -> macbook-tds-1"}},
		{name: "owner load refused", old: withMembers, next: edit(t, withMembers, "secrets_from: macbook-tds-1", "secrets_from: macbook-tds-1, owner_load: refused"),
			removals: []string{"~gateway hetzner-workbench: owner_load allowed -> refused"}},
		{name: "owner load allowed again", old: edit(t, withMembers, "secrets_from: macbook-tds-1", "secrets_from: macbook-tds-1, owner_load: refused"), next: withMembers,
			additions: []string{"~gateway hetzner-workbench: owner_load refused -> allowed"}},
		{name: "the source of secrets leaves the gateways", old: withMembers,
			next:      edit(t, withMembers, "  macbook-tds-1: {key: "+key1+"}\n", "  zavod: {key: "+key1+"}\n", "secrets_from: macbook-tds-1", "secrets_from: zavod"),
			removals:  []string{"-gateway macbook-tds-1"},
			additions: []string{"+gateway zavod (key " + key1 + ")", "~gateway hetzner-workbench: secrets_from macbook-tds-1 -> zavod"}},
	}
}

func TestTheGatewaysOfThePolicyReadBackFromFiles(t *testing.T) {
	p := parse(t, edit(t, withMembers, "secrets_from: macbook-tds-1", "secrets_from: macbook-tds-1, owner_load: refused"))
	hz, ok := p.Member("hetzner-workbench")
	if !ok || hz.Key.String() != key2 || hz.SecretsFrom != "macbook-tds-1" || hz.OwnerLoad != OwnerLoadRefused {
		t.Fatalf("%+v", hz)
	}
	if mac, _ := p.Member("macbook-tds-1"); mac.OwnerLoad != OwnerLoadAllowed {
		t.Fatalf("owner_load with no word is %q", mac.OwnerLoad)
	}
	if got := p.RelayedTo("macbook-tds-1"); !slices.Equal(got, []string{"hetzner-workbench"}) {
		t.Fatalf("RelayedTo = %v", got)
	}
	files, err := Files(p)
	if err != nil {
		t.Fatal(err)
	}
	back, err := LoadFiles(files)
	if err != nil || !Equal(back, p) {
		t.Fatalf("%v\n%+v", err, back.Members)
	}
}

func TestAWrongGatewayEntryIsRefused(t *testing.T) {
	for _, c := range []struct{ name, doc, want string }{
		{"bad key", edit(t, withMembers, key1, "ssh-ed25519 AAAA"), "macbook-tds-1: key"},
		{"bad name", edit(t, withMembers, "  macbook-tds-1:", "  Macbook_1:", "secrets_from: macbook-tds-1", "secrets_from: Macbook_1"), "not a gateway name"},
		{"unlisted source", edit(t, withMembers, "secrets_from: macbook-tds-1", "secrets_from: zavod"), "zavod is not in gateways"},
		{"itself", edit(t, withMembers, "secrets_from: macbook-tds-1", "secrets_from: hetzner-workbench"), "names the gateway itself"},
		{"chain", edit(t, withMembers, "{key: "+key1+"}", "{key: "+key1+", secrets_from: zavod}\n  zavod: {key: "+key3+"}"), "a chain is not allowed"},
		{"refused with no source", edit(t, withMembers, "{key: "+key1+"}", "{key: "+key1+", owner_load: refused}"), "needs secrets_from"},
		{"bad owner_load", edit(t, withMembers, "secrets_from: macbook-tds-1", "secrets_from: macbook-tds-1, owner_load: sometimes"), "allowed or refused"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := LoadFiles(map[string][]byte{"p.yaml": []byte(c.doc)})
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
		})
	}
	_, err := LoadFiles(map[string][]byte{
		"a.yaml": []byte("gateways:\n  macbook-tds-1: {key: " + key1 + "}\n"),
		"b.yaml": []byte(withMembers),
	})
	if err == nil || !strings.Contains(err.Error(), "gateway macbook-tds-1 is in a.yaml and b.yaml") {
		t.Fatalf("a gateway in two files: %v", err)
	}
}

func TestASecretMayNameOnlyAListedGateway(t *testing.T) {
	doc := edit(t, withMembers, "      work: op://Gateway/github-work/token\n", "      work: {reference: op://Gateway/github-work/token, gateways: [macbok-tds-1]}\n")
	if err := parse(t, doc).CheckGatewayNames(); err == nil || !strings.Contains(err.Error(), "gateway macbok-tds-1 is not in gateways") {
		t.Fatalf("err = %v", err)
	}
	unlisted := edit(t, base, "      work: op://Gateway/github-work/token\n", "      work: {reference: op://Gateway/github-work/token, gateways: [macbok-tds-1]}\n")
	if err := parse(t, unlisted).CheckGatewayNames(); err != nil {
		t.Fatalf("a policy with no gateways: key must take any name: %v", err)
	}
}

func TestAGatewayHoldsTheOwnerSecretsOfTheGatewaysThatItSendsTo(t *testing.T) {
	doc := edit(t, strings.Replace(withMembers, "tools:", "sources:\n  personal: {kind: 1password, read_by: owner, account: my.1password.com}\n  work: {kind: 1password, read_by: gateway, account: work.1password.com}\ntools:", 1),
		"      work: op://Gateway/github-work/token\n", "      work: {reference: op://Gateway/github-work/token, source: personal, gateways: [hetzner-workbench]}\n",
		"      agent: op://Gateway/github-agent/token\n", "      agent: {reference: op://Gateway/github-agent/token, source: work, gateways: [hetzner-workbench]}\n",
	)
	p := parse(t, doc)
	mac := p.Holds("macbook-tds-1")
	gh, _ := mac.Tool("github")
	if _, ok := gh.Secrets["work"]; !ok {
		t.Fatal("the Mac does not hold github/work, an owner secret that only hetzner-workbench serves")
	}
	if _, ok := gh.Secrets["agent"]; ok {
		t.Fatal("the Mac holds github/agent, which hetzner-workbench reads itself")
	}
	if served, _ := mac.OnGateway("macbook-tds-1").Tool("github"); len(served.Secrets) != 0 {
		t.Fatalf("the Mac serves %v", served.Secrets)
	}
	if hz := p.Holds("hetzner-workbench"); !Equal(hz, p.OnGateway("hetzner-workbench")) {
		t.Fatal("a gateway that sends to no one holds more than it serves")
	}
}

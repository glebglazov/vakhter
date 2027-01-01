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

// withLeads is base with two lead gateways and hetzner-workbench.
var withLeads = `gateways:
  macbook-tds-1: {key: ` + key1 + `, role: lead}
  macbook-tds-2: {key: ` + key3 + `, role: lead}
  hetzner-workbench: {key: ` + key2 + `}
` + base

func memberPairs(t *testing.T) []pair {
	return []pair{
		{name: "a second lead given", old: edit(t, withLeads, key3+", role: lead", key3), next: withLeads,
			adds: true},
		{name: "a second lead taken away", old: withLeads, next: edit(t, withLeads, key3+", role: lead", key3),
			removes: true},
		{name: "gateways added", old: base, next: withMembers,
			adds: true},
		{name: "gateways removed", old: withMembers, next: base,
			removes: true},
		{name: "key changed", old: withMembers, next: edit(t, withMembers, key2, key3),
			adds: true},
		{name: "secrets_from taken away", old: withMembers, next: edit(t, withMembers, ", secrets_from: macbook-tds-1", ""),
			removes: true},
		{name: "secrets_from given", old: edit(t, withMembers, ", secrets_from: macbook-tds-1", ""), next: withMembers,
			adds: true},
		{name: "owner load refused", old: withMembers, next: edit(t, withMembers, "secrets_from: macbook-tds-1", "secrets_from: macbook-tds-1, owner_load: refused"),
			removes: true},
		{name: "owner load allowed again", old: edit(t, withMembers, "secrets_from: macbook-tds-1", "secrets_from: macbook-tds-1, owner_load: refused"), next: withMembers,
			adds: true},
		{name: "a notice hub given", old: withMembers, next: withHub(t),
			adds: true},
		{name: "a notice hub taken away", old: withHub(t), next: withMembers,
			removes: true},
		{name: "one notice hub for every gateway given", old: withMembers, next: "gateway: {notices_to: hetzner-workbench}\n" + withMembers,
			adds: true},
		{name: "one notice hub for every gateway taken away", old: "gateway: {notices_to: hetzner-workbench}\n" + withMembers, next: withMembers,
			removes: true},
		{name: "proofs of one gateway given", old: withMembers, next: edit(t, withMembers, "macbook-tds-1: {key: "+key1+"}", "macbook-tds-1: {key: "+key1+", proofs: [passkey]}"), adds: true},
		{name: "the source of secrets leaves the gateways", old: withMembers,
			next:    edit(t, withMembers, "  macbook-tds-1: {key: "+key1+"}\n", "  zavod: {key: "+key1+"}\n", "secrets_from: macbook-tds-1", "secrets_from: zavod"),
			removes: true,
			adds:    true},
	}
}

// withHub is withMembers where the Mac sends its notices through
// hetzner-workbench.
func withHub(t *testing.T) string {
	return edit(t, withMembers, "macbook-tds-1: {key: "+key1+"}", "macbook-tds-1: {key: "+key1+", notices_to: hetzner-workbench}")
}

func TestTheNoticeHubReadsBackAndAMeetDropsAHubThatNextTakesAway(t *testing.T) {
	p := parse(t, withHub(t))
	if mac, _ := p.Member("macbook-tds-1"); mac.NoticesTo != "hetzner-workbench" {
		t.Fatalf("%+v", mac)
	}
	files, err := Files(p)
	if err != nil {
		t.Fatal(err)
	}
	if back, err := LoadFiles(files); err != nil || !Equal(back, p) {
		t.Fatalf("%v\n%+v", err, back.Members)
	}
	gone := Meet(p, parse(t, edit(t, withHub(t), "notices_to: hetzner-workbench", "notices_to: zavod", "  hetzner-workbench: {key: "+key2+", secrets_from: macbook-tds-1}\n", "  zavod: {key: "+key3+"}\n")))
	if mac, _ := gone.Member("macbook-tds-1"); mac.NoticesTo != "" {
		t.Fatalf("the meet keeps a hub that is not in gateways: %+v", mac)
	}
	changed := Meet(p, parse(t, edit(t, withHub(t), "notices_to: hetzner-workbench", "notices_to: zavod}\n  zavod: {key: "+key3)))
	if mac, _ := changed.Member("macbook-tds-1"); mac.NoticesTo != "hetzner-workbench" {
		t.Fatalf("a changed hub applied before its approval: %+v", mac)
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
		{"another role", edit(t, withLeads, "role: lead}\n  hetz", "role: root}\n  hetz"), "role must be lead"},
		{"a lead and a source", edit(t, withLeads, key2, key2+", secrets_from: macbook-tds-1"), "secrets_from does not go with role: lead"},
		{"no load on a lead", edit(t, withLeads, key1+", role: lead", key1+", role: lead, owner_load: refused"), "does not go with role: lead"},
		{"bad key", edit(t, withMembers, key1, "ssh-ed25519 AAAA"), "macbook-tds-1: key"},
		{"bad name", edit(t, withMembers, "  macbook-tds-1:", "  Macbook_1:", "secrets_from: macbook-tds-1", "secrets_from: Macbook_1"), "not a gateway name"},
		{"unlisted source", edit(t, withMembers, "secrets_from: macbook-tds-1", "secrets_from: zavod"), "zavod is not in gateways"},
		{"itself", edit(t, withMembers, "secrets_from: macbook-tds-1", "secrets_from: hetzner-workbench"), "names the gateway itself"},
		{"chain", edit(t, withMembers, "{key: "+key1+"}", "{key: "+key1+", secrets_from: zavod}\n  zavod: {key: "+key3+"}"), "a chain is not allowed"},
		{"refused with no source", edit(t, withMembers, "{key: "+key1+"}", "{key: "+key1+", owner_load: refused}"), "needs secrets_from"},
		{"hub not listed", edit(t, withHub(t), "notices_to: hetzner-workbench", "notices_to: zavod"), "notices_to: zavod is not in gateways"},
		{"hub is itself", edit(t, withHub(t), "notices_to: hetzner-workbench", "notices_to: macbook-tds-1"), "notices_to names the gateway itself"},
		{"hub chain", edit(t, withHub(t), "secrets_from: macbook-tds-1}", "secrets_from: macbook-tds-1, notices_to: zavod}\n  zavod: {key: "+key3+"}"), "notices_to: hetzner-workbench sends its own notices to zavod, and a chain is not allowed"},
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

func TestWithTwoGatewaysEachSecretNamesItsGateways(t *testing.T) {
	err := parse(t, withMembers).CheckGatewayNames()
	if err == nil {
		t.Fatal("a policy with two gateways took secrets with no gateways list")
	}
	for _, want := range []string{"github/agent", "github/work", "hetzner-workbench, macbook-tds-1"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error does not name %s: %v", want, err)
		}
	}
	one := edit(t, withMembers, "  hetzner-workbench: {key: "+key2+", secrets_from: macbook-tds-1}\n", "")
	if err := parse(t, one).CheckGatewayNames(); err != nil {
		t.Fatalf("a policy with one gateway needs no lists: %v", err)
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

func TestTheWordTouchIDStillLoadsAndTheOwnerHearsToRemoveIt(t *testing.T) {
	doc := "gateway: {proofs: [passkey, touch_id]}\n" + edit(t, withMembers, "macbook-tds-1: {key: "+key1+"}", "macbook-tds-1: {key: "+key1+", proofs: [touch_id]}")
	mac := parse(t, doc).Holds("macbook-tds-1")
	if !slices.Equal(mac.Gateway.Proofs, []ProofKind{Passkey}) {
		t.Fatalf("the Mac runs with %v", mac.Gateway.Proofs)
	}
	got := strings.Join(Deprecations(map[string][]byte{"p.yaml": []byte(doc)}), "\n")
	for _, want := range []string{"policy p.yaml: gateway: proofs: touch_id", "policy p.yaml: gateways: macbook-tds-1: proofs: touch_id"} {
		if !strings.Contains(got, want) {
			t.Errorf("no warning %q in:\n%s", want, got)
		}
	}
	_, err := LoadFiles(map[string][]byte{"p.yaml": []byte(edit(t, doc, "proofs: [touch_id]", "proofs: [face_id]"))})
	if err == nil || !strings.Contains(err.Error(), "gateways: macbook-tds-1: proof must be") {
		t.Fatalf("err = %v", err)
	}
}

func TestOneLineNamesTheNoticeHubOfEveryGateway(t *testing.T) {
	line := func(hub string) string { return "gateway: {notices_to: " + hub + "}\n" }
	with := func(doc string) string { return line("hetzner-workbench") + doc }
	p := parse(t, with(withMembers))
	for name, want := range map[string]string{"macbook-tds-1": "hetzner-workbench", "only-on-the-roster": "hetzner-workbench", "hetzner-workbench": ""} {
		if got := p.NoticeHub(name); got != want {
			t.Errorf("the hub of %s is %q, want %q", name, got, want)
		}
		if got := p.Holds("macbook-tds-1").NoticeHub(name); got != want {
			t.Errorf("in the part of one gateway, the hub of %s is %q, want %q", name, got, want)
		}
	}
	files, err := Files(p)
	if err != nil {
		t.Fatal(err)
	}
	if back, err := LoadFiles(files); err != nil || !Equal(back, p) {
		t.Fatalf("%v\n%+v", err, back.Gateway)
	}
	for name, doc := range map[string]string{
		"both forms":       with(withHub(t)),
		"a hub not listed": line("zavod") + withMembers,
	} {
		if _, err := LoadFiles(map[string][]byte{"p.yaml": []byte(doc)}); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if got := Meet(parse(t, withMembers), p).Gateway.NoticesTo; got != "" {
		t.Errorf("a new hub applied before its approval: %q", got)
	}
	if got := Meet(p, parse(t, withMembers)).Gateway.NoticesTo; got != "" {
		t.Errorf("a hub taken away stayed: %q", got)
	}
	other := line("zavod") + edit(t, withMembers, "  hetzner-workbench: {key: "+key2+", secrets_from: macbook-tds-1}\n", "  zavod: {key: "+key3+"}\n")
	if got := Meet(p, parse(t, other)).Gateway.NoticesTo; got != "" {
		t.Errorf("the meet keeps a hub that is not in gateways: %q", got)
	}
}

func TestEachLeadSendsToEveryOtherGateway(t *testing.T) {
	p := parse(t, withLeads)
	for to, want := range map[string][]string{
		"hetzner-workbench": {"macbook-tds-1", "macbook-tds-2"},
		"macbook-tds-1":     {"macbook-tds-2"},
		"macbook-tds-2":     {"macbook-tds-1"},
		"zavod":             nil, // not in gateways
	} {
		if got := p.Senders(to); !slices.Equal(got, want) {
			t.Errorf("Senders(%s) = %v, want %v", to, got, want)
		}
	}
	if got := p.RelayedTo("hetzner-workbench"); got != nil {
		t.Errorf("a gateway that is no lead sends to %v", got)
	}
}

func TestWithALeadTheOwnerLoadsOnlyOnALead(t *testing.T) {
	load := func(doc, name string) OwnerLoad {
		p := parse(t, doc)
		m, _ := p.Member(name)
		files, err := Files(p)
		if err != nil {
			t.Fatal(err)
		}
		if back, err := LoadFiles(files); err != nil || !Equal(back, p) {
			t.Fatalf("it does not read back: %v\n%+v", err, back.Members)
		}
		return m.OwnerLoad
	}
	if load(withLeads, "macbook-tds-1") != OwnerLoadAllowed || load(withLeads, "hetzner-workbench") != OwnerLoadRefused {
		t.Error("a load is not allowed on the lead, or is allowed on the other gateway")
	}
	if load(edit(t, withLeads, key2, key2+", owner_load: allowed"), "hetzner-workbench") != OwnerLoadAllowed {
		t.Error("the policy cannot allow a load on a gateway that is no lead")
	}
}

// Another gateway takes the role from each lead. The leads stay until the
// approval, and the policy of that time must load.
func TestAMeetWithOtherLeadsLoads(t *testing.T) {
	old := parse(t, withLeads)
	next := parse(t, edit(t, strings.ReplaceAll(withLeads, ", role: lead", ""), key2, key2+", role: lead"))
	met := Meet(old, next)
	files, err := Files(met)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFiles(files); err != nil {
		t.Errorf("the leads are %v: %v", met.Leads(), err)
	}
}

// While the change to leads waits for its approval, the sender of before goes on.
func TestTheSenderStaysWhileTheChangeToLeadsWaits(t *testing.T) {
	leads := edit(t, withLeads, "  macbook-tds-2: {key: "+key3+", role: lead}\n", "")
	for name, c := range map[string]struct{ old, next string }{
		"to leads":   {withMembers, leads},
		"from leads": {leads, withMembers},
	} {
		if got := Meet(parse(t, c.old), parse(t, c.next)).Senders("hetzner-workbench"); !slices.Equal(got, []string{"macbook-tds-1"}) {
			t.Errorf("%s: the senders while it waits: %v", name, got)
		}
	}
	two := Meet(parse(t, withMembers), parse(t, withLeads))
	if got := two.Senders("hetzner-workbench"); !slices.Equal(got, []string{"macbook-tds-1"}) {
		t.Errorf("a new lead sends before its approval: %v", got)
	}
	other := edit(t, leads, key1+", role: lead", key1, key2, key2+", role: lead")
	if got := Meet(parse(t, leads), parse(t, other)).Leads(); !slices.Equal(got, []string{"macbook-tds-1"}) {
		t.Errorf("the leads while another one waits: %v", got)
	}
}

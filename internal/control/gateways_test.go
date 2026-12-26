package control

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/glebglazov/vakhter/internal/secrets"
)

// onlyOnMac is basePolicy with github/you only on the gateway macbook-tds-1.
var onlyOnMac = strings.Replace(basePolicy,
	"you: op://Gateway/github-you/token",
	"you: {reference: op://Gateway/github-you/token, gateways: [macbook-tds-1]}", 1)

func TestAGatewayLoadsOnlyTheSecretsThatAreForIt(t *testing.T) {
	var mu sync.Mutex
	var read []string
	r := newRig(t, map[string]string{"all.yaml": onlyOnMac}, func(c *Config) {
		c.Name = "hetzner-workbench"
		c.Resolve = func(_ context.Context, at secrets.Location) (string, error) {
			mu.Lock()
			defer mu.Unlock()
			read = append(read, string(at.Reference))
			return "v", nil
		}
	})
	mu.Lock()
	if slices.Contains(read, "op://Gateway/github-you/token") || !slices.Contains(read, "op://Gateway/github-agent/token") {
		t.Fatalf("hetzner-workbench read %v", read)
	}
	mu.Unlock()
	if gleb, _ := r.show().Running.Caller("gleb"); len(gleb.Grants) != 0 {
		t.Fatalf("gleb has a grant to a secret that is not on this gateway: %v", gleb.Grants)
	}
}

func TestAddingAGatewayToASecretWaitsForAProofOnlyOnThatGateway(t *testing.T) {
	both := strings.Replace(onlyOnMac, "gateways: [macbook-tds-1]", "gateways: [macbook-tds-1, hetzner-workbench]", 1)
	for name, applied := range map[string]bool{"macbook-tds-1": true, "hetzner-workbench": false} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, map[string]string{"all.yaml": onlyOnMac}, func(c *Config) { c.Name = name })
			res := r.stage(map[string]string{"all.yaml": both})
			if res.Applied != applied || (len(res.Additions) > 0) == applied {
				t.Fatalf("%+v", res)
			}
		})
	}
}

func TestStageRefusesASecretThatNamesAGatewayThatIsNotListed(t *testing.T) {
	r := newRig(t, defaultFiles(), func(c *Config) { c.Name = "macbook-tds-1" })
	st := result[Status](t, r.open(r.owner, "status", nil))
	typo := "gateways:\n  macbook-tds-1: {key: " + st.GatewayKey + "}\n" +
		strings.Replace(basePolicy, "you: op://Gateway/github-you/token", "you: {reference: op://Gateway/github-you/token, gateways: [macbok-tds-1]}", 1)
	s := r.open(r.owner, "policy.stage", StageArgs{Files: map[string][]byte{"all.yaml": []byte(typo)}})
	if got := s.errorText(); !strings.Contains(got, "gateway macbok-tds-1 is not in gateways") {
		t.Fatalf("stage: %q", got)
	}
}

// An upgrade must take no secret away: only the next stage asks for the lists.
func TestAnApprovedPolicyWithNoGatewayListsRunsButDoesNotStageAgain(t *testing.T) {
	const doc = "gateways:\n" +
		"  macbook-tds-1: {key: \"ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"}\n" +
		"  hetzner-workbench: {key: \"ed25519:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\"}\n" + basePolicy
	r := newRig(t, map[string]string{"all.yaml": doc}, func(c *Config) { c.Name = "hetzner-workbench" })
	if running := r.show().Running; len(running.Tools) == 0 || len(running.Tools[0].Secrets) != 2 {
		t.Fatalf("the approved policy lost its secrets: %+v", running.Tools)
	}
	s := r.open(r.owner, "policy.stage", StageArgs{Files: map[string][]byte{"all.yaml": []byte(doc)}})
	if got := s.errorText(); !strings.Contains(got, "github/agent, github/you") {
		t.Fatalf("stage: %q", got)
	}
}

func TestStatusNamesTheGatewayAndItsKeyAcrossARestart(t *testing.T) {
	r := newRig(t, defaultFiles(), func(c *Config) { c.Name = "macbook-tds-1" })
	st := result[Status](t, r.open(r.owner, "status", nil))
	if st.Name != "macbook-tds-1" || !strings.HasPrefix(st.GatewayKey, "ed25519:") {
		t.Fatalf("%+v", st)
	}
	again, err := New(r.srv.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if again.key.Public().String() != st.GatewayKey {
		t.Fatal("a restart made a new gateway key")
	}
}

// relayPolicy is sourcesPolicy with github/you only on hetzner-workbench,
// which gets its owner secrets from the Mac.
func relayPolicy(t *testing.T, macKey, hzKey string) string {
	t.Helper()
	return "gateways:\n  macbook-tds-1: {key: " + macKey + "}\n  hetzner-workbench: {key: " + hzKey + ", secrets_from: macbook-tds-1}\n" +
		strings.Replace(sourcesPolicy, "you: {source: personal, reference: op://Private/github-you/token}",
			"you: {source: personal, reference: op://Private/github-you/token, gateways: [hetzner-workbench]}", 1)
}

const (
	testKey1 = "ed25519:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
	testKey2 = "ed25519:AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="
)

func TestTheMacLoadsTheOwnerSecretsOfHetznerButNeverServesThem(t *testing.T) {
	r := newRig(t, map[string]string{"all.yaml": relayPolicy(t, testKey1, testKey2)}, func(c *Config) {
		c.Name = "macbook-tds-1"
		c.Resolve = (&readLog{}).resolve
	})
	var refs []secrets.Reference
	for _, src := range r.needs(NeedsArgs{}).Sources {
		for _, n := range src.Needs {
			refs = append(refs, n.Reference)
		}
	}
	if !slices.Contains(refs, "op://Private/github-you/token") {
		t.Fatalf("the Mac does not want hetzner-workbench's github/you: %v", refs)
	}
	if res, _ := r.load(t, LoadArgs{Values: ownerValues}); res.Loaded["personal"] != 2 {
		t.Fatalf("%+v", res)
	}
	you := secrets.ID{Tool: "github", Name: "you"}
	if _, ok := r.held(you); !ok {
		t.Fatal("the Mac does not hold github/you to send on")
	}
	served := r.srv.cfg.Gateway.State()
	if _, ok := served.Vault[you]; ok {
		t.Fatal("the proxy on the Mac has the value of github/you")
	}
	if gleb, _ := served.Policy.Caller("gleb"); slices.Contains(gleb.Grants["github"], "you") {
		t.Fatal("the proxy on the Mac grants github/you")
	}
	if gleb, _ := r.show().Running.Caller("gleb"); slices.Contains(gleb.Grants["github"], "you") {
		t.Fatal("policy show on the Mac says that it serves github/you")
	}
}

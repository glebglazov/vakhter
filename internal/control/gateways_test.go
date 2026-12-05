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

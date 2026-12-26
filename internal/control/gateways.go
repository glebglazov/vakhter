package control

// Who the other gateways are, which key each one signs with, and where its
// approval page is. Every check of a message from another gateway, and every
// send to one, asks here.

import (
	"errors"
	"net/url"
	"slices"
	"strings"

	"github.com/glebglazov/vakhter/internal/gatewaykey"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/roster"
)

// gateway is one gateway that this one knows.
type gateway struct {
	Name string
	Key  gatewaykey.PublicKey // its messages must be signed with it
	// links says who sends secrets and notices to whom. It always comes from
	// the policy.
	links policy.Member
}

// gateways are the gateways of the roster and of the running policy, with this
// one. The key in the roster wins: the owner signed it on a phone. A gateway
// that was never on the roster keeps the key that the policy gives it. One that
// the owner took off it is gone, though the policy still has its key.
func (s *Server) gateways() []gateway {
	var out []gateway
	held := s.rosters.held.Load()
	for _, m := range s.view.Load().approved.Members {
		if held != nil && held.listed[m.Name] && m.Name != s.cfg.Name &&
			!slices.ContainsFunc(held.now.Gateways, func(g roster.Gateway) bool { return g.Name == m.Name }) {
			continue
		}
		out = append(out, gateway{Name: m.Name, Key: m.Key, links: m})
	}
	for _, g := range s.rosterNow().Gateways {
		i := slices.IndexFunc(out, func(o gateway) bool { return o.Name == g.Name })
		if i < 0 {
			out = append(out, gateway{Name: g.Name, Key: g.Key, links: policy.Member{Name: g.Name, Key: g.Key}})
			continue
		}
		out[i].Key = g.Key
	}
	return out
}

func (s *Server) gateway(name string) (gateway, bool) {
	for _, g := range s.gateways() {
		if g.Name == name {
			return g, true
		}
	}
	return gateway{}, false
}

func (s *Server) otherGateways() []gateway {
	var out []gateway
	for _, g := range s.gateways() {
		if g.Name != s.cfg.Name {
			out = append(out, g)
		}
	}
	return out
}

// self is this gateway's entry in the running policy, or one with no links
// when only the roster lists it.
func (s *Server) self() (policy.Member, bool) {
	if s.cfg.Name == "" {
		return policy.Member{}, false
	}
	me, ok := s.gateway(s.cfg.Name)
	return me.links, ok
}

// gatewayURL is the approval page of another gateway.
func (s *Server) gatewayURL(name string) (string, error) {
	if s.cfg.GatewayURL != nil {
		return s.cfg.GatewayURL(name), nil
	}
	return s.memberOrigin(name)
}

// memberOrigin is the approval page of another gateway: its name in the
// tailnet domain of this gateway's page, at the same port.
func (s *Server) memberOrigin(name string) (string, error) {
	// The passkey address may be the tailnet itself, so the domain comes
	// from the page's own name.
	u, err := url.Parse(s.cfg.Party.Origin)
	if err != nil || s.cfg.Party.Origin == "" {
		return "", errors.New("this gateway has no approval page, so it cannot reach another gateway")
	}
	_, domain, ok := strings.Cut(u.Hostname(), ".")
	if !ok {
		return "", errors.New("this gateway has no approval page, so it cannot reach another gateway")
	}
	host := name + "." + domain
	if port := u.Port(); port != "" {
		host += ":" + port
	}
	return "https://" + host, nil
}

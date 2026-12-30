package policy

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// knownMethods are the methods that a rule may name: the IANA registry of
// HTTP methods, and LIST and PURGE, which some APIs and caches take.
var knownMethods = strings.Fields(`
	ACL BASELINE-CONTROL BIND CHECKIN CHECKOUT CONNECT COPY DELETE GET HEAD
	LABEL LINK LOCK MERGE MKACTIVITY MKCALENDAR MKCOL MKREDIRECTREF MKWORKSPACE
	MOVE OPTIONS ORDERPATCH PATCH POST PRI PROPFIND PROPPATCH PUT QUERY REBIND
	REPORT SEARCH TRACE UNBIND UNCHECKOUT UNLINK UNLOCK UPDATE
	UPDATEREDIRECTREF VERSION-CONTROL
	LIST PURGE`)

// CheckMethods refuses each deny rule and ask rule whose method is not a known
// one. Such a rule is most often a typo: it matches no call, so the call that
// the owner wants to stop goes through. Like CheckGatewayNames it is not part
// of the load, so an approved policy from before this check still runs.
func (p Policy) CheckMethods() error {
	var bad []string
	for _, c := range p.Callers {
		check := func(id SecretID, key string, r Rule) {
			if r.Method != "*" && !slices.Contains(knownMethods, r.Method) {
				bad = append(bad, fmt.Sprintf("policy %s: caller %s: %s: %s: rule %q: %s is not an HTTP method; write one such as POST, or * for any", c.File, c.Name, key, id, r, r.Method))
			}
		}
		for id, rules := range c.AskRules {
			for _, r := range rules {
				check(id, "ask", r.Rule)
			}
		}
		for id, rules := range c.Deny {
			for _, r := range rules {
				check(id, "deny", r)
			}
		}
	}
	if len(bad) == 0 {
		return nil
	}
	slices.Sort(bad)
	return errors.New(strings.Join(bad, "\n"))
}

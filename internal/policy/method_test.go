package policy

import "testing"

func TestCheckMethodsNamesEachRuleWithAnUnknownMethod(t *testing.T) {
	with := func(ask, deny string) Policy {
		return parse(t, edit(t, base, "grants: {github/agent: free}}", "grants: {github/agent: {default: free, "+ask+": command, "+deny+": deny}}}"))
	}
	for _, method := range []string{"GET", "POST", "PATCH", "DELETE", "PROPFIND", "LIST", "'*"} {
		deny := method + " /x"
		if method == "'*" {
			deny += "'"
		}
		if err := with("PUT /y", deny).CheckMethods(); err != nil {
			t.Errorf("%s: %v", method, err)
		}
	}
	const want = `policy p.yaml: caller coding: grants: github/agent: rule "DELTE /repos/*/*": DELTE is not an HTTP method; write one such as POST, or * for any
policy p.yaml: caller coding: grants: github/agent: rule "PSOT /user/repos": PSOT is not an HTTP method; write one such as POST, or * for any`
	if err := with("PSOT /user/repos", "DELTE /repos/*/*").CheckMethods(); err == nil || err.Error() != want {
		t.Errorf("got %v\nwant %s", err, want)
	}
}

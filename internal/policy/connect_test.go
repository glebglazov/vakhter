package policy

import (
	"strings"
	"testing"
)

func connectPairs(t *testing.T) []pair {
	via := edit(t, base, "    header: Authorization\n", "    header: Authorization\n    connect: va.example.net\n")
	viaPort := edit(t, base, "    header: Authorization\n", "    header: Authorization\n    connect: va.example.net:8443\n")
	return []pair{
		{name: "connect added", old: base, next: via,
			additions: []string{"~tool github: connect none -> va.example.net:443"}},
		{name: "connect changed", old: via, next: viaPort,
			additions: []string{"~tool github: connect va.example.net:443 -> va.example.net:8443"}},
		{name: "connect removed", old: via, next: base,
			additions: []string{"~tool github: connect va.example.net:443 -> none"}},
		{name: "default port written out is no change", old: via, next: edit(t, via, "va.example.net", "va.example.net:443")},
		{name: "new tool with connect", old: base, next: edit(t, base, "callers:", strings.Replace(newrelic, "    header", "    connect: va.example.net\n    header", 1)+"callers:"),
			additions: []string{"+tool newrelic: connect va.example.net:443", "+tool newrelic: host api.newrelic.com", "+tool newrelic: secret default reads op://Gateway/newrelic/key"}},
	}
}

func TestParseConnect(t *testing.T) {
	for in, want := range map[string]Connect{
		"va.example.net":      {"va.example.net", 443},
		"va.example.net:8443": {"va.example.net", 8443},
		"10.0.0.5:1":          {"10.0.0.5", 1},
	} {
		if got, err := ParseConnect(in); err != nil || got != want {
			t.Errorf("%q: %+v, %v", in, got, err)
		}
	}
	for in, msg := range map[string]string{
		"":                       "host is empty",
		":443":                   "host is empty",
		"https://va.example.net": "no scheme",
		"va.example.net/path":    "no path",
		"va.example.net:0":       "port",
		"va.example.net:65536":   "port",
		"va.example.net:https":   "port",
		"va.example.net:":        "port",
		"user@va.example.net":    "no path, user",
		"VA.example.net":         "lowercase",
		"va.example.net:443:443": "lowercase",
		"[::1]:443":              "lowercase",
	} {
		if _, err := ParseConnect(in); err == nil || !strings.Contains(err.Error(), msg) {
			t.Errorf("%q: error %v, want %q", in, err, msg)
		}
	}
}

func TestConnectIsReadAtStageTimeAndOnlyForHTTPTools(t *testing.T) {
	via := edit(t, base, "    header: Authorization\n", "    header: Authorization\n    connect: va.example.net:8443\n")
	if c := parse(t, via).Tools[0].Connect; c != (Connect{"va.example.net", 8443}) {
		t.Fatalf("connect %+v", c)
	}
	bad := map[string]string{
		"bad value": edit(t, base, "    header: Authorization\n", "    header: Authorization\n    connect: \"https://x\"\n"),
		"empty":     edit(t, base, "    header: Authorization\n", "    header: Authorization\n    connect: \"\"\n"),
		"aws tool":  edit(t, withAWS, "    kind: aws\n", "    kind: aws\n    connect: va.example.net\n"),
		"ssh tool":  edit(t, sshDoc(t), "    kind: ssh\n", "    kind: ssh\n    connect: va.example.net\n"),
	}
	for name, doc := range bad {
		_, err := LoadFiles(map[string][]byte{"p.yaml": []byte(doc)})
		if err == nil || !strings.Contains(err.Error(), "connect:") || !strings.Contains(err.Error(), "p.yaml") {
			t.Errorf("%s: error %v", name, err)
		}
	}
}

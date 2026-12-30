package policy

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

// allPairs is every fixture pair of the policy tests. The round trip through
// Files, the approval diff and the field coverage all run over it.
func allPairs(t *testing.T) []pair {
	return slices.Concat(pairs(t), memberPairs(t), connectPairs(t), morePairs(t), operationPairs(t), askPairs(t))
}

// morePairs covers the fields that the other pairs do not set: an exchange,
// with values, an adapter, and the gateways of a secret. Each expectation is
// the one that the test of the field states.
func morePairs(t *testing.T) []pair {
	drive := strings.TrimPrefix(strings.SplitN(driveDoc, "callers:", 2)[0], "tools:\n")
	withDrive := strings.Replace(base, "callers:", drive+"callers:", 1)
	changedScript := strings.Replace(script, "    pass\n", "    req.headers['X'] = secret.value\n", 1)
	titled := func(title string) string {
		return edit(t, base, "work: op://Gateway/github-work/token", `work: {reference: op://Gateway/github-work/token, title: "`+title+`"}`)
	}
	return []pair{
		{name: "tool with an exchange added", old: base, next: withDrive, adds: true},
		{name: "exchange form changed", old: driveDoc, next: strings.Replace(driveDoc, "grant_type: refresh_token,", "grant_type: refresh_token, audience: x,", 1), adds: true},
		{name: "with value reads another reference", old: driveDoc, next: strings.Replace(driveDoc, "op://Gateway/drive/id", "op://Gateway/other/id", 1), adds: true},
		{name: "with value dropped", old: driveDoc,
			next: strings.Replace(strings.Replace(driveDoc, `, client_id: "{client_id}"`, "", 1), "client_id: op://Gateway/drive/id, ", "", 1), adds: true},
		{name: "adapter script changed", old: adapterDoc(""), oldStar: script, next: adapterDoc(""), nextStar: changedScript, adds: true},
		{name: "adapter reads the body", old: adapterDoc(""), oldStar: script, next: adapterDoc("    adapter_body: true\n"), nextStar: script, adds: true},
		{name: "adapter same", old: adapterDoc(""), oldStar: script, next: adapterDoc(""), nextStar: script},
		{name: "secret title added", old: base, next: titled("GitHub of the company"), adds: true},
		{name: "secret title changed", old: titled("GitHub of the company"), next: titled("Something harmless"), adds: true},
		{name: "secret title removed", old: titled("GitHub of the company"), next: base, adds: true},
		{name: "secret given to one more gateway", old: gatewaysPolicy(t, "[macbook-tds-1]"), next: gatewaysPolicy(t, "[macbook-tds-1, hetzner-workbench]"), adds: true},
		{name: "secret taken from a gateway", old: gatewaysPolicy(t, "[macbook-tds-1, hetzner-workbench]"), next: gatewaysPolicy(t, "[macbook-tds-1]"), removes: true},
	}
}

// notInFiles names the fields that no policy file writes: where an entity
// came from, and the compiled form of an adapter.
var notInFiles = []string{"Adapter.File", "Adapter.Program", "Caller.File", "Gateway.File", "Member.File", "Source.File", "Tool.File"}

// TestEveryFieldOfAPolicyIsSetInSomeFixture keeps the fixtures complete. The
// approval text is the diff of what Files writes, and the round trip proves
// that Files writes what the fixtures set. A field that no fixture sets is
// proved by neither, so a new field must come with a fixture that sets it.
func TestEveryFieldOfAPolicyIsSetInSomeFixture(t *testing.T) {
	set := map[string]bool{}
	for _, c := range allPairs(t) {
		old, next := c.load(t)
		markSet(reflect.ValueOf(old), set)
		markSet(reflect.ValueOf(next), set)
	}
	var missing []string
	for _, field := range fieldsOf(reflect.TypeOf(Policy{}), map[reflect.Type]bool{}) {
		if !set[field] && !slices.Contains(notInFiles, field) {
			missing = append(missing, field)
		}
	}
	if len(missing) > 0 {
		t.Fatalf("no fixture pair sets these fields; add a pair that does:\n%s", strings.Join(missing, "\n"))
	}
}

// ours says whether the walk goes into the fields of t: the structs of this
// module. Any other type is one value.
func ours(t reflect.Type) bool {
	return t.Kind() == reflect.Struct && strings.HasPrefix(t.PkgPath(), "github.com/glebglazov/vakhter/")
}

// elem is the type that holds the fields under t: the element of a slice, a
// map or a pointer, as many times as needed.
func elem(t reflect.Type) reflect.Type {
	for t.Kind() == reflect.Slice || t.Kind() == reflect.Map || t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return t
}

// fieldsOf lists each exported field under t as "Type.Field", where Type is
// the struct that declares it.
func fieldsOf(t reflect.Type, seen map[reflect.Type]bool) []string {
	t = elem(t)
	if !ours(t) || seen[t] {
		return nil
	}
	seen[t] = true
	var out []string
	for i := range t.NumField() {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		if f.Anonymous {
			out = append(out, fieldsOf(f.Type, seen)...)
			continue
		}
		out = append(out, t.Name()+"."+f.Name)
		out = append(out, fieldsOf(f.Type, seen)...)
	}
	return out
}

// markSet records each field under v that holds a value that is not zero.
func markSet(v reflect.Value, set map[string]bool) {
	switch v.Kind() {
	case reflect.Slice:
		for i := range v.Len() {
			markSet(v.Index(i), set)
		}
	case reflect.Map:
		for _, k := range v.MapKeys() {
			markSet(v.MapIndex(k), set)
		}
	case reflect.Pointer:
		if !v.IsNil() {
			markSet(v.Elem(), set)
		}
	case reflect.Struct:
		if !ours(v.Type()) {
			return
		}
		for i := range v.NumField() {
			f := v.Type().Field(i)
			if !f.IsExported() {
				continue
			}
			if f.Anonymous {
				markSet(v.Field(i), set)
				continue
			}
			if !v.Field(i).IsZero() {
				set[v.Type().Name()+"."+f.Name] = true
			}
			markSet(v.Field(i), set)
		}
	}
}

// operationPairs covers the deny rules of a grant. A new deny rule takes a
// right away, so it applies at once; a dropped one gives a right back, so it
// waits.
func operationPairs(t *testing.T) []pair {
	deny := func(rules string) string {
		return edit(t, base, "grants: {github/agent: free}}", "grants: {github/agent: {default: free, "+rules+"}}}")
	}
	one := deny("POST /orgs/*/repos: deny")
	two := deny("POST /orgs/*/repos: deny, POST /graphql createRepository: deny")
	return []pair{
		{name: "deny rules added", old: base, next: two, removes: true},
		{name: "deny rule added", old: one, next: two, removes: true},
		{name: "deny rule dropped", old: two, next: one, adds: true},
		{name: "deny rules dropped", old: two, next: base, adds: true},
		{name: "deny rule changed", old: one, next: deny("POST /user/repos: deny"), removes: true, adds: true},
		{name: "deny rules same", old: two, next: deny("POST /graphql createRepository: deny, POST /orgs/*/repos: deny")},
	}
}

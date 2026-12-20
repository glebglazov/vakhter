package policy

import (
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/glebglazov/vakhter/internal/adapter"
)

// AdapterDir is the folder, at any depth of a policy folder, whose *.star
// files are adapters.
const AdapterDir = "adapters"

// Adapter is a Starlark script of the policy folder that an http tool names
// with adapter:. Source is the text that the approval shows and the signed hash
// covers; Program is Source compiled at load.
type Adapter struct {
	Name    string
	File    string
	Source  string
	Program *adapter.Program `json:"-"`
}

// AdapterRef is how an http tool names its adapter. Body says that the script
// may read the request body.
type AdapterRef struct {
	Name string
	Body bool
}

// IsPolicyFile says whether a file of a policy folder is part of the policy: a
// *.yaml file, or a *.star file in a folder called adapters. A caller that
// reads, sends or keeps the folder uses it, so each agrees on what a policy is.
func IsPolicyFile(p string) bool {
	p = strings.ReplaceAll(p, `\`, "/")
	switch path.Ext(p) {
	case ".yaml":
		return true
	case ".star":
		return path.Base(path.Dir(p)) == AdapterDir
	}
	return false
}

func isAdapterFile(p string) bool { return path.Ext(p) == ".star" }

// adapterName is the name that a tool uses for the adapter file at p.
func adapterName(p string) string {
	return strings.TrimSuffix(path.Base(strings.ReplaceAll(p, `\`, "/")), ".star")
}

// loadAdapters compiles each adapter file, so that a script that does not
// compile fails the load, and a name in two folders is an error.
func loadAdapters(files map[string][]byte, paths []string) ([]Adapter, error) {
	var out []Adapter
	fileOf := map[string]string{}
	for _, p := range paths {
		if !isAdapterFile(p) {
			continue
		}
		name := adapterName(p)
		if !entryName.MatchString(name) {
			return nil, fmt.Errorf("policy %s: %q is not a valid adapter name", p, name)
		}
		if other, dup := fileOf[name]; dup {
			return nil, fmt.Errorf("policy: adapter %s is in %s and %s", name, other, p)
		}
		fileOf[name] = p
		if len(fileOf) > adapter.MaxAdapters {
			return nil, fmt.Errorf("policy: more than %d adapters", adapter.MaxAdapters)
		}
		prog, err := adapter.Compile(name, files[p])
		if err != nil {
			return nil, fmt.Errorf("policy %s: %w", p, err)
		}
		out = append(out, Adapter{Name: name, File: p, Source: string(files[p]), Program: prog})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Adapter finds an adapter by name.
func (p Policy) Adapter(name string) (Adapter, bool) {
	for _, a := range p.Adapters {
		if a.Name == name {
			return a, true
		}
	}
	return Adapter{}, false
}

// String says how a token is found and set, for the lines of a diff and of
// policy show.
func (t Token) String() string {
	if t.Adapter.Name != "" {
		if t.Adapter.Body {
			return "adapter " + t.Adapter.Name + " (reads the body)"
		}
		return "adapter " + t.Adapter.Name
	}
	return t.Place.String()
}

// checkAdapterRefs refuses a tool that names an adapter the folder lacks.
func (p Policy) checkAdapterRefs() error {
	for _, t := range p.Tools {
		if n := t.Token.Adapter.Name; n != "" {
			if _, ok := p.Adapter(n); !ok {
				return fmt.Errorf("policy %s: tool %s: adapter %s has no file adapters/%s.star", t.File, t.Name, n, n)
			}
		}
	}
	return nil
}

// meetAdapters keeps the adapters of the meet. An adapter in both stays next's
// when its text is equal, else old's: a changed script may send the secret
// anywhere, so it waits. An adapter only in old stays while a tool of the meet
// names it. One only in next is absent.
func meetAdapters(m, old, next Policy) []Adapter {
	used := map[string]bool{}
	for _, t := range m.Tools {
		if t.Token.Adapter.Name != "" {
			used[t.Token.Adapter.Name] = true
		}
	}
	var out []Adapter
	for _, oa := range old.Adapters {
		na, inNext := next.Adapter(oa.Name)
		switch {
		case inNext && na.Source == oa.Source:
			out = append(out, na)
		case inNext || used[oa.Name]:
			out = append(out, oa)
		}
	}
	return out
}

// adapterFiles writes the adapters of p back as files.
func adapterFiles(p Policy, out map[string][]byte) {
	for _, a := range p.Adapters {
		file := a.File
		if file == "" {
			file = AdapterDir + "/" + a.Name + ".star"
		}
		out[file] = []byte(a.Source)
	}
}

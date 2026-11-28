// Package policy owns the list of tools. It parses and checks the policy file
// at the boundary; the rest of vakhter trusts a Policy it gets.
package policy

import (
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"

	"github.com/glebglazov/vakhter/internal/secrets"
	"gopkg.in/yaml.v3"
)

const DefaultHeader = "Authorization"

type Policy struct{ Tools []Tool }

type Tool struct {
	Name   string
	Hosts  []string
	Secret secrets.Reference
	Header string
}

type fileTool struct {
	Hosts  []string `yaml:"hosts"`
	Secret string   `yaml:"secret"`
	Header string   `yaml:"header"`
}

type file struct {
	Tools map[string]fileTool `yaml:"tools"`
}

var (
	headerName = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
	hostName   = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)
)

// Load reads and checks the policy file. Tools come out sorted by name.
func Load(path string) (Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Policy{}, fmt.Errorf("read policy: %w", err)
	}
	var f file
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return Policy{}, fmt.Errorf("parse policy %s: %w", path, err)
	}
	if len(f.Tools) == 0 {
		return Policy{}, fmt.Errorf("policy %s lists no tools", path)
	}

	names := make([]string, 0, len(f.Tools))
	for n := range f.Tools {
		names = append(names, n)
	}
	sort.Strings(names)

	var p Policy
	owner := map[string]string{}
	for _, name := range names {
		ft := f.Tools[name]
		if name == "" {
			return Policy{}, fmt.Errorf("policy: tool with an empty name")
		}
		if len(ft.Hosts) == 0 {
			return Policy{}, fmt.Errorf("policy: tool %s has no hosts", name)
		}
		for _, h := range ft.Hosts {
			if !hostName.MatchString(h) {
				return Policy{}, fmt.Errorf("policy: tool %s: host %q must be lowercase with no port", name, h)
			}
			if other, dup := owner[h]; dup {
				return Policy{}, fmt.Errorf("policy: host %s is in tools %s and %s", h, other, name)
			}
			owner[h] = name
		}
		if !strings.HasPrefix(ft.Secret, "op://") {
			return Policy{}, fmt.Errorf("policy: tool %s: secret must start with op://", name)
		}
		header := ft.Header
		if header == "" {
			header = DefaultHeader
		} else if !headerName.MatchString(header) {
			return Policy{}, fmt.Errorf("policy: tool %s: %q is not a valid header name", name, header)
		}
		p.Tools = append(p.Tools, Tool{Name: name, Hosts: ft.Hosts, Secret: secrets.Reference(ft.Secret), Header: header})
	}
	return p, nil
}

// ToolFor finds the tool that owns a host.
func (p Policy) ToolFor(host string) (Tool, bool) {
	for _, t := range p.Tools {
		for _, h := range t.Hosts {
			if h == host {
				return t, true
			}
		}
	}
	return Tool{}, false
}

// Hosts lists the hosts of all tools.
func (p Policy) Hosts() []string {
	var hs []string
	for _, t := range p.Tools {
		hs = append(hs, t.Hosts...)
	}
	return hs
}

// References maps each tool name to its secret reference, for secrets.Load.
func (p Policy) References() map[string]secrets.Reference {
	m := make(map[string]secrets.Reference, len(p.Tools))
	for _, t := range p.Tools {
		m[t.Name] = t.Secret
	}
	return m
}

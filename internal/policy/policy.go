// Package policy owns the tools, the callers and their grants. It reads the
// policy folder, parses and checks it at the boundary; the rest of vakhter
// trusts a Policy it gets.
package policy

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/glebglazov/vakhter/internal/secrets"
	"gopkg.in/yaml.v3"
)

const DefaultSessionTTL = 8 * time.Hour

// HumanTokenTTL is the lifetime of a human's gateway token when --ttl is not
// given. A copy left in shell history or a backup stops working after it.
const HumanTokenTTL = 30 * 24 * time.Hour

// Kind is who a caller is: a person or an agent.
type Kind string

const (
	Human Kind = "human"
	Agent Kind = "agent"
)

// Proof is what a caller shows one time to get a gateway token.
type Proof string

const (
	ProofNone     Proof = "none"
	ProofApproval Proof = "approval"
)

// SecretID names one secret of one tool. It prints as "github/agent".
type SecretID = secrets.ID

type Policy struct {
	Sources []Source
	Tools   []Tool
	Callers []Caller
}

// Source is a secret source that the policy declares: one 1Password account.
type Source struct {
	secrets.Source
	File string
}

type Tool struct {
	Name    string
	Hosts   []string
	Header  string
	Secrets map[string]secrets.Location // by secret name
	File    string
}

type Caller struct {
	Name       string
	Kind       Kind
	SessionTTL time.Duration // agents only
	Proof      Proof
	Grants     map[string][]string // tool name -> secret names, sorted
	File       string
}

// Refusal says why a call gets no secret. Empty means it gets one.
type Refusal string

const (
	NoGrant        Refusal = "no grant"
	PickNotGranted Refusal = "pick not granted"
	PickRequired   Refusal = "pick required"
)

// grantNames is a grant in a policy file: one secret name or a list of them.
type grantNames []string

func (g *grantNames) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		*g = grantNames{n.Value}
		return nil
	}
	var names []string
	if err := n.Decode(&names); err != nil {
		return err
	}
	*g = names
	return nil
}

// fileSecret is a secret in a policy file: a reference alone, or
// {source: work, reference: op://…}.
type fileSecret struct {
	Source    string `yaml:"source"`
	Reference string `yaml:"reference"`
}

func (s *fileSecret) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		s.Reference = n.Value
		return nil
	}
	type plain fileSecret
	return n.Decode((*plain)(s))
}

type fileTool struct {
	Hosts   []string              `yaml:"hosts"`
	Header  string                `yaml:"header"`
	Secrets map[string]fileSecret `yaml:"secrets"`
}

type fileSource struct {
	Kind    string `yaml:"kind"`
	Account string `yaml:"account"`
}

type fileCaller struct {
	Kind       string                `yaml:"kind"`
	SessionTTL string                `yaml:"session_ttl"`
	Proof      string                `yaml:"proof"`
	Grants     map[string]grantNames `yaml:"grants"`
}

type file struct {
	Sources map[string]fileSource `yaml:"sources"`
	Tools   map[string]fileTool   `yaml:"tools"`
	Callers map[string]fileCaller `yaml:"callers"`
}

var (
	headerName = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
	hostName   = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)
	entryName  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
)

// Load reads every *.yaml file under dir, at any depth in sorted order, joins
// them and checks the result. No file overrides another: a tool, a caller or a
// host in two files is an error that names both. Tools and callers come out
// sorted by name.
func Load(dir string) (Policy, error) {
	var paths []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && filepath.Ext(path) == ".yaml" {
			paths = append(paths, path)
		}
		return nil
	})
	if err != nil {
		return Policy{}, fmt.Errorf("read policy folder: %w", err)
	}

	var p Policy
	sourceFile := map[string]string{}
	toolFile := map[string]string{}
	callerFile := map[string]string{}
	hostOwner := map[string]*Tool{}
	for _, path := range paths {
		f, err := parseFile(path)
		if err != nil {
			return Policy{}, err
		}
		for name, fs := range f.Sources {
			if other, dup := sourceFile[name]; dup {
				return Policy{}, fmt.Errorf("policy: source %s is in %s and %s", name, other, path)
			}
			sourceFile[name] = path
			src, err := checkSource(name, fs, path)
			if err != nil {
				return Policy{}, err
			}
			p.Sources = append(p.Sources, src)
		}
		for name, ft := range f.Tools {
			if other, dup := toolFile[name]; dup {
				return Policy{}, fmt.Errorf("policy: tool %s is in %s and %s", name, other, path)
			}
			toolFile[name] = path
			t, err := checkTool(name, ft, path)
			if err != nil {
				return Policy{}, err
			}
			p.Tools = append(p.Tools, t)
		}
		for name, fc := range f.Callers {
			if other, dup := callerFile[name]; dup {
				return Policy{}, fmt.Errorf("policy: caller %s is in %s and %s", name, other, path)
			}
			callerFile[name] = path
			c, err := checkCaller(name, fc, path)
			if err != nil {
				return Policy{}, err
			}
			p.Callers = append(p.Callers, c)
		}
	}
	sort.Slice(p.Sources, func(i, j int) bool { return p.Sources[i].Name < p.Sources[j].Name })
	sort.Slice(p.Tools, func(i, j int) bool { return p.Tools[i].Name < p.Tools[j].Name })
	sort.Slice(p.Callers, func(i, j int) bool { return p.Callers[i].Name < p.Callers[j].Name })

	if len(p.Tools) == 0 {
		return Policy{}, fmt.Errorf("policy folder %s lists no tools", dir)
	}
	for i := range p.Tools {
		t := &p.Tools[i]
		if err := p.placeSecrets(t); err != nil {
			return Policy{}, err
		}
		for _, h := range t.Hosts {
			if other, dup := hostOwner[h]; dup {
				return Policy{}, fmt.Errorf("policy: host %s is in tool %s (%s) and tool %s (%s)", h, other.Name, other.File, t.Name, t.File)
			}
			hostOwner[h] = t
		}
	}
	for _, c := range p.Callers {
		if err := p.checkGrants(c); err != nil {
			return Policy{}, err
		}
	}
	return p, nil
}

func parseFile(path string) (file, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return file{}, fmt.Errorf("read policy: %w", err)
	}
	var f file
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil && !errors.Is(err, io.EOF) {
		return file{}, fmt.Errorf("parse policy %s: %w", path, err)
	}
	return f, nil
}

func checkTool(name string, ft fileTool, path string) (Tool, error) {
	if !entryName.MatchString(name) {
		return Tool{}, fmt.Errorf("policy %s: %q is not a valid tool name", path, name)
	}
	if len(ft.Hosts) == 0 {
		return Tool{}, fmt.Errorf("policy %s: tool %s has no hosts", path, name)
	}
	for _, h := range ft.Hosts {
		if !hostName.MatchString(h) {
			return Tool{}, fmt.Errorf("policy %s: tool %s: host %q must be lowercase with no port", path, name, h)
		}
	}
	header := ft.Header
	if header == "" {
		return Tool{}, fmt.Errorf("tool %s (%s): header: is required, for example header: Authorization", name, path)
	}
	if !headerName.MatchString(header) {
		return Tool{}, fmt.Errorf("policy %s: tool %s: %q is not a valid header name", path, name, header)
	}
	if len(ft.Secrets) == 0 {
		return Tool{}, fmt.Errorf("policy %s: tool %s has no secrets", path, name)
	}
	refs := make(map[string]secrets.Location, len(ft.Secrets))
	for sname, fs := range ft.Secrets {
		if !entryName.MatchString(sname) {
			return Tool{}, fmt.Errorf("policy %s: tool %s: %q is not a valid secret name", path, name, sname)
		}
		if !strings.HasPrefix(fs.Reference, "op://") {
			return Tool{}, fmt.Errorf("policy %s: tool %s: secret %s must have a reference that starts with op://", path, name, sname)
		}
		// The source has only its name here: placeSecrets finds it when all files are read.
		refs[sname] = secrets.Location{Source: secrets.Source{Name: fs.Source}, Reference: secrets.Reference(fs.Reference)}
	}
	return Tool{Name: name, Hosts: ft.Hosts, Header: header, Secrets: refs, File: path}, nil
}

func checkSource(name string, fs fileSource, path string) (Source, error) {
	if !entryName.MatchString(name) {
		return Source{}, fmt.Errorf("policy %s: %q is not a valid source name", path, name)
	}
	if fs.Kind != "1password" {
		return Source{}, fmt.Errorf("policy %s: source %s: kind must be 1password, got %q", path, name, fs.Kind)
	}
	if fs.Account == "" {
		return Source{}, fmt.Errorf("policy %s: source %s: account: is required, for example account: my.1password.com", path, name)
	}
	return Source{Source: secrets.Source{Name: name, Account: fs.Account}, File: path}, nil
}

// placeSecrets gives each secret of a tool its declared source. With no
// source declared, a secret reads from op's default account. With one, a
// secret that names none reads from it. With more, each secret names one,
// because an op:// reference has no account and two accounts can have a vault
// of the same name.
func (p Policy) placeSecrets(t *Tool) error {
	for _, sname := range sortedNames(t.Secrets) {
		loc := t.Secrets[sname]
		switch {
		case loc.Source.Name != "":
			src, ok := p.source(loc.Source.Name)
			if !ok {
				return fmt.Errorf("policy %s: tool %s: secret %s names unknown source %s", t.File, t.Name, sname, loc.Source.Name)
			}
			loc.Source = src
		case len(p.Sources) == 1:
			loc.Source = p.Sources[0].Source
		case len(p.Sources) > 1:
			return fmt.Errorf("policy %s: tool %s: secret %s names no source, and the policy declares %d (%s); write {source: <name>, reference: %s}",
				t.File, t.Name, sname, len(p.Sources), strings.Join(p.sourceNames(), ", "), loc.Reference)
		}
		t.Secrets[sname] = loc
	}
	return nil
}

func (p Policy) source(name string) (secrets.Source, bool) {
	for _, s := range p.Sources {
		if s.Name == name {
			return s.Source, true
		}
	}
	return secrets.Source{}, false
}

func (p Policy) sourceNames() []string {
	names := make([]string, len(p.Sources))
	for i, s := range p.Sources {
		names[i] = s.Name
	}
	return names
}

func sortedNames[V any](m map[string]V) []string {
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

func checkCaller(name string, fc fileCaller, path string) (Caller, error) {
	if !entryName.MatchString(name) {
		return Caller{}, fmt.Errorf("policy %s: %q is not a valid caller name", path, name)
	}
	c := Caller{Name: name, Kind: Kind(fc.Kind), Proof: Proof(fc.Proof), File: path}
	if len(fc.Grants) > 0 {
		c.Grants = make(map[string][]string, len(fc.Grants))
	}
	for tool, names := range fc.Grants {
		if len(names) == 0 {
			return Caller{}, fmt.Errorf("policy %s: caller %s: grant to tool %s names no secret", path, name, tool)
		}
		sorted := append([]string(nil), names...)
		sort.Strings(sorted)
		for i := 1; i < len(sorted); i++ {
			if sorted[i] == sorted[i-1] {
				return Caller{}, fmt.Errorf("policy %s: caller %s: grant to tool %s names secret %s twice", path, name, tool, sorted[i])
			}
		}
		c.Grants[tool] = sorted
	}
	switch c.Kind {
	case Human, Agent:
	default:
		return Caller{}, fmt.Errorf("policy %s: caller %s: kind must be human or agent, got %q", path, name, fc.Kind)
	}
	switch c.Proof {
	case "":
		c.Proof = ProofNone
	case ProofNone, ProofApproval:
	default:
		return Caller{}, fmt.Errorf("policy %s: caller %s: proof must be none or approval, got %q", path, name, fc.Proof)
	}
	switch {
	case fc.SessionTTL != "" && c.Kind == Human:
		return Caller{}, fmt.Errorf("policy %s: caller %s: session_ttl is for agents only", path, name)
	case c.Kind == Agent && fc.SessionTTL == "":
		c.SessionTTL = DefaultSessionTTL
	case fc.SessionTTL != "":
		ttl, err := time.ParseDuration(fc.SessionTTL)
		if err != nil || ttl <= 0 {
			return Caller{}, fmt.Errorf("policy %s: caller %s: session_ttl %q must be a positive duration such as 12h", path, name, fc.SessionTTL)
		}
		c.SessionTTL = ttl
	}
	return c, nil
}

func (p Policy) checkGrants(c Caller) error {
	for tool, names := range c.Grants {
		var t *Tool
		for i := range p.Tools {
			if p.Tools[i].Name == tool {
				t = &p.Tools[i]
			}
		}
		if t == nil {
			return fmt.Errorf("policy %s: caller %s: grant to unknown tool %s", c.File, c.Name, tool)
		}
		for _, secret := range names {
			if _, ok := t.Secrets[secret]; !ok {
				return fmt.Errorf("policy %s: caller %s: tool %s has no secret %s", c.File, c.Name, tool, secret)
			}
		}
	}
	return nil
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

func (p Policy) Caller(name string) (Caller, bool) {
	for _, c := range p.Callers {
		if c.Name == name {
			return c, true
		}
	}
	return Caller{}, false
}

// Secret finds the secret that one call of this caller to a tool gets. pick is
// the secret name the call sent after '#' on its gateway token, or empty. With
// no pick, a grant of one secret gives that secret, and a grant of several
// gives PickRequired.
func (c Caller) Secret(tool, pick string) (SecretID, Refusal) {
	names, ok := c.Grants[tool]
	switch {
	case !ok:
		return SecretID{}, NoGrant
	case pick == "" && len(names) > 1:
		return SecretID{}, PickRequired
	case pick == "":
		return SecretID{Tool: tool, Name: names[0]}, ""
	}
	for _, name := range names {
		if name == pick {
			return SecretID{Tool: tool, Name: name}, ""
		}
	}
	return SecretID{}, PickNotGranted
}

// GrantedLocations maps each secret that some grant names to its location,
// for secrets.Load. A secret that no grant names is not loaded.
func (p Policy) GrantedLocations() map[SecretID]secrets.Location {
	refs := map[SecretID]secrets.Location{}
	for _, c := range p.Callers {
		for tool, names := range c.Grants {
			for _, t := range p.Tools {
				if t.Name != tool {
					continue
				}
				for _, secret := range names {
					refs[SecretID{Tool: tool, Name: secret}] = t.Secrets[secret]
				}
			}
		}
	}
	return refs
}

// Hosts lists the hosts of all tools.
func (p Policy) Hosts() []string {
	var hs []string
	for _, t := range p.Tools {
		hs = append(hs, t.Hosts...)
	}
	return hs
}

// TokenTTL is the lifetime of a gateway token that a caller gets when it asks
// for requested (0: not set).
func (c Caller) TokenTTL(requested time.Duration) (time.Duration, error) {
	if c.Proof == ProofApproval {
		return 0, fmt.Errorf("caller %s needs an approval, and vakhter cannot ask for one yet", c.Name)
	}
	if c.Kind == Human {
		if requested == 0 {
			return HumanTokenTTL, nil
		}
		return requested, nil
	}
	switch {
	case requested == 0:
		return c.SessionTTL, nil
	case requested > c.SessionTTL:
		return 0, fmt.Errorf("--ttl %s is longer than the session_ttl %s of caller %s", requested, c.SessionTTL, c.Name)
	}
	return requested, nil
}

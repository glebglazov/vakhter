package policy

import (
	"bytes"
	"fmt"

	"gopkg.in/yaml.v3"
)

// Files writes p as policy files, each entity in the file it came from, so
// that LoadFiles(Files(p)) is Equal to p. The gateway uses it to keep the
// policy that runs on disk when a staged change takes rights away.
func Files(p Policy) (map[string][]byte, error) {
	byPath := map[string]*file{}
	at := func(path string) *file {
		if path == "" {
			path = "policy.yaml"
		}
		if byPath[path] == nil {
			byPath[path] = &file{}
		}
		return byPath[path]
	}
	if p.Gateway.File != "" {
		fg := &fileGateway{NoticesTo: p.Gateway.NoticesTo}
		for _, k := range p.Gateway.Proofs {
			fg.Proofs = append(fg.Proofs, string(k))
		}
		at(p.Gateway.File).Gateway = fg
	}
	for _, m := range p.Members {
		f := at(m.File)
		if f.Members == nil {
			f.Members = map[string]fileMember{}
		}
		fm := fileMember{Key: m.Key.String(), SecretsFrom: m.SecretsFrom, NoticesTo: m.NoticesTo}
		for _, k := range m.Proofs {
			fm.Proofs = append(fm.Proofs, string(k))
		}
		if m.OwnerLoad == OwnerLoadRefused {
			fm.OwnerLoad = string(m.OwnerLoad)
		}
		f.Members[m.Name] = fm
	}
	for _, s := range p.Sources {
		f := at(s.File)
		if f.Sources == nil {
			f.Sources = map[string]fileSource{}
		}
		f.Sources[s.Name] = fileSource{Kind: s.Kind, Account: s.Account, ReadBy: string(s.ReadBy)}
	}
	for _, t := range p.Tools {
		ft := fileTool{Hosts: t.Hosts, Secrets: map[string]fileSecret{}}
		switch t.Token.Place.Kind {
		case InHeader:
			ft.Header = t.Token.Place.Name
		case InQuery:
			ft.Token = &fileToken{Query: t.Token.Place.Name}
		}
		if a := t.Token.Adapter; a.Name != "" {
			ft.Adapter, ft.AdapterBody = a.Name, a.Body
		}
		if e := t.Token.Exchange; !e.IsZero() {
			ft.Exchange = &fileExchange{URL: e.URL, Form: e.Form, Token: e.Token}
		}
		if !t.Connect.IsZero() {
			c := t.Connect.String()
			ft.Connect = &c
		}
		if t.Kind != ToolHTTP {
			ft.Kind = string(t.Kind)
		}
		for name, loc := range t.Secrets {
			fs := fileSecret{Source: loc.Source.Name, Reference: string(loc.Reference), Gateways: t.Gateways[name], Title: t.Titles[name]}
			if key, ok := t.AWS[name]; ok {
				fs.AccessKeyID, fs.RoleARN, fs.Duration = key.AccessKeyID, key.RoleARN, shortDuration(key.Duration)
				node, err := key.sessionPolicyNode()
				if err != nil {
					return nil, fmt.Errorf("write policy %s: tool %s: secret %s: %w", t.File, t.Name, name, err)
				}
				fs.SessionPolicy = node
				if key.HasMFA() {
					fs.MFA = &fileMFA{Serial: key.MFA.Serial, Reference: string(key.MFA.Seed)}
				}
			}
			for part, ref := range t.With[name] {
				if fs.With == nil {
					fs.With = map[string]string{}
				}
				fs.With[part] = string(ref)
			}
			if key, ok := t.SSH[name]; ok {
				fs.PublicKey, fs.SSHHosts, fs.Namespaces = key.PublicKey, key.fileHosts(), key.Namespaces
			}
			ft.Secrets[name] = fs
		}
		f := at(t.File)
		if f.Tools == nil {
			f.Tools = map[string]fileTool{}
		}
		f.Tools[t.Name] = ft
	}
	for _, c := range p.Callers {
		fc := fileCaller{Kind: string(c.Kind)}
		if c.Kind == Agent {
			fc.SessionTTL = shortDuration(c.SessionTTL)
		}
		if c.Proof != ProofNone {
			fc.Proof = string(c.Proof)
		}
		if len(c.Grants) > 0 {
			fc.Grants = map[string]grantNames{}
			for tool, names := range c.Grants {
				fc.Grants[tool] = names
			}
		}
		for id, a := range c.Approvals {
			if fc.Ask == nil {
				fc.Ask = map[string]fileAsk{}
			}
			fc.Ask[id.String()] = fileAsk{Mark: a.String()}
		}
		for id, rules := range c.AskRules {
			if fc.Ask == nil {
				fc.Ask = map[string]fileAsk{}
			}
			if _, both := fc.Ask[id.String()]; both {
				// A met policy can hold both forms for one grant; a file cannot.
				return nil, fmt.Errorf("write policy: caller %s: %s has a mark for the whole grant and ask rules", c.Name, id)
			}
			fa := fileAsk{ByRule: true}
			for _, r := range rules {
				fa.Rules = append(fa.Rules, fileAskRule{Rule: r.Rule.String(), Mark: r.Approval.String()})
			}
			fc.Ask[id.String()] = fa
		}
		for id, rules := range c.Deny {
			if fc.Deny == nil {
				fc.Deny = map[string][]string{}
			}
			texts := make([]string, len(rules))
			for i, r := range rules {
				texts[i] = r.String()
			}
			fc.Deny[id.String()] = texts
		}
		f := at(c.File)
		if f.Callers == nil {
			f.Callers = map[string]fileCaller{}
		}
		f.Callers[c.Name] = fc
	}
	if len(byPath) == 0 {
		at("")
	}
	out := make(map[string][]byte, len(byPath))
	adapterFiles(p, out)
	for path, f := range byPath {
		var buf bytes.Buffer
		enc := yaml.NewEncoder(&buf)
		enc.SetIndent(2)
		if err := enc.Encode(f); err != nil {
			return nil, fmt.Errorf("write policy %s: %w", path, err)
		}
		if err := enc.Close(); err != nil {
			return nil, fmt.Errorf("write policy %s: %w", path, err)
		}
		out[path] = buf.Bytes()
	}
	return out, nil
}

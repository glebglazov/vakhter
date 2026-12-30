// Package policy owns the tools, the callers and their grants. It reads the
// policy folder, parses and checks it at the boundary; the rest of vakhter
// trusts a Policy it gets.
package policy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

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

// ProofKind is a way a person shows a proof to the tool gateway.
type ProofKind string

const (
	Passkey ProofKind = "passkey"
	// App is an approval of a vakhter app on the roster. No policy names it:
	// it counts as soon as the gateway has a roster (checkProofs refuses it).
	App ProofKind = "app"
)

// Gateway is the `gateway:` key of the policy: which proofs this installation
// accepts. One file may have it. Absent, Proofs is [passkey] and File is empty.
type Gateway struct {
	Proofs []ProofKind // sorted, no duplicates, not empty
	// NoticesTo names the notice hub of every gateway: the one that sends
	// the notices of all. Empty: see Member.NoticesTo.
	NoticesTo string
	File      string
}

type Policy struct {
	Gateway Gateway
	Members []Member // the gateways: key, sorted by name
	Sources []Source
	Tools   []Tool
	Callers []Caller
	// Adapters are the scripts of the adapters/ folders, sorted by name.
	Adapters []Adapter
}

// Source is a secret source that the policy declares: one 1Password account.
type Source struct {
	secrets.Source
	File string
}

// ToolKind is how the gateway serves a tool. An http tool gets its secret into
// the header of a proxied call. An aws tool serves no host: AWS signs each
// request on the client, so the gateway gives STS keys through
// credential_process instead. An ssh tool serves no host either: its secrets
// are private keys, and the gateway signs with them for an SSH agent.
type ToolKind string

const (
	ToolHTTP ToolKind = "http"
	ToolAWS  ToolKind = "aws"
	ToolSSH  ToolKind = "ssh"
)

// AWSKey is what the gateway needs next to a secret access key to ask STS for
// keys. The access key ID is not a secret: AWS sends it in the clear in every
// request.
type AWSKey struct {
	AccessKeyID string
	RoleARN     string        // empty: the keys are the IAM user's own
	Duration    time.Duration // of the STS keys, 15m to 12h
	// SessionPolicy is the IAM policy that STS gets with the call, as compact
	// JSON, or empty. The keys then have only the rights that both the policy
	// and the user or role allow. It is a string, so AWSKey stays comparable.
	SessionPolicy string
	// MFA is the virtual MFA device whose code goes with GetSessionToken, so
	// that the keys may call IAM. The zero MFADevice is none.
	MFA MFADevice
}

// MFADevice is a virtual MFA device of the IAM user. The gateway holds its
// TOTP seed as a second value of the secret, read from Seed in the secret's
// own source, and makes each code itself.
type MFADevice struct {
	Serial string            // the device's ARN
	Seed   secrets.Reference // where its seed is
}

// HasMFA says whether the keys come from GetSessionToken with an MFA code.
func (k AWSKey) HasMFA() bool { return k.MFA.Serial != "" }

// Call is the STS action that gives the keys. A role gives AssumeRole. With
// no role, a session policy gives GetFederationToken, and no session policy
// gives GetSessionToken: the IAM user's own rights, but no IAM API call
// without MFA.
func (k AWSKey) Call() string {
	switch {
	case k.RoleARN != "":
		return "AssumeRole"
	case k.SessionPolicy != "":
		return "GetFederationToken"
	}
	return "GetSessionToken"
}

// DurationText prints the duration as 1h, not 1h0m0s.
func (k AWSKey) DurationText() string { return shortDuration(k.Duration) }

// PlaceKind is a part of an HTTP request that can carry a token.
type PlaceKind string

const (
	InHeader PlaceKind = "header"
	InQuery  PlaceKind = "query"
)

// Place is where a caller puts its gateway token and where the gateway puts the
// secret: the header or the query parameter called Name.
type Place struct {
	Kind PlaceKind
	Name string
}

func (p Place) String() string {
	if p.Kind == InQuery {
		return "query parameter " + p.Name
	}
	return "header " + p.Name
}

// Token is how an http tool finds the gateway token in a call and puts the
// secret in its place. It is one of a token place, or later an adapter, never both.
type Token struct {
	Place Place
	// Adapter, when it names a script, sets Place to zero: the script finds
	// the token and sets the secret.
	Adapter AdapterRef
	// Exchange, when it is not zero, makes the gateway put a short token in the
	// place, not the secret.
	Exchange Exchange
}

// IsZero is true for a tool that has no token, that is, any tool that is not http.
func (t Token) IsZero() bool {
	return t.Place == Place{} && t.Adapter == AdapterRef{} && t.Exchange.IsZero()
}

// Tool has Hosts and Token only when its Kind is ToolHTTP, AWS only when it
// is ToolAWS, and SSH only when it is ToolSSH.
type Tool struct {
	Name  string
	Kind  ToolKind
	Hosts []string
	// Connect, when it is not zero, is where the gateway connects for every
	// call to a host of the tool, in place of the host itself.
	Connect Connect
	Token   Token
	Secrets map[string]secrets.Location // by secret name. For an aws tool, Reference is the secret access key.
	AWS     map[string]AWSKey           // by secret name
	SSH     map[string]SSHKey           // by secret name. For an ssh tool, Reference is the private key.
	// With holds, by secret name and then value name, the references of the
	// other values of an http secret, read from the secret's own source.
	With map[string]map[string]secrets.Reference
	// Gateways lists, by secret name, the gateways that load the secret,
	// sorted. A secret with no entry loads on every gateway, and a stage
	// refuses it when the policy lists more than one. OnGateway drops
	// the others, so a gateway never holds a secret that is not for it.
	Gateways map[string][]string
	// Titles says, by secret name, what the secret opens, in the words of the
	// owner. It gives no right: only a request for an approval on use shows it.
	Titles map[string]string
	File   string
}

type Caller struct {
	Name       string
	Kind       Kind
	SessionTTL time.Duration // agents only
	Proof      Proof
	Grants     map[SecretID]Grant
	File       string
}

// Grant is the whole rule of one secret that a caller may use: the calls that
// wait for an approval on the phone, and the calls that the gateway refuses.
// The zero value lets each call through.
type Grant struct {
	// Approval is the ask of the whole grant: every use waits, and one approval
	// holds as the mark says.
	Approval Approval
	// AskRules are the rules whose calls wait, each with its own mark, sorted
	// (ADR 0070). They are for a secret of an http tool. A grant has Approval
	// or AskRules in its file, never both.
	AskRules []AskRule
	// Deny are the operation rules whose calls the gateway refuses with this
	// secret (ADR 0069), sorted. They are for a secret of an http tool.
	Deny []Rule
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
	Source    string `yaml:"source,omitempty"`
	Reference string `yaml:"reference"`
	// The next five are for the secrets of an aws tool.
	AccessKeyID   string    `yaml:"access_key_id,omitempty"`
	RoleARN       string    `yaml:"role_arn,omitempty"`
	Duration      string    `yaml:"duration,omitempty"`
	SessionPolicy yaml.Node `yaml:"session_policy,omitempty"` // a list of IAM statements
	MFA           *fileMFA  `yaml:"mfa,omitempty"`
	// The next three are for the secrets of an ssh tool.
	PublicKey  string              `yaml:"public_key,omitempty"`
	SSHHosts   map[string][]string `yaml:"hosts,omitempty"` // host name -> host keys
	Namespaces []string            `yaml:"namespaces,omitempty"`
	Gateways   []string            `yaml:"gateways,omitempty"`
	Title      string              `yaml:"title,omitempty"`
	// With is for the secrets of an http tool: more named values.
	With map[string]string `yaml:"with,omitempty"`
}

// kindFields names each field of a secret that only one kind of tool takes,
// and whether fs sets it.
func (fs fileSecret) kindFields() []kindField {
	return []kindField{
		{"access_key_id", ToolAWS, fs.AccessKeyID != ""}, {"role_arn", ToolAWS, fs.RoleARN != ""},
		{"duration", ToolAWS, fs.Duration != ""}, {"session_policy", ToolAWS, !fs.SessionPolicy.IsZero()},
		{"mfa", ToolAWS, fs.MFA != nil},
		{"public_key", ToolSSH, fs.PublicKey != ""}, {"hosts", ToolSSH, fs.SSHHosts != nil},
		{"namespaces", ToolSSH, fs.Namespaces != nil},
		{"with", ToolHTTP, fs.With != nil},
	}
}

type kindField struct {
	name string
	kind ToolKind
	set  bool
}

type fileMFA struct {
	Serial    string `yaml:"serial"`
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
	Kind  string   `yaml:"kind,omitempty"`
	Hosts []string `yaml:"hosts,omitempty"`
	// Header is the short form of token: {header: NAME}.
	Header string     `yaml:"header,omitempty"`
	Token  *fileToken `yaml:"token,omitempty"`
	// Adapter names adapters/NAME.star, which replaces the token place.
	Adapter     string `yaml:"adapter,omitempty"`
	AdapterBody bool   `yaml:"adapter_body,omitempty"`
	// Exchange is for an http tool with a token place.
	Exchange *fileExchange `yaml:"exchange,omitempty"`
	// Connect is for an http tool: HOST or HOST:PORT.
	Connect *string               `yaml:"connect,omitempty"`
	Secrets map[string]fileSecret `yaml:"secrets"`
}

type fileToken struct {
	Header string `yaml:"header,omitempty"`
	Query  string `yaml:"query,omitempty"`
}

type fileSource struct {
	Kind    string `yaml:"kind"`
	Account string `yaml:"account,omitempty"`
	ReadBy  string `yaml:"read_by,omitempty"`
}

type fileCaller struct {
	Kind       string                `yaml:"kind"`
	SessionTTL string                `yaml:"session_ttl,omitempty"`
	Proof      string                `yaml:"proof,omitempty"`
	Grants     map[string]grantNames `yaml:"grants,omitempty"`
	// Ask has, by tool/secret, a mark for the whole grant or a map from rule
	// to mark (ADR 0070).
	Ask map[string]fileAsk `yaml:"ask,omitempty"`
	// Approvals is the old name of ask, with marks for whole grants only. It
	// goes away; Files never writes it.
	Approvals map[string]string `yaml:"approvals,omitempty"`
	// Deny has the deny rules of each grant, by tool/secret (ADR 0069).
	Deny map[string][]string `yaml:"deny,omitempty"`
}

type fileGateway struct {
	Proofs    []string `yaml:"proofs,omitempty"`
	NoticesTo string   `yaml:"notices_to,omitempty"`
}

type file struct {
	Gateway *fileGateway          `yaml:"gateway,omitempty"`
	Members map[string]fileMember `yaml:"gateways,omitempty"`
	Sources map[string]fileSource `yaml:"sources,omitempty"`
	Tools   map[string]fileTool   `yaml:"tools,omitempty"`
	Callers map[string]fileCaller `yaml:"callers,omitempty"`
}

var (
	headerName = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
	// queryName is a query parameter that needs no escaping in a URL.
	queryName = regexp.MustCompile(`^[A-Za-z0-9._~-]+$`)
	hostName  = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)
	entryName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	// accessKeyID is the documented shape of an AWS access key ID: 16 to 128
	// upper-case letters and digits.
	accessKeyID = regexp.MustCompile(`^[A-Z0-9]{16,128}$`)
	roleARN     = regexp.MustCompile(`^arn:aws[a-z-]*:iam::[0-9]{12}:role/[\w+=,.@/-]+$`)
	mfaSerial   = regexp.MustCompile(`^arn:aws:iam::\d{12}:mfa/[\w+=,.@-]+$`)
	// gatewayName is one DNS label: the tailnet machine name of a gateway.
	gatewayName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)
)

// Load reads every policy file under dir, at any depth (see IsPolicyFile), and joins them with
// LoadFiles. The errors name each file by its path under dir.
func Load(dir string) (Policy, error) {
	files := map[string][]byte{}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !IsPolicyFile(path) {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read policy: %w", err)
		}
		files[path] = data
		return nil
	})
	if err != nil {
		return Policy{}, fmt.Errorf("read policy folder: %w", err)
	}
	return LoadFiles(files)
}

// LoadFiles joins the *.yaml files of a policy folder that is in memory (file
// name -> bytes) and checks the result, so a caller that has no path to the
// folder can check a policy. Other files are ignored. Files are read in sorted
// order, and no file overrides another: a tool, a caller, a host or the
// gateway key in two files is an error that names both. Tools and callers come
// out sorted by name.
func LoadFiles(files map[string][]byte) (Policy, error) { return loadFiles(files, false) }

// LoadApprovedFiles is LoadFiles for the approved policy that the gateway
// keeps on disk. A policy that an older version approved has no read_by on its
// sources, and the gateway was then the only reader, so a source with none
// reads as read_by: gateway. A staged policy never gets this: it names the
// reader of each source.
func LoadApprovedFiles(files map[string][]byte) (Policy, error) { return loadFiles(files, true) }

func loadFiles(files map[string][]byte, legacyReadBy bool) (Policy, error) {
	paths := sortedNames(files)
	paths = slices.DeleteFunc(paths, func(path string) bool { return !IsPolicyFile(path) })
	if !slices.ContainsFunc(paths, func(path string) bool { return !isAdapterFile(path) }) {
		return Policy{}, errors.New("policy has no .yaml file")
	}

	var p Policy
	var err error
	if p.Adapters, err = loadAdapters(files, paths); err != nil {
		return Policy{}, err
	}
	sourceFile := map[string]string{}
	toolFile := map[string]string{}
	callerFile := map[string]string{}
	memberFile := map[string]string{}
	hostOwner := map[string]*Tool{}
	for _, path := range paths {
		if isAdapterFile(path) {
			continue
		}
		f, err := parseFile(path, files[path])
		if err != nil {
			return Policy{}, err
		}
		if f.Gateway != nil {
			if p.Gateway.File != "" {
				return Policy{}, fmt.Errorf("policy: gateway is in %s and %s", p.Gateway.File, path)
			}
			if p.Gateway, err = checkGateway(*f.Gateway, path); err != nil {
				return Policy{}, err
			}
		}
		for name, fm := range f.Members {
			if other, dup := memberFile[name]; dup {
				return Policy{}, fmt.Errorf("policy: gateway %s is in %s and %s", name, other, path)
			}
			memberFile[name] = path
			m, err := checkMember(name, fm, path)
			if err != nil {
				return Policy{}, err
			}
			p.Members = append(p.Members, m)
		}
		for name, fs := range f.Sources {
			if other, dup := sourceFile[name]; dup {
				return Policy{}, fmt.Errorf("policy: source %s is in %s and %s", name, other, path)
			}
			sourceFile[name] = path
			src, err := checkSource(name, fs, path, legacyReadBy)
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
	sortMembers(p.Members)
	if err := p.checkMembers(); err != nil {
		return Policy{}, err
	}
	sort.Slice(p.Sources, func(i, j int) bool { return p.Sources[i].Name < p.Sources[j].Name })
	sort.Slice(p.Tools, func(i, j int) bool { return p.Tools[i].Name < p.Tools[j].Name })
	sort.Slice(p.Callers, func(i, j int) bool { return p.Callers[i].Name < p.Callers[j].Name })

	if p.Gateway.File == "" {
		p.Gateway.Proofs = []ProofKind{Passkey}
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
	if err := p.checkAdapterRefs(); err != nil {
		return Policy{}, err
	}
	for _, c := range p.Callers {
		if err := p.checkGrants(c); err != nil {
			return Policy{}, err
		}
	}
	return p, nil
}

func parseFile(path string, data []byte) (file, error) {
	var f file
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil && !errors.Is(err, io.EOF) {
		return file{}, fmt.Errorf("parse policy %s: %w", path, err)
	}
	return f, nil
}

func checkGateway(fg fileGateway, path string) (Gateway, error) {
	if fg.NoticesTo != "" && !gatewayName.MatchString(fg.NoticesTo) {
		return Gateway{}, fmt.Errorf("policy %s: gateway: notices_to: %q is not a gateway name: use its tailnet machine name, such as macbook-tds-1", path, fg.NoticesTo)
	}
	g := Gateway{Proofs: []ProofKind{Passkey}, NoticesTo: fg.NoticesTo, File: path}
	if fg.Proofs == nil && fg.NoticesTo != "" {
		return g, nil
	}
	var err error
	if g.Proofs, err = checkProofs(fg.Proofs); err != nil {
		return Gateway{}, fmt.Errorf("policy %s: gateway: %w", path, err)
	}
	return g, nil
}

// touchID was the proof of a Touch ID program on the Mac. The vakhter app took
// its place and needs no word in the policy, so the word does nothing. An old
// policy with it still loads, and Deprecations says to remove it.
const touchID = "touch_id"

// checkProofs reads the proofs of the gateway: key or of one entry of
// gateways:, sorted.
func checkProofs(names []string) ([]ProofKind, error) {
	if len(names) == 0 {
		return nil, errors.New("proofs: must list at least one proof, for example proofs: [passkey]")
	}
	var out []ProofKind
	for _, name := range names {
		kind := ProofKind(name)
		switch kind {
		case Passkey:
		case touchID:
			continue
		default:
			return nil, fmt.Errorf("proof must be passkey, got %q", name)
		}
		if slices.Contains(out, kind) {
			return nil, fmt.Errorf("proof %s is listed twice", name)
		}
		out = append(out, kind)
	}
	if len(out) == 0 {
		return []ProofKind{Passkey}, nil
	}
	slices.Sort(out)
	return out, nil
}

const (
	minAWSDuration     = 15 * time.Minute
	maxAWSDuration     = 12 * time.Hour
	defaultAWSDuration = time.Hour
)

func checkTool(name string, ft fileTool, path string) (Tool, error) {
	if !entryName.MatchString(name) {
		return Tool{}, fmt.Errorf("policy %s: %q is not a valid tool name", path, name)
	}
	t := Tool{Name: name, Kind: ToolKind(ft.Kind), File: path}
	var err error
	switch t.Kind {
	case "", ToolHTTP:
		t.Kind = ToolHTTP
		err = checkHTTPTool(&t, ft)
	case ToolAWS:
		err = checkAWSTool(&t, ft)
	case ToolSSH:
		err = checkSSHTool(&t, ft)
	default:
		err = fmt.Errorf("policy %s: tool %s: kind must be one of %s, got %q", path, name, ToolHTTP+", "+ToolAWS+", "+ToolSSH, ft.Kind)
	}
	if err != nil {
		return Tool{}, err
	}
	return t, nil
}

func checkHTTPTool(t *Tool, ft fileTool) error {
	name, path := t.Name, t.File
	if len(ft.Hosts) == 0 {
		return fmt.Errorf("policy %s: tool %s has no hosts", path, name)
	}
	for _, h := range ft.Hosts {
		if !hostName.MatchString(h) {
			return fmt.Errorf("policy %s: tool %s: host %q must be lowercase with no port", path, name, h)
		}
	}
	t.Hosts = ft.Hosts
	if ft.Connect != nil {
		c, err := ParseConnect(*ft.Connect)
		if err != nil {
			return fmt.Errorf("policy %s: tool %s: connect: %w", path, name, err)
		}
		t.Connect = c
	}
	if ft.Adapter != "" {
		switch {
		case ft.Header != "" || ft.Token != nil:
			return fmt.Errorf("policy %s: tool %s: adapter: finds the token and sets the secret, so the tool has no header: and no token:", path, name)
		case ft.Exchange != nil:
			return fmt.Errorf("policy %s: tool %s: adapter: has no exchange: block; the script defines exchange(secret)", path, name)
		case !entryName.MatchString(ft.Adapter):
			return fmt.Errorf("policy %s: tool %s: %q is not a valid adapter name", path, name, ft.Adapter)
		}
		t.Token = Token{Adapter: AdapterRef{Name: ft.Adapter, Body: ft.AdapterBody}}
	} else {
		if ft.AdapterBody {
			return fmt.Errorf("policy %s: tool %s: adapter_body: needs adapter:", path, name)
		}
		place, err := checkPlace(ft, name, path)
		if err != nil {
			return err
		}
		t.Token = Token{Place: place}
		if ft.Exchange != nil {
			if t.Token.Exchange, err = checkExchange(*ft.Exchange, ft.Hosts, name, path); err != nil {
				return err
			}
		}
	}
	return checkSecrets(t, ft, func(sname string, fs fileSecret) error {
		at := fmt.Sprintf("policy %s: tool %s: secret %s", path, name, sname)
		with, err := checkWith(fs.With, at)
		if err != nil {
			return err
		}
		if len(with) > 0 {
			if t.With == nil {
				t.With = map[string]map[string]secrets.Reference{}
			}
			t.With[sname] = with
		}
		if len(with) > 0 && t.Token.Exchange.IsZero() && t.Token.Adapter.Name == "" {
			return fmt.Errorf("%s: with: needs an exchange: or an adapter: on the tool, which reads each value", at)
		}
		for _, n := range t.Token.Exchange.Names() {
			if _, ok := with[n]; n != SecretPlaceholder && !ok {
				return fmt.Errorf("%s: the exchange form uses {%s}, and the secret has no with: %s", at, n, n)
			}
		}
		return nil
	})
}

// checkPlace reads the one token place of an http tool: header: NAME, or
// token: {header: NAME} or token: {query: NAME}.
func checkPlace(ft fileTool, name, path string) (Place, error) {
	var named []Place
	if ft.Header != "" {
		named = append(named, Place{InHeader, ft.Header})
	}
	if ft.Token != nil {
		if ft.Token.Header != "" {
			named = append(named, Place{InHeader, ft.Token.Header})
		}
		if ft.Token.Query != "" {
			named = append(named, Place{InQuery, ft.Token.Query})
		}
	}
	switch {
	case len(named) == 0:
		return Place{}, fmt.Errorf("tool %s (%s): header: or token: is required, for example header: Authorization", name, path)
	case len(named) > 1:
		return Place{}, fmt.Errorf("policy %s: tool %s: name one token place: header:, token: {header: NAME} or token: {query: NAME}", path, name)
	}
	place := named[0]
	if place.Kind == InHeader && !headerName.MatchString(place.Name) {
		return Place{}, fmt.Errorf("policy %s: tool %s: %q is not a valid header name", path, name, place.Name)
	}
	if place.Kind == InQuery && !queryName.MatchString(place.Name) {
		return Place{}, fmt.Errorf("policy %s: tool %s: %q is not a valid query parameter name: use letters, digits and . _ ~ -", path, name, place.Name)
	}
	return place, nil
}

func checkAWSTool(t *Tool, ft fileTool) error {
	name, path := t.Name, t.File
	switch {
	case ft.Connect != nil:
		return fmt.Errorf("policy %s: tool %s: connect: a tool of kind aws has no host to connect to", path, name)
	case len(ft.Hosts) > 0:
		return fmt.Errorf("policy %s: tool %s: hosts: a tool of kind aws serves no host", path, name)
	case ft.Header != "":
		return fmt.Errorf("policy %s: tool %s: header: a tool of kind aws has no header", path, name)
	case ft.Token != nil:
		return fmt.Errorf("policy %s: tool %s: token: a tool of kind aws has no token place", path, name)
	}
	t.AWS = map[string]AWSKey{}
	return checkSecrets(t, ft, func(sname string, fs fileSecret) error {
		at := fmt.Sprintf("policy %s: tool %s: secret %s", path, name, sname)
		key := AWSKey{AccessKeyID: fs.AccessKeyID, RoleARN: fs.RoleARN, Duration: defaultAWSDuration}
		switch {
		case !accessKeyID.MatchString(key.AccessKeyID):
			return fmt.Errorf("%s: access_key_id: must be the 16 to 128 upper-case letters and digits of an AWS access key ID, got %q", at, key.AccessKeyID)
		case key.RoleARN != "" && !roleARN.MatchString(key.RoleARN):
			return fmt.Errorf("%s: role_arn: must be an IAM role ARN such as arn:aws:iam::123456789012:role/name, got %q", at, key.RoleARN)
		}
		if fs.Duration != "" {
			d, err := time.ParseDuration(fs.Duration)
			if err != nil || d < minAWSDuration || d > maxAWSDuration {
				return fmt.Errorf("%s: duration: must be from 15m to 12h, got %q", at, fs.Duration)
			}
			key.Duration = d
		}
		if !fs.SessionPolicy.IsZero() {
			text, err := parseSessionPolicy(&fs.SessionPolicy)
			if err != nil {
				return fmt.Errorf("%s: session_policy: %w", at, err)
			}
			key.SessionPolicy = text
		}
		if fs.MFA != nil {
			// The code makes only GetSessionToken keys able to call IAM.
			switch {
			case key.RoleARN != "":
				return fmt.Errorf("%s: mfa: is for GetSessionToken, and a secret with a role_arn gets AssumeRole", at)
			case !fs.SessionPolicy.IsZero():
				return fmt.Errorf("%s: mfa: is for GetSessionToken, and a secret with a session_policy gets GetFederationToken", at)
			case !mfaSerial.MatchString(fs.MFA.Serial):
				return fmt.Errorf("%s: mfa: serial: must be the ARN of an IAM MFA device such as arn:aws:iam::123456789012:mfa/name, got %q", at, fs.MFA.Serial)
			case fs.MFA.Reference == "":
				return fmt.Errorf("%s: mfa: reference: is required, the reference of the TOTP seed of the device", at)
			}
			key.MFA = MFADevice{Serial: fs.MFA.Serial, Seed: secrets.Reference(fs.MFA.Reference)}
		}
		t.AWS[sname] = key
		return nil
	})
}

// checkSecrets sets the secrets of a tool of any kind, with the gateways of
// each, and calls checkKind for the fields that depend on the kind.
func checkSecrets(t *Tool, ft fileTool, checkKind func(name string, fs fileSecret) error) error {
	if len(ft.Secrets) == 0 {
		return fmt.Errorf("policy %s: tool %s has no secrets", t.File, t.Name)
	}
	t.Secrets = make(map[string]secrets.Location, len(ft.Secrets))
	for _, sname := range sortedNames(ft.Secrets) {
		fs := ft.Secrets[sname]
		if !entryName.MatchString(sname) {
			return fmt.Errorf("policy %s: tool %s: %q is not a valid secret name", t.File, t.Name, sname)
		}
		for _, f := range fs.kindFields() {
			if f.set && f.kind != t.Kind {
				return fmt.Errorf("policy %s: tool %s: secret %s: %s is for tools of kind %s", t.File, t.Name, sname, f.name, f.kind)
			}
		}
		if err := checkKind(sname, fs); err != nil {
			return err
		}
		if fs.Gateways != nil {
			names, err := checkGatewayNames(fs.Gateways)
			if err != nil {
				return fmt.Errorf("policy %s: tool %s: secret %s: gateways: %w", t.File, t.Name, sname, err)
			}
			if t.Gateways == nil {
				t.Gateways = map[string][]string{}
			}
			t.Gateways[sname] = names
		}
		if fs.Title != "" {
			if err := checkTitle(fs.Title); err != nil {
				return fmt.Errorf("policy %s: tool %s: secret %s: title: %w", t.File, t.Name, sname, err)
			}
			if t.Titles == nil {
				t.Titles = map[string]string{}
			}
			t.Titles[sname] = fs.Title
		}
		// The source has only its name here: placeSecrets finds it when all files are read.
		t.Secrets[sname] = secrets.Location{Source: secrets.Source{Name: fs.Source}, Reference: secrets.Reference(fs.Reference)}
	}
	return nil
}

// maxTitle keeps a title on one or two lines of a phone.
const maxTitle = 60

// checkTitle takes one line that shows as it is written.
func checkTitle(title string) error {
	if utf8.RuneCountInString(title) > maxTitle {
		return fmt.Errorf("must have at most %d characters", maxTitle)
	}
	if strings.TrimSpace(title) != title {
		return errors.New("must not start or end with a space")
	}
	for _, c := range title {
		if c == utf8.RuneError || !unicode.IsPrint(c) {
			return errors.New("must be one line of printable characters")
		}
	}
	return nil
}

// checkGatewayNames returns the names sorted. An empty list is refused: a
// secret that no gateway loads is a secret to delete.
func checkGatewayNames(names []string) ([]string, error) {
	if len(names) == 0 {
		return nil, errors.New("must list at least one gateway, or be left out when the policy has one gateway")
	}
	for _, n := range names {
		if !gatewayName.MatchString(n) {
			return nil, fmt.Errorf("%q is not a gateway name: give the tailnet machine name, such as macbook-tds-1", n)
		}
	}
	sorted := slices.Sorted(slices.Values(names))
	for i := 1; i < len(sorted); i++ {
		if sorted[i] == sorted[i-1] {
			return nil, fmt.Errorf("gateway %s is listed twice", sorted[i])
		}
	}
	return sorted, nil
}

func checkSource(name string, fs fileSource, path string, legacyReadBy bool) (Source, error) {
	if !entryName.MatchString(name) {
		return Source{}, fmt.Errorf("policy %s: %q is not a valid source name", path, name)
	}
	store, ok := secrets.StoreOf(fs.Kind)
	if !ok {
		return Source{}, fmt.Errorf("policy %s: source %s: kind must be one of %s, got %q", path, name, strings.Join(secrets.Kinds(), ", "), fs.Kind)
	}
	readBy := secrets.ReadBy(fs.ReadBy)
	switch {
	case readBy == "" && legacyReadBy:
		readBy = secrets.ByGateway
	case readBy != secrets.ByOwner && readBy != secrets.ByGateway:
		return Source{}, fmt.Errorf("policy %s: source %s: read_by: must be owner or gateway, got %q", path, name, fs.ReadBy)
	}
	src := secrets.Source{Name: name, Kind: fs.Kind, Account: fs.Account, ReadBy: readBy}
	if err := store.CheckSource(src); err != nil {
		return Source{}, fmt.Errorf("policy %s: source %s: %w", path, name, err)
	}
	return Source{Source: src, File: path}, nil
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
		// A policy that declares no source reads from op's default account.
		kind := loc.Source.Kind
		if kind == "" {
			kind = "1password"
		}
		if err := secrets.MustStoreOf(kind).CheckReference(loc.Reference); err != nil {
			return fmt.Errorf("policy %s: tool %s: secret %s: %w", t.File, t.Name, sname, err)
		}
		parts := t.Parts(sname)
		for _, part := range t.sortedParts(sname) {
			if err := secrets.MustStoreOf(kind).CheckReference(parts[part]); err != nil {
				label := "with: " + string(part)
				if t.Kind == ToolAWS {
					label = "mfa"
				}
				return fmt.Errorf("policy %s: tool %s: secret %s: %s: reference: %w", t.File, t.Name, sname, label, err)
			}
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
		c.Grants = map[SecretID]Grant{}
	}
	for tool, names := range fc.Grants {
		if len(names) == 0 {
			return Caller{}, fmt.Errorf("policy %s: caller %s: grant to tool %s names no secret", path, name, tool)
		}
		for _, secret := range names {
			id := SecretID{Tool: tool, Name: secret}
			if _, twice := c.Grants[id]; twice {
				return Caller{}, fmt.Errorf("policy %s: caller %s: grant to tool %s names secret %s twice", path, name, tool, secret)
			}
			c.Grants[id] = Grant{}
		}
	}
	switch c.Kind {
	case Human, Agent:
	default:
		return Caller{}, fmt.Errorf("policy %s: caller %s: kind must be human or agent, got %q", path, name, fc.Kind)
	}
	if len(fc.Ask) > 0 && len(fc.Approvals) > 0 {
		return Caller{}, fmt.Errorf("policy %s: caller %s: ask and approvals are one key with two names; move the marks of approvals into ask", path, name)
	}
	grant := func(key, ref string) (SecretID, error) {
		id, err := secrets.ParseID(ref)
		if err != nil {
			return SecretID{}, fmt.Errorf("policy %s: caller %s: %s: %w", path, name, key, err)
		}
		if _, ok := c.Grants[id]; !ok {
			return SecretID{}, fmt.Errorf("policy %s: caller %s: %s: %s is not a grant of this caller", path, name, key, id)
		}
		return id, nil
	}
	asks := fc.Ask
	key := "ask"
	if len(fc.Approvals) > 0 {
		key = "approvals"
		asks = make(map[string]fileAsk, len(fc.Approvals))
		for ref, text := range fc.Approvals {
			asks[ref] = fileAsk{Mark: text}
		}
	}
	for ref, fa := range asks {
		id, err := grant(key, ref)
		if err != nil {
			return Caller{}, err
		}
		if !fa.ByRule {
			a, err := parseApproval(fa.Mark)
			if err != nil {
				return Caller{}, fmt.Errorf("policy %s: caller %s: %s: %s: %w", path, name, key, id, err)
			}
			g := c.Grants[id]
			g.Approval = a
			c.Grants[id] = g
			continue
		}
		rules, err := parseAskRules(fa.Rules)
		if err != nil {
			return Caller{}, fmt.Errorf("policy %s: caller %s: %s: %s: %w", path, name, key, id, err)
		}
		g := c.Grants[id]
		g.AskRules = rules
		c.Grants[id] = g
	}
	for ref, texts := range fc.Deny {
		id, err := grant("deny", ref)
		if err != nil {
			return Caller{}, err
		}
		rules, err := parseRules(texts)
		if err != nil {
			return Caller{}, fmt.Errorf("policy %s: caller %s: deny: %s: %w", path, name, id, err)
		}
		g := c.Grants[id]
		g.Deny = rules
		c.Grants[id] = g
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
	for _, id := range c.SecretIDs() {
		tool, secret, g := id.Tool, id.Name, c.Grants[id]
		t, ok := p.Tool(tool)
		if !ok {
			return fmt.Errorf("policy %s: caller %s: grant to unknown tool %s", c.File, c.Name, tool)
		}
		if _, ok := t.Secrets[secret]; !ok {
			return fmt.Errorf("policy %s: caller %s: tool %s has no secret %s", c.File, c.Name, tool, secret)
		}
		// A rule matches a method and a path, which only an http tool has.
		if len(g.Deny) > 0 && t.Kind != ToolHTTP {
			return fmt.Errorf("policy %s: caller %s: deny: %s: tool %s is of kind %s, and operation rules are for http tools only", c.File, c.Name, id, tool, t.Kind)
		}
		if len(g.AskRules) > 0 && t.Kind != ToolHTTP {
			return fmt.Errorf("policy %s: caller %s: ask: %s: tool %s is of kind %s, and operation rules are for http tools only; give the whole grant a mark, such as %s: 15m", c.File, c.Name, id, tool, t.Kind, id)
		}
		// An agent gets AWS keys only with the rights that its work needs, or
		// with wider rights only after a person approves on the phone.
		if c.Kind == Agent && t.Kind == ToolAWS && t.AWS[secret].SessionPolicy == "" && !g.Approval.Needed() {
			return fmt.Errorf("policy %s: caller %s: grant %s: a caller of kind agent may use an aws secret only with a session_policy or an approval on use, and secret %s of tool %s (%s) has no session_policy, and the grant has no approval, for example ask: {%s: 15m}",
				c.File, c.Name, id, secret, tool, t.File, id)
		}
		// Keys that may call IAM go out only after a person approves on the phone.
		if t.AWS[secret].HasMFA() && !g.Approval.Needed() {
			return fmt.Errorf("policy %s: caller %s: grant %s: secret %s of tool %s (%s) has mfa, so the grant needs an approval on use, for example ask: {%s: 15m}",
				c.File, c.Name, id, secret, tool, t.File, id)
		}
	}
	return nil
}

// Tool finds a tool by its name.
func (p Policy) Tool(name string) (Tool, bool) {
	for _, t := range p.Tools {
		if t.Name == name {
			return t, true
		}
	}
	return Tool{}, false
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

// SecretIDs lists the secrets that c has a grant for, sorted by TOOL/SECRET.
func (c Caller) SecretIDs() []SecretID {
	return slices.SortedFunc(maps.Keys(c.Grants), func(a, b SecretID) int {
		return strings.Compare(a.String(), b.String())
	})
}

// SecretNames lists the secrets of one tool that c has a grant for, sorted.
func (c Caller) SecretNames(tool string) []string {
	var names []string
	for _, id := range c.SecretIDs() {
		if id.Tool == tool {
			names = append(names, id.Name)
		}
	}
	return names
}

// Secret finds the secret that one call of this caller to a tool gets. pick is
// the secret name the call sent after '#' on its gateway token, or empty. With
// no pick, a grant of one secret gives that secret, and a grant of several
// gives PickRequired.
func (c Caller) Secret(tool, pick string) (SecretID, Refusal) {
	names := c.SecretNames(tool)
	switch {
	case len(names) == 0:
		return SecretID{}, NoGrant
	case pick == "" && len(names) > 1:
		return SecretID{}, PickRequired
	case pick == "":
		return SecretID{Tool: tool, Name: names[0]}, ""
	}
	if slices.Contains(names, pick) {
		return SecretID{Tool: tool, Name: pick}, ""
	}
	return SecretID{}, PickNotGranted
}

// GrantedLocations maps each secret that some grant names to its location,
// for secrets.Load. A secret that no grant names is not loaded. A secret with
// parts (see Tool.Parts) also maps each, in the secret's own source.
func (p Policy) GrantedLocations() map[SecretID]secrets.Location {
	refs := map[SecretID]secrets.Location{}
	for _, c := range p.Callers {
		for id := range c.Grants {
			t, ok := p.Tool(id.Tool)
			if !ok {
				continue
			}
			loc := t.Secrets[id.Name]
			refs[id] = loc
			for part, ref := range t.Parts(id.Name) {
				refs[id.With(part)] = secrets.Location{Source: loc.Source, Reference: ref}
			}
		}
	}
	return refs
}

// OwnerSources names the sources that the owner reads, sorted.
func (p Policy) OwnerSources() []string {
	var names []string
	for _, s := range p.Sources {
		if s.ReadBy == secrets.ByOwner {
			names = append(names, s.Name)
		}
	}
	return names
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

package policy

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/glebglazov/vakhter/internal/secrets"
)

// Exchange turns the long-lived secret of an http tool into a short token
// before each call that needs one: the gateway sends Form to URL, reads the
// short token from the JSON field Token of the answer, and puts it in the
// token place in place of the secret. Form values may hold {secret}, the
// secret's own value, and {name} for each of its `with:` values.
//
// The URL's host is a host of the tool, so an exchange sends the secret to no
// new place. The zero Exchange means the tool has none.
type Exchange struct {
	URL   string
	Form  map[string]string
	Token string // the JSON field of the access token
}

// DefaultExchangeToken is the field of the answer that holds the access token.
const DefaultExchangeToken = "access_token"

// IsZero says the tool has no exchange.
func (e Exchange) IsZero() bool { return e.URL == "" }

// Host is the host name of the URL, which the policy check made a host of the tool.
func (e Exchange) Host() string {
	u, err := url.Parse(e.URL)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// Rotates says whether the gateway may keep the refresh_token of an answer as
// the secret for the next exchange: only when the form is a refresh_token
// grant that sends the secret itself as its refresh_token. Any other form, a
// client_credentials one for example, sends the secret as something else, and
// a returned refresh_token is not that secret.
func (e Exchange) Rotates() bool {
	return e.Form["grant_type"] == "refresh_token" && e.Form["refresh_token"] == "{"+SecretPlaceholder+"}"
}

// FormKeys lists the form's names, sorted.
func (e Exchange) FormKeys() []string { return sortedNames(e.Form) }

// String is the exchange as an approver reads it. It holds placeholders, never values.
func (e Exchange) String() string {
	pairs := make([]string, 0, len(e.Form))
	for _, k := range e.FormKeys() {
		pairs = append(pairs, k+"="+e.Form[k])
	}
	return fmt.Sprintf("%s with form %s, token field %s", e.URL, strings.Join(pairs, ", "), e.Token)
}

// Placeholder is the shape of a name in a form value: {secret} or {client_id}.
var placeholder = regexp.MustCompile(`\{([A-Za-z][A-Za-z0-9_]*)\}`)

// SecretPlaceholder is the placeholder of the main value of the secret.
const SecretPlaceholder = "secret"

// Names lists the placeholders that the form uses, sorted and without repeats.
func (e Exchange) Names() []string {
	seen := map[string]bool{}
	for _, v := range e.Form {
		for _, m := range placeholder.FindAllStringSubmatch(v, -1) {
			seen[m[1]] = true
		}
	}
	return sortedNames(seen)
}

type fileExchange struct {
	URL   string            `yaml:"url"`
	Form  map[string]string `yaml:"form"`
	Token string            `yaml:"token,omitempty"`
}

func checkExchange(fe fileExchange, hosts []string, name, path string) (Exchange, error) {
	at := fmt.Sprintf("policy %s: tool %s: exchange", path, name)
	u, err := url.Parse(fe.URL)
	switch {
	case err != nil || u.Scheme != "https" || u.Hostname() == "":
		return Exchange{}, fmt.Errorf("%s: url: must be an https URL, got %q", at, fe.URL)
	case u.User != nil || u.Port() != "":
		return Exchange{}, fmt.Errorf("%s: url: must have no user and no port", at)
	case !slices.Contains(hosts, u.Hostname()):
		return Exchange{}, fmt.Errorf("%s: url: host %s is not a host of the tool; the exchange sends the secret only to a host of the tool (hosts: %s)", at, u.Hostname(), strings.Join(hosts, ", "))
	case len(fe.Form) == 0:
		return Exchange{}, fmt.Errorf("%s: form: is required, for example {grant_type: refresh_token, refresh_token: \"{secret}\"}", at)
	}
	e := Exchange{URL: fe.URL, Form: fe.Form, Token: fe.Token}
	if e.Token == "" {
		e.Token = DefaultExchangeToken
	}
	for _, k := range e.FormKeys() {
		if k == "" {
			return Exchange{}, fmt.Errorf("%s: form: a name is empty", at)
		}
	}
	if !slices.Contains(e.Names(), SecretPlaceholder) {
		return Exchange{}, fmt.Errorf("%s: form: no value uses {secret}, so the secret would not be used", at)
	}
	return e, nil
}

// checkWith reads the `with:` values of one secret. Each name must be a
// part name other than "secret", which names the main value in a form.
func checkWith(with map[string]string, at string) (map[string]secrets.Reference, error) {
	if len(with) == 0 {
		return nil, nil
	}
	out := make(map[string]secrets.Reference, len(with))
	for name, ref := range with {
		switch {
		case !secrets.ValidPart(name) || name == SecretPlaceholder:
			return nil, fmt.Errorf("%s: with: %q is not a valid name: use a letter, then letters, digits and _, and not \"secret\"", at, name)
		case ref == "":
			return nil, fmt.Errorf("%s: with: %s: a reference is required", at, name)
		}
		out[name] = secrets.Reference(ref)
	}
	return out, nil
}

// Parts lists the values of a secret other than its main one, with their
// references: the `with:` values of an http secret, or the seed of the MFA
// device of an aws secret. The gateway loads, holds, hands over and relays each
// as the part of the same name of that secret.
func (t Tool) Parts(secret string) map[secrets.Part]secrets.Reference {
	parts := map[secrets.Part]secrets.Reference{}
	for name, ref := range t.With[secret] {
		parts[secrets.Part(name)] = ref
	}
	if key := t.AWS[secret]; key.HasMFA() {
		parts[secrets.MFASeed] = key.MFA.Seed
	}
	return parts
}

// sortedParts lists the part names of a secret, sorted.
func (t Tool) sortedParts(secret string) []secrets.Part {
	parts := t.Parts(secret)
	names := make([]secrets.Part, 0, len(parts))
	for p := range parts {
		names = append(names, p)
	}
	sort.Slice(names, func(i, j int) bool { return names[i] < names[j] })
	return names
}

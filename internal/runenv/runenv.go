// Package runenv builds the environment that `vakhter run` gives a command:
// token references filled with the caller's gateway token, and the proxy and
// CA variables that send the command's HTTPS through the tool gateway. The
// caller gets an env it can exec; it never sees how a reference is parsed.
package runenv

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const (
	// TokenVar is the env var that holds the caller's gateway token.
	TokenVar    = "VAKHTER_TOKEN"
	IntentVar   = "VAKHTER_INTENT"
	refPrefix   = "vakhter://"
	CAFile      = "ca.pem"
	BundleFile  = "ca-bundle.pem"
	sslCertFile = "SSL_CERT_FILE"
)

// IsReference says whether an env value is a token reference, which Fill
// replaces.
func IsReference(value string) bool { return strings.HasPrefix(value, refPrefix) }

// entryName is the policy's pattern for tool and secret names.
var entryName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// Options says where the gateway and its CA files are.
type Options struct {
	Proxy      string // host:port of the tool gateway
	CAPath     string // the gateway CA, for NODE_EXTRA_CA_CERTS
	BundlePath string // public roots plus the gateway CA, for SSL_CERT_FILE
	// Intent is the ID of the command's intent, or empty. Each filled token
	// carries it after a '~', and the SSH agent gets it in VAKHTER_INTENT.
	Intent string
}

// Fill returns environ with each token reference replaced by the gateway
// token (and the intent and the pick, when there are), and with the proxy and
// CA variables set. A value is a token reference only when all of it is one.
// Errors name a variable, never the token.
func Fill(environ []string, o Options) ([]string, error) {
	token := ""
	for _, kv := range environ {
		if v, ok := strings.CutPrefix(kv, TokenVar+"="); ok {
			token = v
		}
	}
	proxyURL := "http://" + o.Proxy
	set := [][2]string{
		{"HTTPS_PROXY", proxyURL},
		{"https_proxy", proxyURL},
		// Ruby's net-http-persistent (Bundler) reads only http_proxy, also for HTTPS.
		{"HTTP_PROXY", proxyURL},
		{"http_proxy", proxyURL},
		// Node 24 ignores the proxy variables without this, and would send the
		// filled gateway token straight to the tool's host.
		{"NODE_USE_ENV_PROXY", "1"},
		{"NODE_EXTRA_CA_CERTS", o.CAPath},
		{sslCertFile, o.BundlePath},
	}
	if o.Intent != "" {
		set = append(set, [2]string{IntentVar, o.Intent})
	}

	out := make([]string, 0, len(environ)+len(set))
	for _, kv := range environ {
		name, value, _ := strings.Cut(kv, "=")
		// An intent of an outer command must not pass for this one's.
		if name == IntentVar || slices.ContainsFunc(set, func(p [2]string) bool { return p[0] == name }) {
			continue
		}
		if strings.HasPrefix(value, refPrefix) {
			prefix, suffix, err := parseRef(value)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
			if token == "" {
				return nil, fmt.Errorf("%s is not set", TokenVar)
			}
			word := token
			if o.Intent != "" {
				word += "~" + o.Intent
			}
			kv = name + "=" + prefix + word + suffix
		}
		out = append(out, kv)
	}
	for _, p := range set {
		out = append(out, p[0]+"="+p[1])
	}
	return out, nil
}

// parseRef checks vakhter://[<user>@]<tool>[#<secret>] and returns what goes
// before and after the token. With a user the value is the user:password pair
// that git and Bundler put in a URL, where '#' must be escaped:
// vakhter://me@github#work gives "me:" and "%23work".
func parseRef(value string) (prefix, suffix string, err error) {
	rest, secret, hasPick := strings.Cut(strings.TrimPrefix(value, refPrefix), "#")
	user, tool, hasUser := strings.Cut(rest, "@")
	if !hasUser {
		user, tool = "", rest
	}
	if !entryName.MatchString(tool) || (hasPick && !entryName.MatchString(secret)) || (hasUser && !entryName.MatchString(user)) {
		return "", "", fmt.Errorf("%q is not a token reference: use vakhter://<tool>, vakhter://<tool>#<secret>, or vakhter://<user>@<tool>#<secret> for a user:token pair", value)
	}
	pickSign := "#"
	if hasUser {
		prefix, pickSign = user+":", "%23"
	}
	if hasPick {
		suffix = pickSign + secret
	}
	return prefix, suffix, nil
}

// BaseRoots finds the public roots that the bundle starts with: the incoming
// SSL_CERT_FILE unless it is the bundle itself (a nested `vakhter run`), else
// the first of fallbacks that exists.
func BaseRoots(environ []string, bundlePath string, fallbacks []string) (string, error) {
	for _, kv := range environ {
		if v, ok := strings.CutPrefix(kv, sslCertFile+"="); ok && v != "" && v != bundlePath {
			return v, nil
		}
	}
	for _, p := range fallbacks {
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	return "", fmt.Errorf("no public CA roots found: set SSL_CERT_FILE to a roots file, or install one at %s", strings.Join(fallbacks, " or "))
}

// WriteBundle makes bundlePath hold the roots file plus the gateway CA. It
// writes only when the content differs, through a temp file and a rename, so
// concurrent runs never see a half-written bundle.
func WriteBundle(bundlePath, rootsPath, caPath string) error {
	roots, err := os.ReadFile(rootsPath)
	if err != nil {
		return fmt.Errorf("read CA roots: %w", err)
	}
	ca, err := os.ReadFile(caPath)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%s does not exist: run `vakhter serve` once to make the gateway CA", caPath)
	}
	if err != nil {
		return fmt.Errorf("read gateway CA: %w", err)
	}
	if len(roots) > 0 && roots[len(roots)-1] != '\n' {
		roots = append(roots, '\n')
	}
	want := append(roots, ca...)
	if have, err := os.ReadFile(bundlePath); err == nil && bytes.Equal(have, want) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(bundlePath), 0o700); err != nil {
		return fmt.Errorf("write CA bundle: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(bundlePath), BundleFile+".*")
	if err != nil {
		return fmt.Errorf("write CA bundle: %w", err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(want); err != nil {
		tmp.Close()
		return fmt.Errorf("write CA bundle: %w", err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return fmt.Errorf("write CA bundle: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("write CA bundle: %w", err)
	}
	if err := os.Rename(tmp.Name(), bundlePath); err != nil {
		return fmt.Errorf("write CA bundle: %w", err)
	}
	return nil
}

package runenv

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

var opts = Options{Proxy: "127.0.0.1:7841", CAPath: "/h/ca.pem", BundlePath: "/h/ca-bundle.pem"}

func TestFillReplacesTokenReferencesOnly(t *testing.T) {
	in := []string{
		"VAKHTER_TOKEN=vkt_abc",
		"GH_TOKEN=vakhter://github",
		"NEW_RELIC_API_KEY=vakhter://newrelic#prod",
		"BUNDLE_RUBYGEMS__PKG__GITHUB__COM=vakhter://me@github#work",
		"GIT_PAIR=vakhter://me@github",
		"OTHER=op://Vault/item/field",
		"URL=see vakhter://github for more",
		"PLAIN=hello",
		"EMPTY=",
		"HTTPS_PROXY=http://old:1",
	}
	out, err := Fill(in, opts)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"GH_TOKEN=vkt_abc", "NEW_RELIC_API_KEY=vkt_abc#prod", "BUNDLE_RUBYGEMS__PKG__GITHUB__COM=me:vkt_abc%23work", "GIT_PAIR=me:vkt_abc", "OTHER=op://Vault/item/field",
		"URL=see vakhter://github for more", "PLAIN=hello", "EMPTY=", "VAKHTER_TOKEN=vkt_abc",
		"HTTPS_PROXY=http://127.0.0.1:7841", "https_proxy=http://127.0.0.1:7841", "HTTP_PROXY=http://127.0.0.1:7841", "http_proxy=http://127.0.0.1:7841",
		"NODE_USE_ENV_PROXY=1", "NODE_EXTRA_CA_CERTS=/h/ca.pem", "SSL_CERT_FILE=/h/ca-bundle.pem",
	} {
		if !slices.Contains(out, want) {
			t.Errorf("missing %q in %q", want, out)
		}
	}
	if slices.Contains(out, "HTTPS_PROXY=http://old:1") {
		t.Error("old proxy kept")
	}
}

func TestFillWithNoReferenceNeedsNoToken(t *testing.T) {
	if _, err := Fill([]string{"A=b"}, opts); err != nil {
		t.Fatal(err)
	}
}

func TestFillErrors(t *testing.T) {
	cases := map[string]struct {
		env  []string
		want string
	}{
		"no token":      {[]string{"GH=vakhter://github"}, "VAKHTER_TOKEN is not set"},
		"empty token":   {[]string{"VAKHTER_TOKEN=", "GH=vakhter://github"}, "VAKHTER_TOKEN is not set"},
		"empty tool":    {[]string{"VAKHTER_TOKEN=vkt_x", "GH=vakhter://"}, "GH:"},
		"two picks":     {[]string{"VAKHTER_TOKEN=vkt_x", "GH=vakhter://github#a#b"}, "GH:"},
		"empty pick":    {[]string{"VAKHTER_TOKEN=vkt_x", "GH=vakhter://github#"}, "GH:"},
		"path":          {[]string{"VAKHTER_TOKEN=vkt_x", "GH=vakhter://github/x"}, "GH:"},
		"bad tool name": {[]string{"VAKHTER_TOKEN=vkt_x", "GH=vakhter://-x"}, "GH:"},
		"empty user":    {[]string{"VAKHTER_TOKEN=vkt_x", "GH=vakhter://@github"}, "GH:"},
		"two users":     {[]string{"VAKHTER_TOKEN=vkt_x", "GH=vakhter://a@b@github"}, "GH:"},
		"user with ':'": {[]string{"VAKHTER_TOKEN=vkt_x", "GH=vakhter://a:b@github"}, "GH:"},
	}
	for name, tc := range cases {
		_, err := Fill(tc.env, opts)
		if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "vkt_x") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestBaseRoots(t *testing.T) {
	dir := t.TempDir()
	mk := func(name string) string {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte("x"), 0o600)
		return p
	}
	incoming, fb := mk("incoming.pem"), mk("fallback.pem")
	bundle := filepath.Join(dir, "ca-bundle.pem")
	fallbacks := []string{filepath.Join(dir, "none.pem"), fb}

	if got, _ := BaseRoots([]string{"SSL_CERT_FILE=" + incoming}, bundle, fallbacks); got != incoming {
		t.Errorf("incoming: %q", got)
	}
	if got, _ := BaseRoots([]string{"SSL_CERT_FILE=" + bundle}, bundle, fallbacks); got != fb {
		t.Errorf("nested: %q", got)
	}
	if got, _ := BaseRoots(nil, bundle, fallbacks); got != fb {
		t.Errorf("fallback: %q", got)
	}
	if _, err := BaseRoots(nil, bundle, fallbacks[:1]); err == nil {
		t.Error("no base found: no error")
	}
}

func TestWriteBundleMakesTheFolderItWritesInWithOwnerOnlyAccess(t *testing.T) {
	dir := t.TempDir()
	roots, ca := filepath.Join(dir, "roots.pem"), filepath.Join(dir, "ca.pem")
	os.WriteFile(roots, []byte("ROOTS\n"), 0o600)
	os.WriteFile(ca, []byte("CA\n"), 0o600)
	folder := filepath.Join(dir, "fresh", "home")
	if err := WriteBundle(filepath.Join(folder, BundleFile), roots, ca); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(folder); err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("folder: %v, %v", st, err)
	}
}

func TestWriteBundleIsBasePlusCAAndIdempotent(t *testing.T) {
	dir := t.TempDir()
	roots, ca, bundle := filepath.Join(dir, "roots.pem"), filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca-bundle.pem")
	os.WriteFile(roots, []byte("ROOTS"), 0o600) // no trailing newline
	os.WriteFile(ca, []byte("CA\n"), 0o600)

	if err := WriteBundle(bundle, roots, ca); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(bundle); string(got) != "ROOTS\nCA\n" {
		t.Fatalf("bundle %q", got)
	}
	old := time.Now().Add(-time.Hour)
	os.Chtimes(bundle, old, old)
	if err := WriteBundle(bundle, roots, ca); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(bundle); st.ModTime().After(old.Add(time.Minute)) {
		t.Fatal("second run rewrote the bundle")
	}
	os.WriteFile(ca, []byte("CA2\n"), 0o600)
	if err := WriteBundle(bundle, roots, ca); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(bundle); string(got) != "ROOTS\nCA2\n" {
		t.Fatalf("bundle %q", got)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "ca-bundle.pem.*")); len(left) != 0 {
		t.Fatalf("temp files left: %v", left)
	}
}

func TestWriteBundleWithoutCASaysRunServe(t *testing.T) {
	dir := t.TempDir()
	roots := filepath.Join(dir, "roots.pem")
	os.WriteFile(roots, []byte("R"), 0o600)
	err := WriteBundle(filepath.Join(dir, "b.pem"), roots, filepath.Join(dir, "ca.pem"))
	if err == nil || !strings.Contains(err.Error(), "vakhter serve") {
		t.Fatalf("err = %v", err)
	}
}

func TestFillPutsTheIntentBeforeThePick(t *testing.T) {
	in := []string{"VAKHTER_TOKEN=vkt_abc", "A=vakhter://github", "B=vakhter://newrelic#prod", "C=vakhter://me@github#work", "VAKHTER_INTENT=iold"}
	out, err := Fill(in, Options{Proxy: "127.0.0.1:7841", Intent: "i12ab"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"A=vkt_abc~i12ab", "B=vkt_abc~i12ab#prod", "C=me:vkt_abc~i12ab%23work", "VAKHTER_TOKEN=vkt_abc", "VAKHTER_INTENT=i12ab"} {
		if !slices.Contains(out, want) {
			t.Errorf("missing %q in %q", want, out)
		}
	}
	if slices.Contains(out, "VAKHTER_INTENT=iold") {
		t.Error("the intent of an outer command is kept")
	}
}

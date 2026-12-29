package install

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// planted is an installed system where the gateway put a link to a file of
// root, outside its folders, under the name in one of them.
func planted(t *testing.T, name string, link func(old, new string) error) (w *world, f *fakeSystem, outside string) {
	t.Helper()
	w = newWorld(t)
	f = newFake(w.root)
	if _, err := Install(f, w.layout, w.options()); err != nil {
		t.Fatal(err)
	}
	outside = filepath.Join(w.root, "etc", "sudoers")
	w.put(outside, "ROOT'S OWN", 0o440)
	path := filepath.Join(w.root, name)
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
	if err := link(outside, path); err != nil {
		t.Fatal(err)
	}
	f.owners = map[string]string{}
	return w, f, outside
}

func untouched(t *testing.T, f *fakeSystem, outside string) {
	t.Helper()
	data, err := os.ReadFile(outside)
	if err != nil || string(data) != "ROOT'S OWN" {
		t.Errorf("the file outside changed: %q %v", data, err)
	}
	if fi, _ := os.Stat(outside); fi.Mode().Perm() != 0o440 {
		t.Errorf("the mode of the file outside changed: %v", fi.Mode())
	}
	for path, owner := range f.owners {
		if strings.HasPrefix(path, "etc") {
			t.Errorf("%s was given to %s", path, owner)
		}
	}
}

func TestSetupFollowsNoLinkOutOfTheFoldersOfTheGateway(t *testing.T) {
	l := DefaultLayoutFor("darwin")
	for _, name := range []string{
		filepath.Join(l.State, "any"),
		filepath.Join(l.State, "owner"),
		filepath.Join(l.State, "owner.tmp"),
		filepath.Join(l.Public, "any"),
	} {
		t.Run(name, func(t *testing.T) {
			w, f, outside := planted(t, name, os.Symlink)
			o := w.options()
			o.Owner = 502 // so setup writes the owner file
			if _, err := Install(f, w.layout, o); err != nil {
				t.Fatal(err)
			}
			untouched(t, f, outside)
			if owner, ok := f.owners[strings.TrimPrefix(name, "/")]; ok && filepath.Base(name) == "any" {
				t.Errorf("the link was given to %s", owner)
			}
			if got := w.read(t, filepath.Join(l.State, "owner")); got != "502\n" {
				t.Errorf("owner file = %q", got)
			}
		})
	}
}

func TestSetupWritesNothingIntoAHardLink(t *testing.T) {
	l := DefaultLayoutFor("darwin")
	for _, name := range []string{"owner", "owner.tmp"} {
		w, f, outside := planted(t, filepath.Join(l.State, name), os.Link)
		o := w.options()
		o.Owner = 502
		if _, err := Install(f, w.layout, o); err != nil {
			t.Fatal(err)
		}
		untouched(t, f, outside)
	}
}

func TestTheRenewalFollowsNoLinkOfTheCertificate(t *testing.T) {
	cert, key := DefaultLayoutFor("darwin").CertFiles()
	for _, name := range []string{cert, key, cert + ".tmp", key + ".tmp"} {
		w, f, outside := planted(t, name, os.Symlink)
		ts := &fakeTailscale{tn: Tailnet{Name: "mac.tail1234.ts.net", IP: netip.MustParseAddr("100.64.0.1")}}
		if _, err := RenewCert(f, ts, w.layout); err != nil {
			t.Fatal(err)
		}
		untouched(t, f, outside)
		if got := w.read(t, key); got != "KEY mac.tail1234.ts.net" {
			t.Errorf("key = %q", got)
		}
		if left, _ := filepath.Glob(filepath.Join(w.root, filepath.Dir(w.layout.State), "cert-*")); len(left) != 0 {
			t.Errorf("the key stays in %v", left)
		}
	}
}

func TestTheFirstCopyFollowsNoLinkOfAnEarlierRun(t *testing.T) {
	l := DefaultLayoutFor("darwin")
	w, f, outside := planted(t, filepath.Join(l.State, "policy.d.partial"), func(old, new string) error {
		return os.Symlink(filepath.Dir(old), new)
	})
	if err := os.RemoveAll(filepath.Join(w.root, l.State, "policy.d")); err != nil {
		t.Fatal(err)
	}
	if _, err := Install(f, w.layout, w.options()); err != nil {
		t.Fatal(err)
	}
	untouched(t, f, outside)
	if got := w.read(t, filepath.Join(l.State, "policy.d", "tools.yaml")); got != "tools" {
		t.Errorf("policy = %q", got)
	}
}

func TestRootOpensNoLogInTheFoldersOfTheGateway(t *testing.T) {
	l := DefaultLayoutFor("darwin")
	plist, err := renderCertPlist(l)
	if err != nil {
		t.Fatal(err)
	}
	if s := string(plist); strings.Contains(s, l.State+"/") || strings.Contains(s, l.Public+"/") {
		t.Errorf("the job of root names a file of _vakhter:\n%s", s)
	}
}

package phoneroot_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"flag"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/approval/approvaltest"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
	"github.com/glebglazov/vakhter/internal/phoneroot"
	"github.com/glebglazov/vakhter/internal/roster"
)

var update = flag.Bool("update", false, "write testdata/approval/certificates.json again, with new keys")

// The Swift app reads the same file and must make the same bytes, so what this
// package checks is what a device signs.
const examplesFile = "../../testdata/approval/certificates.json"

type examples struct {
	Roots    []rootExample     `json:"roots"`
	CAs      []caExample       `json:"cas"`
	Key      gatewaykey.Signed `json:"key"` // what the gateway mini says about its CA key
	Gateway  roster.Gateway    `json:"gateway"`
	CAKey    string            `json:"ca_key"`
	SignedBy string            `json:"signed_by"` // the approve key of each example
}

type rootExample struct {
	Name   string `json:"name"`
	Device string `json:"device"`
	Time   int64  `json:"time"`
	Serial []byte `json:"serial"`
	TBS    []byte `json:"tbs"` // what the device signs
	Cert   []byte `json:"cert"`
	Code   string `json:"code"`
}

type caExample struct {
	Name    string   `json:"name"`
	Root    []byte   `json:"root"`
	Gateway string   `json:"gateway"`
	Hosts   []string `json:"hosts"`
	Time    int64    `json:"time"`
	Serial  []byte   `json:"serial"`
	TBS     []byte   `json:"tbs"`
	Cert    []byte   `json:"cert"`
}

var at = time.Unix(1798800000, 0) // 2027-01-01

func must[T any](t *testing.T) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func gatewayKey(t *testing.T) gatewaykey.Key {
	return must[gatewaykey.Key](t)(gatewaykey.LoadOrCreate(filepath.Join(t.TempDir(), "key.pem")))
}

func makeExamples(t *testing.T) examples {
	phone, ca, gw := approvaltest.NewKey(t), approvaltest.NewKey(t), gatewayKey(t)
	out := examples{CAKey: ca.Public().String(), SignedBy: phone.Public().String(), Gateway: roster.Gateway{Name: "mini", Key: gw.Public()}}
	out.Key = must[gatewaykey.Signed](t)(phoneroot.SignCAKey(gw, "mini", ca.Public(), at))
	root := func(name, device string, at time.Time, serial []byte) []byte {
		der := must[[]byte](t)(phoneroot.NewRoot(phone.Signer(), device, at, new(big.Int).SetBytes(serial)))
		cert := must[*x509.Certificate](t)(x509.ParseCertificate(der))
		out.Roots = append(out.Roots, rootExample{name, device, at.Unix(), serial, cert.RawTBSCertificate, der, phoneroot.Code(der)})
		return der
	}
	serial := bytes.Repeat([]byte{0x7a}, 16)
	first := root("a plain name", "iPhone", at, serial)
	root("a name that is not ASCII", "Телефон 👩‍💻", at, serial)
	root("a name with a character that no PrintableString has", "Sam's iPhone & co_1", at, serial)
	root("a name that is too long", strings.Repeat("é", 20), at, serial)
	root("a serial with the high bit set", "iPhone", at, bytes.Repeat([]byte{0x80}, 16))
	root("a serial that starts with zero", "iPhone", at, append([]byte{0, 1}, serial[:14]...))
	root("an end after 2049", "iPhone", at.AddDate(5, 0, 0), serial)
	var many []string
	for i := range 40 {
		many = append(many, "host-"+strings.Repeat("x", i)+".example.com")
	}
	for name, hosts := range map[string][]string{"one host": {"api.github.com"}, "two hosts": {"api.github.com", "uploads.github.com"}, "forty hosts": many} {
		der := must[[]byte](t)(phoneroot.NewCA(phone.Signer(), first, "mini", ca.Public(), hosts, at, new(big.Int).SetBytes(serial)))
		cert := must[*x509.Certificate](t)(x509.ParseCertificate(der))
		out.CAs = append(out.CAs, caExample{name, first, "mini", hosts, at.Unix(), serial, cert.RawTBSCertificate, der})
	}
	slices.SortFunc(out.CAs, func(a, b caExample) int { return strings.Compare(a.Name, b.Name) })
	return out
}

func TestExamples(t *testing.T) {
	if *update {
		data := must[[]byte](t)(json.MarshalIndent(makeExamples(t), "", "  "))
		if err := os.WriteFile(examplesFile, append(data, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var all examples
	if err := json.Unmarshal(must[[]byte](t)(os.ReadFile(examplesFile)), &all); err != nil || len(all.Roots) == 0 || len(all.CAs) == 0 {
		t.Fatalf("%+v: %v", all, err)
	}
	signer := must[approval.PublicKey](t)(approval.ParsePublic(all.SignedBy))
	caKey := must[approval.PublicKey](t)(approval.ParsePublic(all.CAKey))
	r := roster.Roster{Version: 1, Approvers: []roster.Approver{{Name: "iPhone", Kind: roster.Phone, Approve: signer}}, Gateways: []roster.Gateway{all.Gateway}}
	for _, e := range all.Roots {
		set, err := phoneroot.Read(phoneroot.Bundle{Roots: [][]byte{e.Cert}}, r, time.Unix(e.Time, 0))
		if err != nil || len(set.Roots) != 1 || phoneroot.Code(e.Cert) != e.Code || !bytes.Equal(set.Roots[0].Cert.RawTBSCertificate, e.TBS) {
			t.Errorf("%s: %+v %v", e.Name, set, err)
		}
	}
	for _, e := range all.CAs {
		set, err := phoneroot.Read(phoneroot.Bundle{Keys: []gatewaykey.Signed{all.Key}, Roots: [][]byte{e.Root}, CAs: [][]byte{e.Cert}}, r, time.Unix(e.Time, 0))
		if err != nil || len(set.CAs) != 1 || set.CAs[0].Gateway != e.Gateway || !set.CAs[0].Covers(e.Hosts, at) || set.Keys[0].Key != caKey {
			t.Errorf("%s: %+v %v", e.Name, set, err)
		}
	}
}

// world is an iPhone, an iPad, a Mac app and a gateway on one roster.
type world struct {
	t                 *testing.T
	phone, pad, mac   approvaltest.Key
	ca                approvaltest.Key
	gw                gatewaykey.Key
	roster            roster.Roster
	serial            int64
	said              gatewaykey.Signed
	phoneRoot, padOne []byte
}

func newWorld(t *testing.T) *world {
	w := &world{t: t, phone: approvaltest.NewKey(t), pad: approvaltest.NewKey(t), mac: approvaltest.NewKey(t), ca: approvaltest.NewKey(t), gw: gatewayKey(t)}
	w.roster = roster.Roster{Version: 1, Approvers: []roster.Approver{
		{Name: "iphone", Kind: roster.Phone, Approve: w.phone.Public()},
		{Name: "ipad", Kind: roster.Phone, Approve: w.pad.Public()},
		{Name: "the Mac app", Kind: roster.Mac, Approve: w.mac.Public()},
	}, Gateways: []roster.Gateway{{Name: "mini", Key: w.gw.Public()}}}
	w.said = must[gatewaykey.Signed](t)(phoneroot.SignCAKey(w.gw, "mini", w.ca.Public(), at))
	w.phoneRoot, w.padOne = w.root(w.phone, at), w.root(w.pad, at)
	return w
}

func (w *world) next() *big.Int { w.serial++; return big.NewInt(w.serial) }

func (w *world) root(k approvaltest.Key, at time.Time) []byte {
	return must[[]byte](w.t)(phoneroot.NewRoot(k.Signer(), "a device", at, w.next()))
}

func (w *world) sign(k approvaltest.Key, root []byte, at time.Time, hosts ...string) []byte {
	return must[[]byte](w.t)(phoneroot.NewCA(k.Signer(), root, "mini", w.ca.Public(), hosts, at, w.next()))
}

func TestWhatCounts(t *testing.T) {
	w := newWorld(t)
	stranger := approvaltest.NewKey(t)
	strangerRoot := w.root(stranger, at)
	other := *w
	other.ca = approvaltest.NewKey(t)
	raw := func(change func(*x509.Certificate)) []byte { // a CA that no app makes
		root := must[*x509.Certificate](t)(x509.ParseCertificate(w.phoneRoot))
		c := &x509.Certificate{SerialNumber: w.next(), NotBefore: at, NotAfter: at.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
			PermittedDNSDomains: []string{"api.github.com"}, PermittedDNSDomainsCritical: true}
		change(c)
		return must[[]byte](t)(x509.CreateCertificate(rand.Reader, c, root, w.ca.Signer().Public(), w.phone.Signer()))
	}
	good := raw(func(*x509.Certificate) {})
	keys, roots := []gatewaykey.Signed{w.said}, [][]byte{w.phoneRoot, w.padOne}
	badKey := w.said
	badKey.Payload = append(slices.Clone(badKey.Payload), ' ')
	for name, c := range map[string]struct {
		b    phoneroot.Bundle
		at   time.Time
		want string // a part of the error; empty: all counts
	}{
		"both devices":                {phoneroot.Bundle{Keys: keys, Roots: roots, CAs: [][]byte{good, w.sign(w.pad, w.padOne, at, "a.example.com")}}, at, ""},
		"a stranger's root":           {phoneroot.Bundle{Roots: [][]byte{strangerRoot}}, at, "no iPhone or iPad on the roster"},
		"a root of a Mac app":         {phoneroot.Bundle{Roots: [][]byte{w.root(w.mac, at)}}, at, "no iPhone or iPad on the roster"},
		"a CA of a stranger":          {phoneroot.Bundle{Keys: keys, Roots: roots, CAs: [][]byte{w.sign(stranger, strangerRoot, at, "a.example.com")}}, at, "that no iPhone or iPad on the roster signed"},
		"a CA with no root":           {phoneroot.Bundle{Keys: keys, CAs: [][]byte{good}}, at, "that no iPhone or iPad on the roster signed"},
		"a CA for an unknown key":     {phoneroot.Bundle{Keys: keys, Roots: roots, CAs: [][]byte{other.sign(w.phone, w.phoneRoot, at, "a.example.com")}}, at, "a key that no gateway"},
		"a CA that ended":             {phoneroot.Bundle{Keys: keys, Roots: roots, CAs: [][]byte{good}}, at.Add(2 * time.Hour), "ended"},
		"a CA for each host":          {phoneroot.Bundle{Keys: keys, Roots: roots, CAs: [][]byte{raw(func(c *x509.Certificate) { c.PermittedDNSDomains = nil })}}, at, "has no limit of hosts"},
		"a limit that may be left":    {phoneroot.Bundle{Keys: keys, Roots: roots, CAs: [][]byte{raw(func(c *x509.Certificate) { c.PermittedDNSDomainsCritical = false })}}, at, "has no limit of hosts"},
		"a CA that can make others":   {phoneroot.Bundle{Keys: keys, Roots: roots, CAs: [][]byte{raw(func(c *x509.Certificate) { c.MaxPathLenZero = false })}}, at, "has no limit of hosts"},
		"a CA key changed on its way": {phoneroot.Bundle{Keys: []gatewaykey.Signed{badKey}}, at, "the CA key of mini"},
		"a file that is no cert":      {phoneroot.Bundle{Roots: [][]byte{[]byte("x")}}, at, "a root certificate"},
	} {
		set, err := phoneroot.Read(c.b, w.roster, c.at)
		switch {
		case c.want == "" && (err != nil || len(set.CAs) != len(c.b.CAs)):
			t.Errorf("%s: %+v %v", name, set, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: %v, want %q", name, err, c.want)
		case c.want != "" && len(set.CAs) > 0:
			t.Errorf("%s: it counts", name)
		}
	}
}

func TestTheOldestRootAndTheNewestRestCountInAnyOrder(t *testing.T) {
	w := newWorld(t)
	later := at.Add(time.Hour)
	newCA := approvaltest.NewKey(t)
	newSaid := must[gatewaykey.Signed](t)(phoneroot.SignCAKey(w.gw, "mini", newCA.Public(), later))
	lateRoot := w.root(w.phone, later)
	old := w.sign(w.phone, w.phoneRoot, at, "a.example.com")
	// The phone made a second root before it knew the first. Both have one key and
	// one name, so a CA of the one is good under the other.
	newest := w.sign(w.phone, lateRoot, later, "a.example.com", "b.example.com")
	b := phoneroot.Bundle{Keys: []gatewaykey.Signed{w.said}, Roots: [][]byte{w.phoneRoot, lateRoot}, CAs: [][]byte{old, newest}}
	back := phoneroot.Bundle{Keys: b.Keys, Roots: [][]byte{lateRoot, w.phoneRoot}, CAs: [][]byte{newest, old}}
	one, err1 := phoneroot.Read(b, w.roster, later)
	two, err2 := phoneroot.Read(back, w.roster, later)
	if err1 != nil || err2 != nil || len(one.Roots) != 1 || !bytes.Equal(one.Roots[0].Cert.Raw, w.phoneRoot) || len(one.CAs) != 1 || !bytes.Equal(one.CAs[0].Cert.Raw, newest) {
		t.Fatalf("%+v %v %v", one, err1, err2)
	}
	a, _ := json.Marshal(one.Bundle())
	c, _ := json.Marshal(two.Bundle())
	if !bytes.Equal(a, c) {
		t.Fatalf("the order of the items counts:\n%s\n%s", a, c)
	}
	// With a new CA key, the CAs of the old one go.
	set, _ := phoneroot.Read(b.With(phoneroot.Bundle{Keys: []gatewaykey.Signed{newSaid}}), w.roster, later)
	if len(set.Keys) != 1 || set.Keys[0].Key != newCA.Public() || len(set.CAs) != 0 {
		t.Fatalf("%+v", set)
	}
	// So do those of a device that left the roster.
	r := w.roster
	r.Approvers = r.Approvers[1:]
	if set, err := phoneroot.Read(b, r, later); err == nil || len(set.Roots) != 0 || len(set.CAs) != 0 {
		t.Fatalf("%+v %v", set, err)
	}
}

func TestACASignsOnlyForItsHosts(t *testing.T) {
	w := newWorld(t)
	root := must[*x509.Certificate](t)(x509.ParseCertificate(w.phoneRoot))
	ca := must[*x509.Certificate](t)(x509.ParseCertificate(w.sign(w.phone, w.phoneRoot, at, "api.github.com")))
	roots, between := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	between.AddCert(ca)
	for host, good := range map[string]bool{"api.github.com": true, "www.example.com": false} {
		leaf := &x509.Certificate{SerialNumber: w.next(), DNSNames: []string{host}, NotBefore: at, NotAfter: at.Add(time.Hour)}
		cert := must[*x509.Certificate](t)(x509.ParseCertificate(must[[]byte](t)(x509.CreateCertificate(rand.Reader, leaf, ca, &w.ca.Signer().(*ecdsa.PrivateKey).PublicKey, w.ca.Signer()))))
		_, err := cert.Verify(x509.VerifyOptions{DNSName: host, Roots: roots, Intermediates: between, CurrentTime: at.Add(time.Minute)})
		if (err == nil) != good {
			t.Errorf("%s: %v", host, err)
		}
	}
}

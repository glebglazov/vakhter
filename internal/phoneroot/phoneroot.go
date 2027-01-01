// Package phoneroot is the certificates that an iPhone or iPad signs. The root
// of a device is its approve key in a certificate of its own. Under it, each
// gateway has a CA for the hosts of its tools. Trust in the root once is then
// trust in each later CA.
//
// Nothing here needs a trusted carrier: each item proves itself against the
// roster, so a gateway takes it from an app or from another gateway.
package phoneroot

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
	"github.com/glebglazov/vakhter/internal/roster"
)

const (
	day      = 24 * time.Hour
	rootLife = 20 * 365 * day
	caLife   = 5 * 365 * day
	// RenewAt is how long before its end a CA needs a new signature.
	RenewAt = 30 * day

	keyKind = "vakhter/ca-key/1"
	// maxName keeps a common name below the 64 characters of X.509.
	maxName = 32
)

// caKey is what a gateway says about its CA key, signed with its gateway key. It
// says so in advance, so a phone can sign for a gateway that is off.
type caKey struct {
	Kind    string             `json:"kind"`
	Gateway string             `json:"gateway"`
	Key     approval.PublicKey `json:"key"`
	Time    int64              `json:"time"` // Unix seconds; the newest one counts
}

// SignCAKey tells the others the public half of the CA key of a gateway.
func SignCAKey(by gatewaykey.Key, gateway string, key approval.PublicKey, at time.Time) (gatewaykey.Signed, error) {
	payload, err := json.Marshal(caKey{keyKind, gateway, key, at.Unix()})
	if err != nil {
		return gatewaykey.Signed{}, err
	}
	return by.Sign(payload), nil
}

// Bundle is the items as they travel and as a gateway keeps them.
type Bundle struct {
	Keys  []gatewaykey.Signed `json:"keys,omitempty"`
	Roots [][]byte            `json:"roots,omitempty"` // DER
	CAs   [][]byte            `json:"cas,omitempty"`   // DER
}

// Root is the certificate of an iPhone or iPad on the roster.
type Root struct {
	Cert *x509.Certificate
	Name string // of the device
	By   approval.KeyID
}

// CA is the CA of one gateway under a root.
type CA struct {
	Cert    *x509.Certificate
	Gateway string
	Root    Root
}

// Covers says whether the CA may sign for each host, until the time until.
func (c CA) Covers(hosts []string, until time.Time) bool {
	return c.Cert.NotAfter.After(until) &&
		!slices.ContainsFunc(hosts, func(h string) bool { return !slices.Contains(c.Cert.PermittedDNSDomains, h) })
}

// Key is the CA key of a gateway on the roster.
type Key struct {
	Gateway string
	Key     approval.PublicKey
	Time    int64 // Unix seconds
	Signed  gatewaykey.Signed
}

// Set is the items that count under one roster: for each gateway one key, for
// each device one root, and for each gateway and root one CA.
type Set struct {
	Keys  []Key
	Roots []Root
	CAs   []CA
}

// Read gives what counts of b, and why it left an item out. An item that a newer
// one replaces is no error. Two gateways with the same items and roster get the
// same set, in any order of the items.
func Read(b Bundle, r roster.Roster, now time.Time) (Set, error) {
	var s Set
	var errs []error
	for _, signed := range b.Keys {
		k, err := readKey(signed, r)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		i := slices.IndexFunc(s.Keys, func(o Key) bool { return o.Gateway == k.Gateway })
		switch {
		case i < 0:
			s.Keys = append(s.Keys, k)
		case newer(k.Time, s.Keys[i].Time, k.Signed.Payload, s.Keys[i].Signed.Payload):
			s.Keys[i] = k
		}
	}
	slices.SortFunc(s.Keys, func(a, b Key) int { return strings.Compare(a.Gateway, b.Gateway) })
	for _, der := range b.Roots {
		root, err := readRoot(der, r, now)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		i := slices.IndexFunc(s.Roots, func(o Root) bool { return o.By == root.By })
		switch {
		case i < 0:
			s.Roots = append(s.Roots, root)
		// The oldest stays: a Mac trusts that one.
		case newer(s.Roots[i].Cert.NotBefore.Unix(), root.Cert.NotBefore.Unix(), s.Roots[i].Cert.Raw, root.Cert.Raw):
			s.Roots[i] = root
		}
	}
	for _, der := range b.CAs {
		ca, err := s.readCA(der, now)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		i := slices.IndexFunc(s.CAs, func(o CA) bool { return o.Gateway == ca.Gateway && o.Root.By == ca.Root.By })
		switch {
		case i < 0:
			s.CAs = append(s.CAs, ca)
		case newer(ca.Cert.NotBefore.Unix(), s.CAs[i].Cert.NotBefore.Unix(), ca.Cert.Raw, s.CAs[i].Cert.Raw):
			s.CAs[i] = ca
		}
	}
	slices.SortFunc(s.Roots, func(a, b Root) int { return bytes.Compare(a.Cert.Raw, b.Cert.Raw) })
	slices.SortFunc(s.CAs, func(a, b CA) int { return bytes.Compare(a.Cert.Raw, b.Cert.Raw) })
	return s, errors.Join(errs...)
}

func newer(a, b int64, aRaw, bRaw []byte) bool {
	return a > b || a == b && bytes.Compare(aRaw, bRaw) > 0
}

// Bundle gives the items of s and no other.
func (s Set) Bundle() Bundle {
	var b Bundle
	for _, k := range s.Keys {
		b.Keys = append(b.Keys, k.Signed)
	}
	for _, r := range s.Roots {
		b.Roots = append(b.Roots, r.Cert.Raw)
	}
	for _, c := range s.CAs {
		b.CAs = append(b.CAs, c.Cert.Raw)
	}
	return b
}

// With is the items of both.
func (b Bundle) With(o Bundle) Bundle {
	return Bundle{slices.Concat(b.Keys, o.Keys), slices.Concat(b.Roots, o.Roots), slices.Concat(b.CAs, o.CAs)}
}

func readKey(signed gatewaykey.Signed, r roster.Roster) (Key, error) {
	var k caKey
	if err := json.Unmarshal(signed.Payload, &k); err != nil || k.Kind != keyKind || k.Key.IsZero() {
		return Key{}, errors.New("a CA key that this vakhter cannot read")
	}
	for _, g := range r.Gateways {
		if g.Name == k.Gateway {
			if _, err := signed.Open(g.Key); err != nil {
				return Key{}, fmt.Errorf("the CA key of %s: %w", g.Name, err)
			}
			return Key{k.Gateway, k.Key, k.Time, signed}, nil
		}
	}
	return Key{}, fmt.Errorf("the CA key of %.64q, which is not on the roster", k.Gateway)
}

func readRoot(der []byte, r roster.Roster, now time.Time) (Root, error) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return Root{}, fmt.Errorf("a root certificate: %w", err)
	}
	key, err := approval.PublicOf(cert.PublicKey)
	if err != nil {
		return Root{}, fmt.Errorf("a root certificate: %w", err)
	}
	a, ok := r.Approver(key.ID())
	switch {
	case !ok || a.Kind != roster.Phone:
		return Root{}, errors.New("a root certificate of a device that is no iPhone or iPad on the roster")
	case !cert.IsCA || cert.CheckSignatureFrom(cert) != nil:
		return Root{}, fmt.Errorf("the root certificate of %s is not signed with its own key", a.Name)
	case now.After(cert.NotAfter):
		return Root{}, fmt.Errorf("the root certificate of %s ended", a.Name)
	}
	return Root{cert, a.Name, key.ID()}, nil
}

func (s Set) readCA(der []byte, now time.Time) (CA, error) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return CA{}, fmt.Errorf("a CA certificate: %w", err)
	}
	i := slices.IndexFunc(s.Roots, func(r Root) bool {
		return bytes.Equal(r.Cert.RawSubject, cert.RawIssuer) && cert.CheckSignatureFrom(r.Cert) == nil
	})
	if i < 0 {
		return CA{}, errors.New("a CA certificate that no iPhone or iPad on the roster signed")
	}
	key, err := approval.PublicOf(cert.PublicKey)
	if err != nil {
		return CA{}, fmt.Errorf("a CA certificate: %w", err)
	}
	k := slices.IndexFunc(s.Keys, func(k Key) bool { return k.Key == key })
	switch {
	case k < 0:
		return CA{}, errors.New("a CA certificate for a key that no gateway on the roster has")
	// A CA with no limit could sign for each host of the internet.
	case !cert.IsCA || !cert.MaxPathLenZero || !cert.PermittedDNSDomainsCritical || len(cert.PermittedDNSDomains) == 0 || slices.Contains(cert.PermittedDNSDomains, ""):
		return CA{}, fmt.Errorf("the CA certificate for %s has no limit of hosts", s.Keys[k].Gateway)
	case now.After(cert.NotAfter):
		return CA{}, fmt.Errorf("the CA certificate for %s ended", s.Keys[k].Gateway)
	}
	return CA{cert, s.Keys[k].Gateway, s.Roots[i]}, nil
}

// Code is the 16 hex digits that the owner compares between a device and a
// terminal.
func Code(cert []byte) string {
	sum := sha256.Sum256(cert)
	return hex.EncodeToString(sum[:8])
}

// SHA1 names the certificate as a keychain does.
func SHA1(cert []byte) string {
	sum := sha1.Sum(cert)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// PEM is the certificates as a file for programs.
func PEM(certs ...[]byte) []byte {
	var out []byte
	for _, c := range certs {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c})...)
	}
	return out
}

// The app makes these certificates in Swift (Certificate.swift). The two below
// are the same bytes in Go, for the shared examples and for the phones of the
// tests.

// NewRoot makes the root of a device.
func NewRoot(key crypto.Signer, name string, at time.Time, serial *big.Int) ([]byte, error) {
	pub, err := approval.PublicOf(key.Public())
	if err != nil {
		return nil, err
	}
	id := pub.ID()
	for len(name) > maxName {
		_, n := utf8.DecodeLastRuneInString(name)
		name = name[:len(name)-n]
	}
	t := template(at, rootLife, serial, fmt.Sprintf("vakhter root %s %x", name, id.Hash[:4]), pub)
	t.MaxPathLen = 1
	return x509.CreateCertificate(rand.Reader, t, t, key.Public(), key)
}

// NewCA signs the CA of a gateway with the root of a device.
func NewCA(key crypto.Signer, root []byte, gateway string, pub approval.PublicKey, hosts []string, at time.Time, serial *big.Int) ([]byte, error) {
	parent, err := x509.ParseCertificate(root)
	if err != nil {
		return nil, err
	}
	t := template(at, caLife, serial, "vakhter gateway CA "+gateway[:min(len(gateway), maxName)], pub)
	t.MaxPathLenZero = true
	t.PermittedDNSDomains, t.PermittedDNSDomainsCritical = hosts, true
	return x509.CreateCertificate(rand.Reader, t, parent, pub.ECDSA(), key)
}

func template(at time.Time, life time.Duration, serial *big.Int, name string, pub approval.PublicKey) *x509.Certificate {
	id := pub.ID()
	return &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{Organization: []string{"vakhter"}, CommonName: name},
		NotBefore:    at.Add(-time.Hour), NotAfter: at.Add(life),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage:     x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId: id.Hash[:20],
	}
}

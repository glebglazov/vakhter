// Package gatewayca owns the gateway CA and the cache of leaf certificates.
// The CA can sign only for the hosts of the tools (name constraints, marked
// critical), so trusting it does not let vakhter open the TLS of any other host.
package gatewayca

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	certFile = "ca.pem"
	keyFile  = "ca-key.pem"

	caLifetime   = 5 * 365 * 24 * time.Hour
	leafLifetime = 7 * 24 * time.Hour
	leafRenewAt  = 24 * time.Hour // make the leaf again when less than this is left
)

// The key and the old CAs are private and live in keyDir. The certificate is
// public, because the caller's tools read it, and lives in certDir. The two
// may be one folder.
type CA struct {
	keyDir  string
	certDir string
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey

	mu     sync.Mutex
	leaves map[string]*tls.Certificate
}

// LoadOrCreate opens the CA, or makes it at first start. A stored CA that does
// not cover every host is an error: run vakhter ca renew.
func LoadOrCreate(keyDir, certDir string, hosts []string) (*CA, error) {
	certPath, keyPath := filepath.Join(certDir, certFile), filepath.Join(keyDir, keyFile)
	_, certErr := os.Stat(certPath)
	_, keyErr := os.Stat(keyPath)
	switch {
	case certErr == nil && keyErr == nil:
		ca, err := load(keyDir, certDir)
		if err != nil {
			return nil, err
		}
		if err := ca.Covers(hosts); err != nil {
			return nil, err
		}
		return ca, nil
	case errors.Is(certErr, os.ErrNotExist) && errors.Is(keyErr, os.ErrNotExist):
		return create(keyDir, certDir, hosts)
	default:
		return nil, fmt.Errorf("the gateway CA is half there: %s or %s is missing; remove the other, then run vakhter ca renew", certPath, keyPath)
	}
}

// Open loads the CA with no check of its hosts. A rebuild of the gateway state
// uses it to find a CA that ca.renew made while serve runs.
func Open(keyDir, certDir string) (*CA, error) { return load(keyDir, certDir) }

// In is ca for other folders. Keep then writes it there.
func (ca *CA) In(keyDir, certDir string) *CA {
	return &CA{keyDir: keyDir, certDir: certDir, cert: ca.cert, key: ca.key, leaves: map[string]*tls.Certificate{}}
}

// Keep writes ca to its folders and returns the CA that was there, nil when
// there was none. The old CA moves to old-ca/<SHA-1>/ in keyDir: it is kept,
// not deleted, so a renew that went wrong can be undone by hand.
func (ca *CA) Keep() (old *CA, err error) {
	certPath, keyPath := filepath.Join(ca.certDir, certFile), filepath.Join(ca.keyDir, keyFile)
	_, certErr := os.Stat(certPath)
	_, keyErr := os.Stat(keyPath)
	switch {
	case certErr == nil && keyErr == nil:
		if old, err = load(ca.keyDir, ca.certDir); err != nil {
			return nil, err
		}
		aside := filepath.Join(ca.keyDir, "old-ca", old.SHA1())
		if err := os.MkdirAll(aside, 0o700); err != nil {
			return nil, err
		}
		// The key goes first, as in write: a stop between the two moves
		// leaves a half CA that LoadOrCreate reports.
		if err := os.Rename(keyPath, filepath.Join(aside, keyFile)); err != nil {
			return nil, err
		}
		if err := os.Rename(certPath, filepath.Join(aside, certFile)); err != nil {
			return nil, err
		}
	case errors.Is(certErr, os.ErrNotExist) && errors.Is(keyErr, os.ErrNotExist):
	default:
		return nil, fmt.Errorf("the gateway CA is half there: %s or %s is missing; remove the other, then run vakhter ca renew again", certPath, keyPath)
	}
	return old, ca.write()
}

// permitted is the name constraint of a new CA. Go writes no constraint for an
// empty list, and such a CA could sign for any host, so a policy with no host
// gets "invalid": a name that RFC 6761 keeps out of DNS.
func permitted(hosts []string) []string {
	if len(hosts) == 0 {
		return []string{"invalid"}
	}
	return hosts
}

func create(keyDir, certDir string, hosts []string) (*CA, error) {
	ca, err := New(keyDir, certDir, hosts)
	if err != nil {
		return nil, err
	}
	return ca, ca.write()
}

// New makes a CA for hosts in memory only. Keep writes it to keyDir and
// certDir, so a change that fails after New leaves the CA on disk as it was.
func New(keyDir, certDir string, hosts []string) (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	subject, err := caSubject(&key.PublicKey, now)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:                serial(),
		Subject:                     subject,
		NotBefore:                   now.Add(-time.Hour),
		NotAfter:                    now.Add(caLifetime),
		IsCA:                        true,
		BasicConstraintsValid:       true,
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		PermittedDNSDomains:         permitted(hosts),
		PermittedDNSDomainsCritical: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &CA{keyDir: keyDir, certDir: certDir, cert: cert, key: key, leaves: map[string]*tls.Certificate{}}, nil
}

func (ca *CA) write() error {
	keyDER, err := x509.MarshalECPrivateKey(ca.key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(ca.keyDir, 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(ca.certDir, 0o755); err != nil {
		return err
	}
	// The key goes first: a crash between the two writes leaves a half CA that
	// LoadOrCreate reports, never a CA with no key.
	if err := os.WriteFile(filepath.Join(ca.keyDir, keyFile), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(ca.certDir, certFile), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw}), 0o644)
}

func load(keyDir, certDir string) (*CA, error) {
	certPath, keyPath := filepath.Join(certDir, certFile), filepath.Join(keyDir, keyFile)
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	cb, _ := pem.Decode(certPEM)
	kb, _ := pem.Decode(keyPEM)
	if cb == nil || kb == nil {
		return nil, fmt.Errorf("the gateway CA in %s and %s is not PEM", certDir, keyDir)
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", certPath, err)
	}
	key, err := x509.ParseECPrivateKey(kb.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", keyPath, err)
	}
	return &CA{keyDir: keyDir, certDir: certDir, cert: cert, key: key, leaves: map[string]*tls.Certificate{}}, nil
}

// caSubject names a new CA so that a keychain with several CAs tells them
// apart: O is vakhter for every one, OU is the user and machine that made it,
// and the CN has the date and the first 8 hex characters of the SHA-256 of the
// public key, so each rotation has its own name.
func caSubject(pub *ecdsa.PublicKey, now time.Time) (pkix.Name, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return pkix.Name{}, err
	}
	sum := sha256.Sum256(der)
	name := "unknown"
	if u, err := user.Current(); err == nil {
		name = u.Username
	}
	host, err := os.Hostname()
	if err != nil {
		host = "unknown"
	}
	host, _, _ = strings.Cut(host, ".")
	return pkix.Name{
		Organization:       []string{"vakhter"},
		OrganizationalUnit: []string{name + "@" + host},
		CommonName:         fmt.Sprintf("vakhter gateway CA %s %s", now.UTC().Format("2006-01-02"), hex.EncodeToString(sum[:4])),
	}, nil
}

// SHA1 is the SHA-1 of the CA certificate in uppercase hex, the form that
// Keychain Access shows and security delete-certificate -Z takes.
func (ca *CA) SHA1() string {
	sum := sha1.Sum(ca.cert.Raw)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// Covers fails when the name constraints do not permit each host. The error
// tells the operator how to make a new CA.
func (ca *CA) Covers(hosts []string) error {
	missing := ca.Uncovered(hosts)
	if len(missing) == 0 {
		return nil
	}
	return fmt.Errorf("the gateway CA %q (SHA-1 %s) in %s does not cover hosts %v: run vakhter ca renew, which makes a new CA, trusts it in your keychain and removes this one",
		ca.cert.Subject.CommonName, ca.SHA1(), ca.certDir, missing)
}

// Uncovered lists the hosts that the name constraints do not permit.
func (ca *CA) Uncovered(hosts []string) []string {
	var missing []string
	for _, h := range hosts {
		ok := false
		for _, d := range ca.cert.PermittedDNSDomains {
			if h == d {
				ok = true
				break
			}
		}
		if !ok {
			missing = append(missing, h)
		}
	}
	return missing
}

// Hosts are the hosts that the name constraints permit, sorted.
func (ca *CA) Hosts() []string {
	return slices.Sorted(slices.Values(ca.cert.PermittedDNSDomains))
}

func (ca *CA) CertPath() string { return filepath.Join(ca.certDir, certFile) }

// Leaf returns a certificate for host, signed by the CA. For a host outside the
// name constraints it still signs, and a client's verification then fails.
func (ca *CA) Leaf(host string) (*tls.Certificate, error) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	now := time.Now()
	if c, ok := ca.leaves[host]; ok && c.Leaf.NotAfter.Sub(now) > leafRenewAt {
		return c, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(leafLifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		return nil, err
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	chain := [][]byte{der}
	if !ca.SelfSigned() {
		chain = append(chain, ca.cert.Raw) // the client trusts only the root above it
	}
	c := &tls.Certificate{Certificate: chain, PrivateKey: key, Leaf: parsed}
	ca.leaves[host] = c
	return c, nil
}

// TrustFile is in the public folder, beside ca.pem: that CA and the roots of the
// iPhones and iPads that programs on this computer trust. It is there once a
// device has a root.
const TrustFile = "trust.pem"

// SelfSigned is false for a CA that a phone root signed.
func (ca *CA) SelfSigned() bool { return bytes.Equal(ca.cert.RawIssuer, ca.cert.RawSubject) }

// Under is the CA of a certificate that a phone root signed for key. It is on no
// disk as a CA, so Keep and CertPath are not for it.
func Under(cert *x509.Certificate, key *ecdsa.PrivateKey) *CA {
	return &CA{cert: cert, key: key, leaves: map[string]*tls.Certificate{}}
}

// Raw is the certificate in DER.
func (ca *CA) Raw() []byte { return ca.cert.Raw }

// LoadOrCreateKey reads a CA key, or makes one with mode 0600. The file is whole
// or not there, for a phone signs for this key only once.
func LoadOrCreateKey(path string) (*ecdsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		b, _ := pem.Decode(data)
		if b == nil {
			return nil, fmt.Errorf("%s is not PEM", path)
		}
		key, err := x509.ParseECPrivateKey(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", path, err)
		}
		return key, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	tmp := path + ".new"
	if err := os.WriteFile(tmp, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	return key, os.Rename(tmp, path)
}

func serial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		panic(err) // crypto/rand does not fail on supported platforms
	}
	return n
}

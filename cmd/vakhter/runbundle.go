package main

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"

	"github.com/glebglazov/vakhter/internal/runenv"
)

// runBundle is the trust of the gateway CA on Linux. Nothing is installed:
// each `vakhter run` writes a bundle of the public roots and the gateway CA,
// and sets SSL_CERT_FILE and NODE_EXTRA_CA_CERTS to point at it. So the CA is
// trusted when the CA file is a certificate and the public roots are found.
type runBundle struct{}

func (runBundle) Where() string { return "the CA bundle that vakhter run makes" }

func (runBundle) Fix(string) string {
	return "sudo apt install ca-certificates, or set SSL_CERT_FILE to a file of public CA roots"
}

// Trust has nothing to do: the next vakhter run puts the CA in its bundle.
func (runBundle) Trust(string) error { return nil }

// Remove has nothing to do: the next vakhter run writes the bundle again, with
// the new CA only.
func (runBundle) Remove(string) error { return nil }

func (runBundle) Verify(certPath string) error {
	data, err := os.ReadFile(certPath)
	if err != nil {
		return err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return fmt.Errorf("%s holds no PEM certificate", certPath)
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		return fmt.Errorf("%s: %w", certPath, err)
	}
	roots, err := runenv.BaseRoots(os.Environ(), "", rootsFallbacks)
	if err != nil {
		return err
	}
	rootData, err := os.ReadFile(roots)
	if err != nil {
		return err
	}
	if !x509.NewCertPool().AppendCertsFromPEM(rootData) {
		return errors.New(roots + " holds no certificate")
	}
	return nil
}

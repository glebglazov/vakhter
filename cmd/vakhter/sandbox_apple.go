//go:build sandbox

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"path"
	"strings"

	"github.com/glebglazov/vakhter/internal/apns"
)

// sandboxPushKey is the file of an Apple push key that Apple does not know.
func sandboxPushKey() ([]byte, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return json.Marshal(apns.Key{Team: "SANDBOX000", ID: "SANDBOX000", PEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))})
}

// sandboxApple is the fake push service. It prints each notice, and shows it in
// the simulator that the address names: there the app gives the UDID of its
// simulator, which has 16 bytes, in place of an address from Apple.
func sandboxApple(log io.Writer) roundTripper {
	return func(r *http.Request) (*http.Response, error) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(log, "[apple] %s\n", body)
		if to := path.Base(r.URL.Path); len(to) == 32 {
			udid := strings.ToUpper(strings.Join([]string{to[:8], to[8:12], to[12:16], to[16:20], to[20:]}, "-"))
			cmd := exec.CommandContext(r.Context(), "xcrun", "simctl", "push", udid, r.Header.Get("Apns-Topic"), "-")
			cmd.Stdin = bytes.NewReader(body)
			if out, err := cmd.CombinedOutput(); err != nil {
				return nil, fmt.Errorf("simctl push: %w: %s", err, out)
			}
		}
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Header: http.Header{}, Request: r}, nil
	}
}

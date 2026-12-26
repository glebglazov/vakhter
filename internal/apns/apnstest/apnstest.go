// Package apnstest is a stand-in for Apple's push service.
package apnstest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/apns"
)

// NewKey is a push key of a team that does not exist, and its public half.
func NewKey(t testing.TB) (apns.Key, *ecdsa.PublicKey) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return apns.Key{Team: "TEAM000001", ID: "KEY0000001", PEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))}, &priv.PublicKey
}

// Sent is one notice that reached Apple.
type Sent struct {
	URL    string
	Header http.Header
	Body   string
}

// Apple records each notice and answers 200, or what Answer says. It never
// leaves the process.
type Apple struct {
	Got    chan Sent
	Answer func(Sent) (status int, body string)
}

func New() *Apple { return &Apple{Got: make(chan Sent, 16)} }

func (a *Apple) Client() *http.Client { return &http.Client{Transport: a} }

func (a *Apple) RoundTrip(r *http.Request) (*http.Response, error) {
	body, _ := io.ReadAll(r.Body)
	s := Sent{r.URL.String(), r.Header.Clone(), string(body)}
	status, answer := http.StatusOK, ""
	if a.Answer != nil {
		status, answer = a.Answer(s)
	}
	a.Got <- s
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(answer)), Header: http.Header{}}, nil
}

func (a *Apple) Next(t testing.TB) Sent {
	t.Helper()
	select {
	case s := <-a.Got:
		return s
	case <-time.After(5 * time.Second):
		t.Fatal("no notice reached Apple")
		return Sent{}
	}
}

func (a *Apple) None(t testing.TB) {
	t.Helper()
	select {
	case s := <-a.Got:
		t.Fatalf("a notice reached Apple: %s", s.Body)
	case <-time.After(150 * time.Millisecond):
	}
}

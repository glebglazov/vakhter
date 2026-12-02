package approve

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"os"
	"sync"
	"time"
)

// Serve listens with TLS on addr and serves h until ctx is done. It reads
// certFile and keyFile again when either modification time changes, so a
// renewed `tailscale cert` pair takes effect without a restart.
func Serve(ctx context.Context, addr, certFile, keyFile string, h http.Handler) error {
	certs := &reloader{certFile: certFile, keyFile: keyFile}
	if _, err := certs.get(nil); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           h,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: certs.get},
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(shut)
	}()
	err = srv.ServeTLS(ln, "", "")
	if errors.Is(err, http.ErrServerClosed) {
		<-done
		return nil
	}
	return err
}

// reloader hands out the certificate pair and loads it again when a file's
// modification time changes. A failed reload keeps the pair already loaded.
type reloader struct {
	certFile, keyFile string

	mu              sync.Mutex
	cert            *tls.Certificate
	certMod, keyMod time.Time
}

func (r *reloader) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	cm, err := modTime(r.certFile)
	if err != nil {
		return r.kept(err)
	}
	km, err := modTime(r.keyFile)
	if err != nil {
		return r.kept(err)
	}
	if r.cert != nil && cm.Equal(r.certMod) && km.Equal(r.keyMod) {
		return r.cert, nil
	}
	pair, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		return r.kept(err)
	}
	r.cert, r.certMod, r.keyMod = &pair, cm, km
	return r.cert, nil
}

// kept returns the pair already loaded, or err when there is none yet.
func (r *reloader) kept(err error) (*tls.Certificate, error) {
	if r.cert != nil {
		return r.cert, nil
	}
	return nil, err
}

func modTime(path string) (time.Time, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return time.Time{}, err
	}
	return fi.ModTime(), nil
}

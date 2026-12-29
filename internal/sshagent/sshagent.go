// Package sshagent is the SSH agent of a caller. It serves the ssh-agent
// protocol on a Unix socket and sends each list and sign request to the tool
// gateway with the caller's gateway token, so ssh, git and ssh-keygen sign
// with keys that only the gateway holds. It holds no key, and it refuses to
// add, remove or lock one.
package sshagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/glebglazov/vakhter/internal/proxy"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// Wait is longer than one sign request can take at the gateway: it holds a
// request up to 30 s for an approval on use.
const Wait = 60 * time.Second

// sessionBind is the agent extension that OpenSSH 8.9 and later sends after
// the key exchange. The gateway checks it; the agent only keeps it.
const sessionBind = "session-bind@openssh.com"

var errRefused = errors.New("the tool gateway holds the keys; this agent adds, removes and locks none")

// Client talks to the gateway for one caller.
type Client struct {
	Gateway string // host:port of the tool gateway
	Token   string // the caller's gateway token
	// Intent is the ID of the intent of the command that the agent serves,
	// or empty. Each request carries it, for an approval on use.
	Intent string
	// Log gets one line for each request that the gateway refuses, in the
	// gateway's own words, because the agent protocol carries no reason. nil:
	// no line.
	Log io.Writer
}

// List gives the public keys that the caller may sign with.
func (c *Client) List(ctx context.Context) ([]*agent.Key, error) {
	var list proxy.SSHKeyList
	if err := c.call(ctx, http.MethodGet, proxy.SSHKeysPath, nil, &list); err != nil {
		return nil, err
	}
	keys := make([]*agent.Key, 0, len(list.Keys))
	for _, k := range list.Keys {
		pub, err := ssh.ParsePublicKey(k.Blob)
		if err != nil {
			return nil, fmt.Errorf("the tool gateway at %s listed a key that is not one", c.Gateway)
		}
		keys = append(keys, &agent.Key{Format: pub.Type(), Blob: k.Blob, Comment: k.Comment})
	}
	return keys, nil
}

// Sign asks the gateway for a signature.
func (c *Client) Sign(ctx context.Context, req proxy.SSHSignRequest) (*ssh.Signature, error) {
	var answer proxy.SSHSignAnswer
	if err := c.call(ctx, http.MethodPost, proxy.SSHSignPath, req, &answer); err != nil {
		return nil, err
	}
	var sig ssh.Signature
	if err := ssh.Unmarshal(answer.Signature, &sig); err != nil {
		return nil, fmt.Errorf("the tool gateway at %s did not answer with a signature", c.Gateway)
	}
	return &sig, nil
}

func (c *Client) call(ctx context.Context, method, path string, body, out any) error {
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(b)
	}
	ctx, cancel := context.WithTimeout(ctx, Wait)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, "http://"+c.Gateway+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	if c.Intent != "" {
		req.Header.Set(proxy.IntentHeader, c.Intent)
	}
	// No proxy: the gateway is the proxy, and this call is to the gateway itself.
	// No keep-alive: the agent runs for days, and an idle connection would hold a local port until it ends.
	resp, err := (&http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}).Do(req)
	if err != nil {
		return fmt.Errorf("cannot reach the tool gateway at %s", c.Gateway)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != http.StatusOK {
		// Only the gateway's own words go on: another program on the port could write anything.
		if msg, ok := strings.CutPrefix(strings.TrimSpace(string(raw)), "vakhter: "); ok && len(msg) < 512 {
			return errors.New(msg)
		}
		return fmt.Errorf("the tool gateway at %s answered HTTP %d", c.Gateway, resp.StatusCode)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("the tool gateway at %s did not answer with JSON", c.Gateway)
	}
	return nil
}

// Serve answers each connection of ln until ln closes.
func (c *Client) Serve(ln net.Listener) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go c.ServeConn(conn)
	}
}

// ServeConn answers the requests of one client connection until the client
// closes it, then closes it.
func (c *Client) ServeConn(conn net.Conn) {
	defer conn.Close()
	agent.ServeAgent(&connection{client: c}, conn)
}

// connection is the agent of one client connection. OpenSSH binds a
// connection to one session, so the binds are kept for each connection and go
// with each sign request on it. ServeAgent reads one request at a time, so
// binds needs no lock.
type connection struct {
	client *Client
	binds  [][]byte
}

func (a *connection) List() ([]*agent.Key, error) {
	keys, err := a.client.List(context.Background())
	a.log(err)
	return keys, err
}

func (a *connection) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return a.SignWithFlags(key, data, 0)
}

func (a *connection) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	sig, err := a.client.Sign(context.Background(), proxy.SSHSignRequest{Blob: key.Marshal(), Data: data, Flags: uint32(flags), Binds: a.binds})
	a.log(err)
	return sig, err
}

// Extension keeps each session-bind for the sign requests that follow it.
func (a *connection) Extension(extensionType string, contents []byte) ([]byte, error) {
	if extensionType != sessionBind {
		return nil, agent.ErrExtensionUnsupported
	}
	a.binds = append(a.binds, bytes.Clone(contents))
	return nil, nil
}

func (a *connection) log(err error) {
	if err != nil && a.client.Log != nil {
		fmt.Fprintf(a.client.Log, "vakhter ssh-agent: %v\n", err)
	}
}

func (*connection) Add(agent.AddedKey) error       { return errRefused }
func (*connection) Remove(ssh.PublicKey) error     { return errRefused }
func (*connection) RemoveAll() error               { return errRefused }
func (*connection) Lock([]byte) error              { return errRefused }
func (*connection) Unlock([]byte) error            { return errRefused }
func (*connection) Signers() ([]ssh.Signer, error) { return nil, errRefused }

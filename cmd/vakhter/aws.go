package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/glebglazov/vakhter/internal/install"
	"github.com/glebglazov/vakhter/internal/proxy"
	"github.com/glebglazov/vakhter/internal/runenv"
	"github.com/glebglazov/vakhter/internal/secrets"
)

// credentialsWait is longer than one call can take at the gateway: up to 30 s
// held for an approval on use, then up to 20 s for STS.
const credentialsWait = 60 * time.Second

// awsCredentials is the credential_process of an AWS profile. The AWS CLI and
// the SDKs run it, and read STS keys as JSON from its stdout, so stdout gets
// that JSON and nothing else. It uses the token of the agent session under a
// Claude Code agent, as run does. A refusal goes to stderr as the gateway's
// own words, which never hold a key or a token.
func (c *cli) awsCredentials(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("aws credentials", flag.ContinueOnError)
	socket := fs.String("socket", defaultSocket(), "the gateway's control socket, for the token of an agent session")
	sessions := fs.String("sessions", sessionDir(), "the folder where the tokens of agent sessions are kept")
	gateway := fs.String("gateway", install.ProxyAddr, "address of the tool gateway")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New(usage)
	}
	// A tool with no secret lets the gateway pick the caller's one grant, so
	// one profile serves the owner and the agents.
	path := fs.Arg(0)
	if strings.Contains(path, "/") {
		id, err := secrets.ParseID(path)
		if err != nil {
			return err
		}
		if id.Part != "" {
			return fmt.Errorf("%q is not a secret: write tool/secret, for example aws/tds", path)
		}
		path = id.Tool + "/" + id.Name
	} else if path == "" {
		return errors.New(usage)
	}
	environ, err := useSessionToken(ctx, os.Environ(), *socket, *sessions)
	if err != nil {
		return err
	}
	token := envToken(environ)
	if token == "" {
		return fmt.Errorf("%s is not set", runenv.TokenVar)
	}

	// No proxy: the gateway is the proxy, and this call is to the gateway itself.
	client := &http.Client{Timeout: credentialsWait, Transport: &http.Transport{Proxy: nil}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+*gateway+"/credentials/"+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if id := registerIntent(ctx, *socket, environ, nil, c.errOut); id != "" {
		req.Header.Set(proxy.IntentHeader, id)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("cannot reach the tool gateway at %s", *gateway)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))

	if resp.StatusCode != http.StatusOK {
		// Only the gateway's own words go on: another program on the port could write anything.
		if msg, ok := strings.CutPrefix(strings.TrimSpace(string(body)), "vakhter: "); ok && len(msg) < 512 {
			return errors.New(msg)
		}
		return fmt.Errorf("the tool gateway at %s answered HTTP %d", *gateway, resp.StatusCode)
	}
	var keys struct {
		Version    int
		Expiration string
	}
	if err := json.Unmarshal(body, &keys); err != nil || keys.Version != 1 || keys.Expiration == "" {
		return fmt.Errorf("the tool gateway at %s did not answer with credential_process JSON", *gateway)
	}
	_, err = c.out.Write(body)
	return err
}

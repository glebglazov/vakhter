package proxy

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/glebglazov/vakhter/internal/audit"
	"github.com/glebglazov/vakhter/internal/policy"
)

// credentialsPath is where a caller asks for the STS keys of an aws tool:
// GET /credentials/<tool>/<secret> with its gateway token as a Bearer token.
// The helper `vakhter aws credentials` is the caller, and the AWS SDK runs it
// through credential_process.
const credentialsPath = "/credentials/"

const (
	stsHost   = "sts.amazonaws.com"
	stsRegion = "us-east-1" // the region that the global STS endpoint signs for
	// A cached key is not served in its last minutes, so a caller never gets
	// keys that end while it uses them.
	stsReuseMargin = 5 * time.Minute
	stsTimeout     = 20 * time.Second
)

// stsKeys are the keys that STS gave.
type stsKeys struct {
	AccessKeyID, SecretAccessKey, SessionToken string
	Expiration                                 time.Time
}

// awsCacheKey is who may reuse a set of keys: the same caller and session, for
// the same secret as the policy now defines it. A policy change of the role or
// the duration is a different key, so it misses.
type awsCacheKey struct {
	caller, session string
	secret          policy.SecretID
	aws             policy.AWSKey
}

// awsCache keeps the keys for each caller, because the AWS SDK keeps none
// between processes, and one `make check` runs the helper many times.
type awsCache struct {
	mu   sync.Mutex
	keys map[awsCacheKey]stsKeys
}

func (c *awsCache) get(k awsCacheKey, now time.Time) (stsKeys, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	keys, ok := c.keys[k]
	return keys, ok && keys.Expiration.Add(-stsReuseMargin).After(now)
}

// put keeps keys and drops the entries that nothing can reuse any more.
func (c *awsCache) put(k awsCacheKey, keys stsKeys, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.keys == nil {
		c.keys = map[awsCacheKey]stsKeys{}
	}
	for old, v := range c.keys {
		if !v.Expiration.Add(-stsReuseMargin).After(now) {
			delete(c.keys, old)
		}
	}
	c.keys[k] = keys
}

// credentials answers a request for the STS keys of an aws tool. The call goes
// through authorize, as a call to a tool host does, and then the cache or STS
// gives the keys. The secret access key never leaves the gateway.
func (g *Gateway) credentials(w http.ResponseWriter, r *http.Request) {
	start := g.now()
	state := g.State()
	entry := audit.Entry{Time: start, Host: stsHost, Method: r.Method, Path: r.URL.Path}
	defer func() { entry.Duration = g.now().Sub(start); g.Audit.Write(entry) }()

	toolName, pick, ok := strings.Cut(strings.TrimPrefix(r.URL.Path, credentialsPath), "/")
	tool, found := state.Policy.Tool(toolName)
	if !ok || !found || tool.Kind != policy.ToolAWS {
		entry.Outcome, entry.Reason, entry.Status = audit.Refused, "not an aws tool", http.StatusNotFound
		http.Error(w, "vakhter: no aws tool at this path; use /credentials/<tool>/<secret>", http.StatusNotFound)
		return
	}
	entry.Tool = tool.Name

	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || strings.TrimSpace(token) == "" {
		entry.Outcome, entry.Reason, entry.Status = audit.Refused, "no gateway token", http.StatusUnauthorized
		http.Error(w, "vakhter: a valid gateway token is required", http.StatusUnauthorized)
		return
	}
	granted, denied := g.authorize(r, state, tool, tokenWord{Token: strings.TrimSpace(token), Pick: pick}, stsHost, &entry)
	if denied != nil {
		http.Error(w, denied.body, denied.status)
		return
	}

	id := policy.SecretID{Tool: tool.Name, Name: entry.Secret}
	key := awsCacheKey{caller: granted.who.Name, session: granted.who.Session, secret: id, aws: tool.AWS[id.Name]}
	now := g.now()
	keys, cached := g.awsKeys.get(key, now)
	// A marked grant keeps "approval on use" in front of where the keys came from.
	source := func(from string) string {
		if entry.Reason == "" {
			return from
		}
		return entry.Reason + ", " + from
	}
	if cached {
		entry.Reason = source("cached")
	} else {
		var fail *stsFailure
		if keys, fail = g.askSTS(r.Context(), key.aws, granted.secret.Value(), roleSessionName(key.caller, key.session), now); fail != nil {
			entry.Outcome, entry.Reason, entry.Status = audit.Error, fail.reason, http.StatusBadGateway
			http.Error(w, fail.body, http.StatusBadGateway)
			return
		}
		g.awsKeys.put(key, keys, now)
		entry.Reason = source("sts")
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	entry.Outcome, entry.Status = audit.Keys, http.StatusOK
	json.NewEncoder(w).Encode(map[string]any{
		"Version":         1,
		"AccessKeyId":     keys.AccessKeyID,
		"SecretAccessKey": keys.SecretAccessKey,
		"SessionToken":    keys.SessionToken,
		"Expiration":      keys.Expiration.UTC().Format(time.RFC3339),
	})
}

// stsFailure is why the gateway has no keys: reason is for the audit log, body
// for the caller. Neither holds key material.
type stsFailure struct{ reason, body string }

type stsCredentials struct {
	AccessKeyID     string `xml:"AccessKeyId"`
	SecretAccessKey string
	SessionToken    string
	Expiration      string
}

// stsAnswer is the XML of an AssumeRole or GetSessionToken answer, or of an
// STS error. Only the element of the call that was made is filled.
type stsAnswer struct {
	AssumeRole      stsCredentials `xml:"AssumeRoleResult>Credentials"`
	GetSessionToken stsCredentials `xml:"GetSessionTokenResult>Credentials"`
	ErrorCode       string         `xml:"Error>Code"`
}

var errorCode = regexp.MustCompile(`^[A-Za-z0-9.]{1,64}$`)

// askSTS asks STS for keys: AssumeRole of the secret's role, or
// GetSessionToken of the IAM user when the secret names no role. It signs with
// the secret access key of the policy's access key ID. The request goes
// through the gateway's own transport, with no proxy.
func (g *Gateway) askSTS(ctx context.Context, key policy.AWSKey, secretKey, sessionName string, now time.Time) (stsKeys, *stsFailure) {
	call := key.Call()
	query := url.Values{
		"Action":          {call},
		"Version":         {"2011-06-15"},
		"DurationSeconds": {strconv.Itoa(int(key.Duration / time.Second))},
	}
	if key.RoleARN != "" {
		query.Set("RoleArn", key.RoleARN)
		query.Set("RoleSessionName", sessionName)
	}
	ctx, cancel := context.WithTimeout(ctx, stsTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+stsHost+"/?"+query.Encode(), nil)
	if err != nil {
		return stsKeys{}, &stsFailure{"bad sts request", "vakhter: cannot build the STS request"}
	}
	signV4(req, nil, key.AccessKeyID, secretKey, stsRegion, "sts", now)
	resp, err := g.transport().RoundTrip(req)
	if err != nil {
		return stsKeys{}, &stsFailure{"sts unreachable", "vakhter: cannot reach STS"}
	}
	defer resp.Body.Close()

	var answer stsAnswer
	xml.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&answer) // a bad body leaves answer empty and fails below
	if resp.StatusCode != http.StatusOK {
		code := answer.ErrorCode
		if !errorCode.MatchString(code) {
			code = "HTTP " + strconv.Itoa(resp.StatusCode)
		}
		return stsKeys{}, &stsFailure{"sts refused: " + code, "vakhter: STS refused " + call + ": " + code}
	}
	c := answer.AssumeRole
	if key.RoleARN == "" {
		c = answer.GetSessionToken
	}
	expiry, err := time.Parse(time.RFC3339, c.Expiration)
	if err != nil || c.AccessKeyID == "" || c.SecretAccessKey == "" || c.SessionToken == "" {
		return stsKeys{}, &stsFailure{"sts answer unreadable", "vakhter: STS gave an answer that vakhter cannot read"}
	}
	return stsKeys{AccessKeyID: c.AccessKeyID, SecretAccessKey: c.SecretAccessKey, SessionToken: c.SessionToken, Expiration: expiry}, nil
}

var notSessionNameChar = regexp.MustCompile(`[^\w+=,.@-]`)

// roleSessionName is what CloudTrail shows for the session: who asked. STS
// takes 2 to 64 of these characters.
func roleSessionName(caller, session string) string {
	name := "vakhter-" + caller
	if session != "" {
		name += "-" + session
	}
	name = notSessionNameChar.ReplaceAllString(name, "-")
	return name[:min(len(name), 64)]
}

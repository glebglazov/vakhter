package proxy

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/glebglazov/vakhter/internal/secrets"
)

const (
	weatherSecret = "wk+/=real key_0123456789" // needs escaping in a URL
	weatherWork   = "wk_work_0123456789abcdef"
)

const weatherPolicy = `
tools:
  weather:
    hosts: [api.weather.example]
    token: {query: api_key}
    secrets:
      you: op://Gateway/weather/you
      work: op://Gateway/weather/work
callers:
  gleb:
    kind: human
    grants: {weather/you: free, weather/work: free}
`

func weatherRig(t *testing.T) *rig {
	t.Helper()
	resolver := func(_ context.Context, at secrets.Location) (string, error) {
		switch at.Reference {
		case "op://Gateway/weather/you":
			return weatherSecret, nil
		case "op://Gateway/weather/work":
			return weatherWork, nil
		}
		t.Errorf("resolver asked for %s", at)
		return "", io.EOF
	}
	// The upstream echoes the query as it got it, and the decoded key.
	return newRigWith(t, weatherPolicy, resolver, func(w http.ResponseWriter, r *http.Request, seen *upstreamSeen) {
		seen.record(r.URL.RawQuery)
		w.Header().Set("Location", "/next?"+r.URL.RawQuery)
		io.WriteString(w, "raw="+r.URL.RawQuery+" key="+r.URL.Query().Get("api_key")+" auth="+r.Header.Get("Authorization"))
	})
}

func TestQueryPlaceGetsTheSecretInPlaceOfTheTokenAndKeepsTheOtherPairs(t *testing.T) {
	r := weatherRig(t)
	_, body := r.getURL(t, "https://api.weather.example/v1/now?city=Oslo%20N&api_key="+url.QueryEscape(r.token+"#you")+"&units=m", "")
	want := "city=Oslo%20N&api_key=" + url.QueryEscape(weatherSecret) + "&units=m"
	if got := r.upstream.all(); len(got) != 1 || got[0] != want {
		t.Fatalf("upstream got %q, want %q", got, want)
	}
	if strings.Contains(body, weatherSecret) || strings.Contains(body, url.QueryEscape(weatherSecret)) || !strings.Contains(body, "key="+Redacted) {
		t.Fatalf("answer %q", body)
	}
}

func TestQueryPlaceScrubsTheSecretFromAnswerHeaders(t *testing.T) {
	r := weatherRig(t)
	req, _ := http.NewRequest("GET", "https://api.weather.example/v1/now?api_key="+url.QueryEscape(r.token+"#you"), nil)
	resp, err := r.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if loc := resp.Header.Get("Location"); strings.Contains(loc, "wk") || !strings.Contains(loc, Redacted) {
		t.Fatalf("Location %q", loc)
	}
}

func TestQueryPlaceNeedsAPickWhenTheGrantHasSeveralSecrets(t *testing.T) {
	r := weatherRig(t)
	resp, _ := r.getURL(t, "https://api.weather.example/v1/now?api_key="+r.token, "")
	if resp.StatusCode != 403 || len(r.upstream.all()) != 0 {
		t.Fatalf("status %d, upstream %q", resp.StatusCode, r.upstream.all())
	}
	r.getURL(t, "https://api.weather.example/v1/now?api_key="+r.token+"%23work", "")
	if got := r.upstream.all(); len(got) != 1 || got[0] != "api_key="+weatherWork {
		t.Fatalf("upstream got %q", got)
	}
}

func TestQueryPlaceRefusesACallWithNoTokenOrAWrongOne(t *testing.T) {
	r := weatherRig(t)
	for name, target := range map[string]string{
		"no parameter":  "https://api.weather.example/v1/now?city=Oslo",
		"empty":         "https://api.weather.example/v1/now?api_key=",
		"unknown token": "https://api.weather.example/v1/now?api_key=vkt_unknown",
	} {
		if resp, _ := r.getURL(t, target, ""); resp.StatusCode != 401 {
			t.Errorf("%s: status %d", name, resp.StatusCode)
		}
	}
	if got := r.upstream.all(); len(got) != 0 {
		t.Fatalf("upstream got %q", got)
	}
	// The audit log names the path and never the query, where the token and the pick are.
	raw, _ := os.ReadFile(r.auditLog)
	if strings.Contains(string(raw), "api_key") || strings.Contains(string(raw), "vkt_unknown") {
		t.Fatalf("audit log holds a query: %s", raw)
	}
}

func TestQueryPlaceDropsASecondPairOfTheSameParameter(t *testing.T) {
	r := weatherRig(t)
	r.getURL(t, "https://api.weather.example/v1/now?api_key="+r.token+"%23you&a=1&api_key=other&b=2", "")
	if got := r.upstream.all(); len(got) != 1 || got[0] != "api_key="+url.QueryEscape(weatherSecret)+"&a=1&b=2" {
		t.Fatalf("upstream got %q", got)
	}
}

package audit

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWriteAppendsJSONLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	l.Write(Entry{Time: time.Unix(0, 0), Caller: "gleb", CallerKind: "human", Secret: "you", Token: "0a1b2c3d", Tool: "github", Host: "api.github.com", Method: "GET", Path: "/user", Status: 200, Outcome: Forwarded, Duration: 5 * time.Millisecond})
	l.Write(Entry{Time: time.Unix(1, 0), Host: "example.com", Outcome: Tunnel})
	l.Close()

	f, _ := os.Open(path)
	defer f.Close()
	var got []map[string]any
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		got = append(got, m)
	}
	if len(got) != 2 || got[0]["caller"] != "gleb" || got[0]["secret"] != "you" || got[0]["token"] != "0a1b2c3d" || got[0]["outcome"] != "forwarded" || got[0]["duration_ms"] != float64(5) || got[1]["outcome"] != "tunnel" {
		t.Fatalf("%v", got)
	}
	fi, _ := os.Stat(path)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
}

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/control"
)

// fakeGateway answers the socket protocol with the replies a test gives, and
// keeps each request it got. The real gateway is tested in internal/control.
type fakeGateway struct {
	socket string
	mu     sync.Mutex
	got    []control.Request
}

func startFakeGateway(t *testing.T, answer func(control.Request) []control.Reply) *fakeGateway {
	t.Helper()
	dir, err := os.MkdirTemp("", "vk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	g := &fakeGateway{socket: filepath.Join(dir, "s")}
	ln, err := net.Listen("unix", g.socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				line, err := bufio.NewReader(conn).ReadBytes('\n')
				if err != nil {
					return
				}
				var req control.Request
				json.Unmarshal(line, &req)
				g.mu.Lock()
				g.got = append(g.got, req)
				g.mu.Unlock()
				for _, r := range answer(req) {
					json.NewEncoder(conn).Encode(r)
				}
			}()
		}
	}()
	return g
}

func (g *fakeGateway) requests() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	var ops []string
	for _, r := range g.got {
		ops = append(ops, r.Op+" "+string(r.Args))
	}
	return ops
}

func result(v any) control.Reply {
	b, _ := json.Marshal(v)
	return control.Reply{Result: b}
}

func enrollAnswers(req control.Request) []control.Reply {
	switch req.Op {
	case "proof.enroll":
		return []control.Reply{
			{Challenge: &control.Challenge{Text: "Open this link on the phone.", Link: "https://mac.ts.net:7843/enroll/abc", Expires: time.Now().Add(time.Minute)}},
			result(control.EnrollResult{Name: "iphone", From: "100.64.0.31", Confirm: "tok"}),
		}
	case "proof.confirm":
		return []control.Reply{result(control.PasskeyInfo{Name: "iphone", From: "100.64.0.31"})}
	}
	return []control.Reply{{Error: "unexpected " + req.Op}}
}

func TestEnrollShowsTheLinkAndACodeThenAsksIfThePhoneIsYours(t *testing.T) {
	g := startFakeGateway(t, enrollAnswers)
	var out, errOut strings.Builder
	c := &cli{out: &out, errOut: &errOut, in: strings.NewReader("y\n")}
	if err := run(context.Background(), []string{"proof", "enroll", "--name", "iphone", "--socket", g.socket}, c); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"https://mac.ts.net:7843/enroll/abc", "▀", "The passkey came from 100.64.0.31. Is this your phone? [y/N]"} {
		if !strings.Contains(errOut.String(), want) {
			t.Errorf("stderr lacks %q:\n%s", want, errOut.String())
		}
	}
	if !strings.Contains(out.String(), "enrolled the passkey iphone from 100.64.0.31") {
		t.Errorf("stdout: %q", out.String())
	}
	if ops := g.requests(); len(ops) != 2 || ops[1] != `proof.confirm {"confirm":"tok"}` {
		t.Errorf("requests: %q", ops)
	}
}

func TestEnrollSendsNoConfirmationUnlessTheAnswerIsYes(t *testing.T) {
	for _, answer := range []string{"\n", "n\n", "no\n", "", "maybe\n"} {
		g := startFakeGateway(t, enrollAnswers)
		var out, errOut strings.Builder
		c := &cli{out: &out, errOut: &errOut, in: strings.NewReader(answer)}
		err := run(context.Background(), []string{"proof", "enroll", "--socket", g.socket}, c)
		if err == nil || !strings.Contains(out.String(), "not kept") {
			t.Errorf("answer %q: %v %q", answer, err, out.String())
		}
		if ops := g.requests(); len(ops) != 1 {
			t.Errorf("answer %q: requests %q", answer, ops)
		}
	}
}

func TestProofImportReadsWhatProofExportPrinted(t *testing.T) {
	key := control.ExportedKey{Name: "1password", ID: "aWQ", PublicKey: "c3BraQ", RPID: "tail1234.ts.net", From: "100.64.0.31"}
	var imported []control.ExportedKey
	g := startFakeGateway(t, func(req control.Request) []control.Reply {
		switch req.Op {
		case "proof.export":
			return []control.Reply{result([]control.ExportedKey{key, key})}
		case "proof.import":
			var a control.ImportArgs
			json.Unmarshal(req.Args, &a)
			imported = a.Keys
			return []control.Reply{result(control.ImportResult{Added: []string{"1password"}, Already: []string{"1password"}})}
		}
		return []control.Reply{{Error: "unexpected " + req.Op}}
	})
	var exported strings.Builder
	if err := run(context.Background(), []string{"proof", "export", "--socket", g.socket}, &cli{out: &exported, errOut: io.Discard}); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	c := &cli{out: &out, errOut: io.Discard, in: strings.NewReader(exported.String())}
	if err := run(context.Background(), []string{"proof", "import", "--socket", g.socket}, c); err != nil {
		t.Fatal(err)
	}
	if len(imported) != 2 || imported[0] != key {
		t.Fatalf("%+v", imported)
	}
	if !strings.Contains(out.String(), "imported the passkey 1password") || !strings.Contains(out.String(), "the passkey 1password is here already") {
		t.Fatalf("%s", out.String())
	}
	c = &cli{out: io.Discard, errOut: io.Discard, in: strings.NewReader("not json")}
	if err := run(context.Background(), []string{"proof", "import", "--socket", g.socket}, c); err == nil || !strings.Contains(err.Error(), "proof export printed") {
		t.Fatalf("%v", err)
	}
}

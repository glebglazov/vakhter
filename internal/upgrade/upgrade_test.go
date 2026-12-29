package upgrade

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/approval/approvaltest"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
	"github.com/glebglazov/vakhter/internal/install"
	"github.com/glebglazov/vakhter/internal/release"
	"github.com/glebglazov/vakhter/internal/roster"
)

// powerLoss stops a run at one step, as a computer that goes off does.
type powerLoss struct{}

// computer is one computer with a gateway. A program is a text: one with
// "broken" in it never answers, and each new one changes the state at its start.
type computer struct {
	t        *testing.T
	u        Upgrader
	phone    approvaltest.Key
	mac      approvaltest.Key
	gateway  gatewaykey.PublicKey
	loaded   map[string]bool
	steps    int // done so far
	lossAt   int // the step at which the power goes; 0: never
	given    int // times that the secrets came back
	full     bool
	fullOld  bool // the disk is full while old/state is there
	finishes []string
	releases []approval.Signed
}

func (c *computer) step() {
	c.steps++
	if c.steps == c.lossAt {
		panic(powerLoss{})
	}
}

func (c *computer) UserID(string) (int, bool, error)     { return os.Getuid(), true, nil }
func (c *computer) CreateUser(string, int, int) error    { return errors.New("no") }
func (c *computer) FreeSystemID() (int, error)           { return 0, errors.New("no") }
func (c *computer) DeleteUser(string) error              { return errors.New("no") }
func (c *computer) PortBusy(string) (bool, error)        { return false, nil }
func (c *computer) ServiceLoaded(n string) (bool, error) { return c.loaded[n], nil }
func (c *computer) Chown(f *os.File, _, _ int) error {
	c.step()
	if c.full && strings.Contains(f.Name(), "/old/") {
		return errors.New("no space left on device")
	}
	return nil
}
func (c *computer) Sync(*os.File) error {
	c.step()
	if _, err := os.Stat(c.u.path("old/state")); err == nil && c.fullOld {
		return errors.New("no space left on device")
	}
	return nil
}
func (c *computer) LoadService(n, _ string) error {
	c.step()
	c.loaded[n] = true
	if n == install.Label {
		c.start()
	}
	return nil
}

// start is the first moment of the program that is installed now.
func (c *computer) start() {
	if program := c.read(c.u.Layout.Binary); program != "v1" { // it migrates its state
		c.put("tokens.json", "tokens of "+program)
		c.put("new-file", program)
		os.Remove(c.state("keys/a"))
	}
}
func (c *computer) UnloadService(n string) error { c.step(); delete(c.loaded, n); return nil }

func (c *computer) state(name string) string {
	return filepath.Join(c.u.Layout.At(c.u.Layout.State), name)
}
func (c *computer) read(path string) string {
	data, _ := os.ReadFile(c.u.Layout.At(path))
	return string(data)
}
func (c *computer) put(name, body string) {
	os.MkdirAll(filepath.Dir(c.state(name)), 0o700)
	if err := os.WriteFile(c.state(name), []byte(body), 0o600); err != nil {
		c.t.Fatal(err)
	}
}
func (c *computer) putJSON(name string, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		c.t.Fatal(err)
	}
	c.put(name, string(data))
}

const here = release.Target("darwin/arm64")

func newComputer(t *testing.T) *computer {
	t.Helper()
	c := &computer{t: t, phone: approvaltest.NewKey(t), mac: approvaltest.NewKey(t), loaded: map[string]bool{}}
	key, err := gatewaykey.LoadOrCreate(filepath.Join(t.TempDir(), "key"))
	if err != nil {
		t.Fatal(err)
	}
	c.gateway = key.Public()
	l := install.DefaultLayoutFor("darwin")
	l.Root = t.TempDir()
	c.u = Upgrader{
		Sys: c, Layout: l, Dir: l.At(l.Upgrade), Target: here,
		Place: c.place,
		Up: func(context.Context, approval.Hash) error {
			c.step()
			if strings.Contains(c.read(l.Binary), "broken") {
				return errors.New("the new gateway does not answer")
			}
			return nil
		},
		Finish: func(_ context.Context, program string) error {
			c.step()
			data, _ := os.ReadFile(program)
			c.finishes = append(c.finishes, string(data))
			return nil
		},
		Take: func(context.Context) func() { return func() { c.given++ } },
	}
	self := filepath.Join(t.TempDir(), "vakhter")
	os.WriteFile(self, []byte("v1"), 0o755)
	if err := c.place(context.Background(), self); err != nil {
		t.Fatal(err)
	}
	c.put("tokens.json", "tokens")
	c.put("keys/a", "key a")
	c.put("audit.log", "line 1\n")
	os.WriteFile(filepath.Join(l.At(l.Public), "ca.pem"), []byte("CA"), 0o644)
	if _, err := c.u.Setup(Settings{Install: install.Options{Owner: 501}, Built: time.Unix(1000, 0)}, []byte("v1")); err != nil {
		t.Fatal(err)
	}
	c.putJSON("roster.json", roster.File{Versions: []approval.Signed{c.roster(1)}})
	trust, err := c.u.Trust()
	if err != nil || trust.Own.Version != 0 || trust.Offered.Version != 1 {
		t.Fatal(trust, err)
	}
	if err := c.u.Adopt(trust); err != nil {
		t.Fatal(err)
	}
	return c
}

func (c *computer) place(_ context.Context, program string) error {
	_, err := install.Install(c, c.u.Layout, install.Options{Owner: 501, OwnerHome: c.t.TempDir(), SelfBinary: program})
	return err
}

func (c *computer) roster(n uint64, prev ...approval.Signed) approval.Signed {
	b := roster.Roster{Version: n, Approvers: []roster.Approver{
		{Name: "iPhone", Kind: roster.Phone, Approve: c.phone.Public(), Read: approvaltest.NewKey(c.t).Public()},
		{Name: "Mac", Kind: roster.Mac, Approve: c.mac.Public(), Read: approvaltest.NewKey(c.t).Public()},
	}, Gateways: []roster.Gateway{{Name: "mac", Key: c.gateway}}}
	for _, p := range prev {
		b.Prev = append(b.Prev, p.Hash())
	}
	return c.phone.Sign(approval.KindRoster, b)
}

// offer gives the gateway a release of this program, signed by a key.
func (c *computer) offer(program string, at int64, by approvaltest.Key) {
	h := sha256.Sum256([]byte(program))
	content := release.Content{Commit: strings.Repeat("ab", 20), Time: at, Changes: []string{program},
		Files: map[release.Target]release.File{here: {Hash: approval.Hash(h), Size: int64(len(program))}}}
	c.offerContent(content, by)
	c.put("release/files/"+approval.Hash(h).String(), program)
}

func (c *computer) offerContent(content release.Content, by approvaltest.Key) {
	b := release.Body{Number: uint64(len(c.releases) + 1), Content: content.Hash()}
	if n := len(c.releases); n > 0 {
		b.Prev = []approval.Hash{c.releases[n-1].Hash()}
	}
	c.releases = append(c.releases, by.Sign(approval.KindRelease, b))
	c.putJSON("release/release.json", release.Bundle{Releases: c.releases, Content: content})
}

func (c *computer) run() Result {
	c.t.Helper()
	res, _, err := c.u.Run(context.Background())
	if err != nil {
		c.t.Fatal(err)
	}
	return res
}

// runs says which program runs, and fails when the computer is half way.
func (c *computer) runs(want string) {
	c.t.Helper()
	if got := c.read(c.u.Layout.Binary); got != want || !c.loaded[install.Label] {
		c.t.Errorf("program %q, gateway loaded %v, want %q", got, c.loaded[install.Label], want)
	}
	if got := c.read(c.u.Layout.UpgraderProgram()); got != want {
		c.t.Errorf("the upgrader runs %q, want %q", got, want)
	}
	tokens, key := "tokens", "key a"
	if want != "v1" {
		tokens, key = "tokens of "+want, ""
	}
	s := c.u.Layout.State
	if got := c.read(s + "/tokens.json"); got != tokens {
		c.t.Errorf("state %q, want %q", got, tokens)
	}
	if got := c.read(s + "/keys/a"); got != key {
		c.t.Errorf("key %q, want %q", got, key)
	}
	if _, err := os.Stat(c.state("new-file")); (err == nil) != (want != "v1") {
		c.t.Errorf("new-file with %s: %v", want, err)
	}
	if got := c.read(s + "/audit.log"); got != "line 1\n" {
		c.t.Errorf("audit log %q", got)
	}
	if got := c.read(c.u.Layout.Public + "/ca.pem"); got != "CA" {
		c.t.Errorf("CA %q", got)
	}
	for _, left := range []string{journalFile, oldDir, newDir} {
		if _, err := os.Stat(c.u.path(left)); err == nil {
			c.t.Errorf("%s is left", left)
		}
	}
	if OnTrial(c.u.Dir) {
		c.t.Error("still on trial")
	}
}

func TestASignedReleaseReplacesTheProgramOnce(t *testing.T) {
	c := newComputer(t)
	if res := c.run(); res.Release != 0 || res.Roster != 1 {
		t.Fatalf("with no release: %+v", res)
	}
	c.offer("v2", 2000, c.phone)
	if res := c.run(); res.Outcome != Installed || res.Release != 1 || res.Reason != "" {
		t.Fatalf("%+v", res)
	}
	c.runs("v2")
	if c.given != 1 || len(c.finishes) != 1 || c.finishes[0] != "v2" {
		t.Errorf("secrets back %d times, finished %v", c.given, c.finishes)
	}
	before := c.steps
	if res, changed, err := c.u.Run(context.Background()); err != nil || changed || res.Release != 1 {
		t.Errorf("a second run: %+v %v %v", res, changed, err)
	}
	if c.steps != before {
		t.Error("a second run changed the computer")
	}
	if res, err := ReadResult(c.u.Dir); err != nil || res.Release != 1 || res.Outcome != Installed {
		t.Errorf("result %+v %v", res, err)
	}
}

// The upgrader gives finish only a Mac app that was signed, and waits for one
// that still comes. A computer with no app does not wait.
func TestAReleaseBringsTheMacApp(t *testing.T) {
	for _, tt := range []struct {
		name, file string // what the gateway has; empty: nothing yet
		has        bool
		want       string // the app that finish finds
		installs   bool
		fails      bool
	}{
		{name: "the signed app", file: "app", has: true, want: "app", installs: true},
		{name: "another app", file: "bad", has: true, fails: true},
		{name: "the app still comes", has: true},
		{name: "a computer with no app", installs: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := newComputer(t)
			c.u.HasMacApp = tt.has
			found := ""
			c.u.Finish = func(context.Context, string) error {
				data, _ := os.ReadFile(c.u.path(MacAppFile))
				found = string(data)
				return nil
			}
			file := func(s string) release.File {
				return release.File{Hash: approval.Hash(sha256.Sum256([]byte(s))), Size: int64(len(s))}
			}
			c.offerContent(release.Content{Commit: strings.Repeat("ab", 20), Time: 2000,
				Files: map[release.Target]release.File{here: file("v2"), release.MacApp: file("app")}}, c.phone)
			c.put("release/files/"+file("v2").Hash.String(), "v2")
			if tt.file != "" {
				c.put("release/files/"+file("app").Hash.String(), tt.file)
			}
			res, _, err := c.u.Run(context.Background())
			if (err != nil) != tt.fails || (res.Outcome == Installed) != tt.installs || found != tt.want {
				t.Errorf("%+v, %v, finish found %q", res, err, found)
			}
			if tt.installs {
				c.runs("v2")
			}
		})
	}
}

func TestAReleaseThatDoesNotStartGoesBackAndIsNotTriedAgain(t *testing.T) {
	c := newComputer(t)
	c.offer("v2 broken", 2000, c.phone)
	if res := c.run(); res.Outcome != WentBack || !strings.Contains(res.Reason, "does not answer") {
		t.Fatalf("%+v", res)
	}
	c.runs("v1")
	before := c.steps
	if res := c.run(); res.Outcome != WentBack || c.steps != before {
		t.Errorf("tried again: %+v", res)
	}
	c.offer("v3", 3000, c.phone)
	if res := c.run(); res.Outcome != Installed || res.Release != 2 {
		t.Fatalf("the next release: %+v", res)
	}
	c.runs("v3")
}

// The power goes at every step in turn. After the next start of the computer, it
// has the new program with the new state, or the old one with the old state.
func TestAPowerLossAtAnyStepLeavesAWholeGateway(t *testing.T) {
	for _, tt := range []struct{ program, after string }{{"v2", "v2"}, {"v2 broken", "v1"}} {
		// launchd starts the gateway at each boot. systemd does not when the
		// upgrader stopped it, because a stop disables the unit.
		for _, boots := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, always boots %v", tt.program, boots), func(t *testing.T) {
				t.Parallel()
				at := 1
				for ; lossAt(t, at, tt.program, tt.after, boots) && !t.Failed(); at++ {
				}
				if at < 20 {
					t.Errorf("ends at step %d", at)
				}
			})
		}
	}
}

// lossAt says whether the run was long enough to lose the power at that step.
func lossAt(t *testing.T, at int, program, after string, boots bool) bool {
	c := newComputer(t)
	c.offer(program, 2000, c.phone)
	c.lossAt = c.steps + at
	lost := func() (lost bool) {
		defer func() {
			if r := recover(); r != nil {
				if r != any(powerLoss{}) {
					panic(r)
				}
				lost = true
			}
		}()
		c.run()
		return false
	}()
	if !lost {
		return false
	}
	c.lossAt = 0
	if c.loaded[install.Label] = boots || c.loaded[install.Label]; c.loaded[install.Label] {
		c.start()
	}
	if res := c.run(); (res.Outcome == Installed) != (after == program) {
		t.Errorf("%+v", res)
	}
	c.runs(after)
	if t.Failed() {
		t.Errorf("power loss at step %d", at)
	}
	return true
}

func TestAStopOfTheComputerIsNotAFaultOfTheRelease(t *testing.T) {
	c := newComputer(t)
	c.offer("v2", 2000, c.phone)
	ctx, cancel := context.WithCancel(context.Background())
	up := c.u.Up
	c.u.Up = func(ctx context.Context, h approval.Hash) error { cancel(); return ctx.Err() }
	if _, _, err := c.u.Run(ctx); !errors.Is(err, context.Canceled) || !OnTrial(c.u.Dir) {
		t.Fatalf("%v, on trial %v", err, OnTrial(c.u.Dir))
	}
	c.u.Up = up
	if res := c.run(); res.Outcome != Installed {
		t.Errorf("%+v", res)
	}
	c.runs("v2")
}

func TestAFullDiskLeavesTheOldGateway(t *testing.T) {
	c := newComputer(t)
	c.offer("v2", 2000, c.phone)
	c.full = true
	if res := c.run(); res.Outcome != WentBack || !strings.Contains(res.Reason, "no space left") {
		t.Fatalf("%+v", res)
	}
	c.runs("v1")
}

// The copy that did not fit goes, or nothing could be written after it.
func TestACopyThatFillsTheDiskGoesAway(t *testing.T) {
	c := newComputer(t)
	c.offer("v2", 2000, c.phone)
	c.fullOld = true
	if res := c.run(); res.Outcome != WentBack || !strings.Contains(res.Reason, "no space left") {
		t.Fatalf("%+v", res)
	}
	c.runs("v1")
}

// onTrial stops the upgrader while it waits for the new gateway.
func (c *computer) onTrial(program string) {
	c.t.Helper()
	c.offer(program, 2000, c.phone)
	ctx, cancel := context.WithCancel(context.Background())
	up := c.u.Up
	c.u.Up = func(ctx context.Context, _ approval.Hash) error { cancel(); return ctx.Err() }
	c.u.Run(ctx)
	c.u.Up = up
	if !OnTrial(c.u.Dir) {
		c.t.Fatal("not on trial")
	}
}

// A repair may only restart the gateway, so the old program is back before it.
func TestARepairOnTrialBringsTheOldProgramBack(t *testing.T) {
	c := newComputer(t)
	c.onTrial("v2 broken")
	if err := c.u.Settle(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	c.runs("v1")
	if res := c.run(); res.Outcome != WentBack || res.Release != 1 {
		t.Errorf("%+v", res)
	}
	c.runs("v1")
}

func TestOnlyWhoInstallsAProgramGoesOnWhenTheOldOneDoesNotStart(t *testing.T) {
	c := newComputer(t)
	c.onTrial("v2 broken")
	place := c.u.Place
	c.u.Place = func(context.Context, string) error { return errors.New("no") }
	if err := c.u.Settle(context.Background(), false); err == nil || !OnTrial(c.u.Dir) {
		t.Errorf("a repair lost the way back: %v", err)
	}
	if err := c.u.Settle(context.Background(), true); err != nil || OnTrial(c.u.Dir) {
		t.Errorf("setup cannot go on: %v", err)
	}
	if got := c.read(c.u.Layout.State + "/tokens.json"); got != "tokens" {
		t.Errorf("state %q", got)
	}
	c.u.Place = place
}

func TestAnInstallByHandThatStopsHalfWayPermitsNoOlderRelease(t *testing.T) {
	c := newComputer(t)
	if err := c.u.Bringing(time.Unix(5000, 0)); err != nil {
		t.Fatal(err)
	}
	c.offer("v2", 2000, c.phone)
	if res := c.run(); res.Outcome != Refused || !strings.Contains(res.Reason, "newer one") {
		t.Errorf("%+v", res)
	}
}

func TestTheUpgraderSaysWhenTheGatewayHasAnotherRoster(t *testing.T) {
	c := newComputer(t)
	if trust, err := c.u.Trust(); err != nil || trust.Own.Version != 1 || trust.Offered.Version != 0 {
		t.Fatalf("the same roster: %+v %v", trust, err)
	}
	old := c.phone
	c.phone = approvaltest.NewKey(t)
	other := c.roster(1) // the same number
	c.putJSON("roster.json", roster.File{Versions: []approval.Signed{other}})
	trust, err := c.u.Trust()
	if err != nil || trust.Offered.Version != 1 || trust.Newest != other.Hash() || trust.Own.Approvers[0].Approve.ID() != old.Public().ID() {
		t.Errorf("%+v %v", trust, err)
	}
}

func TestTheUpgraderRefusesWhatNoPhoneOfItsRosterSigned(t *testing.T) {
	stranger := approvaltest.NewKey(t)
	for name, tt := range map[string]struct {
		do   func(c *computer)
		want string
	}{
		"a Mac":              {func(c *computer) { c.offer("v2", 2000, c.mac) }, ""},
		"a stranger":         {func(c *computer) { c.offer("v2", 2000, stranger) }, ""},
		"an older commit":    {func(c *computer) { c.offer("v0", 999, c.phone) }, "setup installed a newer one"},
		"no upgrader roster": {func(c *computer) { c.offer("v2", 2000, c.phone); c.u.ForgetRoster() }, "sudo vakhter setup"},
		"no program for this computer": {func(c *computer) {
			c.offerContent(release.Content{Commit: strings.Repeat("ab", 20), Time: 2000, Changes: []string{"x"},
				Files: map[release.Target]release.File{"linux/amd64": {Size: 1}}}, c.phone)
		}, "no program for darwin/arm64"},
		"a roster of a stranger": {func(c *computer) {
			phone := c.phone
			c.phone = stranger
			c.putJSON("roster.json", roster.File{Versions: []approval.Signed{c.roster(1)}})
			c.offer("v2", 2000, stranger)
			c.phone = phone
		}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			c := newComputer(t)
			c.t = t
			tt.do(c)
			if res := c.run(); res.Outcome != Refused || !strings.Contains(res.Reason, tt.want) || res.Reason == "" {
				t.Errorf("%+v", res)
			}
			c.runs("v1")
		})
	}
}

func TestTheFilesOfTheGatewayAreNotTrusted(t *testing.T) {
	c := newComputer(t)
	c.offer("v2", 2000, c.phone)
	h := sha256.Sum256([]byte("v2"))
	file := "release/files/" + approval.Hash(h).String()
	secret := filepath.Join(t.TempDir(), "root-only")
	os.WriteFile(secret, []byte("v2"), 0o600)

	os.Remove(c.state(file))
	if res, changed, err := c.u.Run(context.Background()); err != nil || res.Release != 0 {
		t.Errorf("a file that still comes: %+v %v %v", res, changed, err)
	}
	c.put(file, "xx")
	if _, _, err := c.u.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "not the one that was signed") {
		t.Errorf("another file: %v", err)
	}
	os.Remove(c.state(file))
	os.Symlink(secret, c.state(file))
	if _, _, err := c.u.Run(context.Background()); err == nil {
		t.Error("a link out of the state is followed")
	}
	c.runs2("v1")
}

// runs2 is for a run that ended with an error, which may leave new.
func (c *computer) runs2(want string) {
	c.t.Helper()
	if got := c.read(c.u.Layout.Binary); got != want || !c.loaded[install.Label] {
		c.t.Errorf("program %q, want %q", got, want)
	}
}

func TestTheUpgraderFollowsTheRosterAndThenItsNewPhone(t *testing.T) {
	c := newComputer(t)
	first := c.roster(1)
	c.putJSON("roster.json", roster.File{Versions: []approval.Signed{first}})
	c.u.ForgetRoster()
	if trust, err := c.u.Trust(); err != nil || c.u.Adopt(trust) != nil {
		t.Fatal(err)
	}
	old := c.phone
	c.phone = approvaltest.NewKey(t)
	b := c.roster(2, first)
	b = resign(old, b)
	c.putJSON("roster.json", roster.File{Versions: []approval.Signed{first, b}})
	c.offer("v2", 2000, c.phone)
	if res := c.run(); res.Outcome != Installed || res.Roster != 2 {
		t.Errorf("%+v", res)
	}
	c.offer("v3", 3000, old)
	if res := c.run(); res.Outcome != Refused {
		t.Errorf("a phone that left the roster: %+v", res)
	}
}

func resign(by approvaltest.Key, s approval.Signed) approval.Signed {
	return by.SignBytes(s.Kind, s.Body)
}

func TestSetupEndsAnUpgradeThatStoppedHalfWay(t *testing.T) {
	c := newComputer(t)
	c.offer("v2", 2000, c.phone)
	ctx, cancel := context.WithCancel(context.Background())
	up := c.u.Up
	c.u.Up = func(ctx context.Context, h approval.Hash) error { cancel(); return ctx.Err() }
	c.u.Run(ctx)
	c.u.Up = up
	if err := c.u.Settle(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if got := c.read(c.u.Layout.State + "/tokens.json"); got != "tokens" {
		t.Errorf("state %q", got)
	}
	mine := filepath.Join(t.TempDir(), "vakhter")
	os.WriteFile(mine, []byte("v1"), 0o755)
	if err := c.place(context.Background(), mine); err != nil {
		t.Fatal(err)
	}
	c.run()
	c.runs("v1") // the release of the stopped upgrade is not tried again
}

func TestKeepLeavesAHardLinkToAFileOfRoot(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("needs a user that is not root")
	}
	c := newComputer(t)
	if err := os.Link("/etc/hosts", c.state("stolen")); err != nil {
		t.Skip("this computer makes no such link: ", err)
	}
	if err := install.Keep(c, c.u.Layout, c.u.path(oldDir)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(c.u.path(oldDir), "state", "stolen")); err == nil {
		t.Error("the copy has the file of root")
	}
}

func TestLockKeepsTwoRunsApart(t *testing.T) {
	dir := t.TempDir()
	done, err := Lock(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := Lock(ctx, dir); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a second lock: %v", err)
	}
	done()
	if done, err = Lock(context.Background(), dir); err != nil {
		t.Fatal(fmt.Errorf("after the first ended: %w", err))
	}
	done()
}

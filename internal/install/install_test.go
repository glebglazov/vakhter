package install

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
)

// fakeSystem keeps users, owners and the loaded service in memory. It can
// fail at call number failAt, before the call has an effect or after it.
type fakeSystem struct {
	users     map[string]int
	owners    map[string]string
	loaded    map[string]bool // by launchd label
	busy      bool            // a process that is not the daemon holds the proxy port
	calls     []string
	failAt    int
	failPost  bool
	root      string
	noSession bool // the owner has no graphical session
	// lingers is for how many more questions launchd still has a job after
	// bootout: launchctl returns while the program of the job still ends.
	lingers int
	ending  map[string]int // the jobs that end now, and the questions left
	silent  bool           // the owner SSH agent does not answer on its socket
}

var errInjected = errors.New("injected failure")

func newFake(root string) *fakeSystem {
	return &fakeSystem{users: map[string]int{}, loaded: map[string]bool{}, owners: map[string]string{}, ending: map[string]int{}, root: root}
}

// has answers whether launchd has the job. A job that ends counts down.
func (f *fakeSystem) has(key string) bool {
	if f.ending[key] > 0 {
		f.ending[key]--
		return true
	}
	return f.loaded[key]
}

// end is bootout: the job goes at once, or after f.lingers questions.
func (f *fakeSystem) end(key string) error {
	if !f.loaded[key] {
		return errors.New("fake: not loaded")
	}
	delete(f.loaded, key)
	f.ending[key] = f.lingers
	return nil
}

// do logs the call and runs effect, with the failure injected around it.
func (f *fakeSystem) do(name string, effect func() error) error {
	f.calls = append(f.calls, name)
	if f.failAt == len(f.calls) && !f.failPost {
		return errInjected
	}
	if err := effect(); err != nil {
		return err
	}
	if f.failAt == len(f.calls) {
		return errInjected
	}
	return nil
}

func (f *fakeSystem) UserID(name string) (uid int, ok bool, err error) {
	err = f.do("UserID", func() error { uid, ok = f.users[name]; return nil })
	return
}

func (f *fakeSystem) CreateUser(name string, uid, gid int) error {
	return f.do("CreateUser", func() error {
		if _, ok := f.users[name]; ok || uid != gid {
			return errors.New("fake: user exists or gid differs")
		}
		f.users[name] = uid
		return nil
	})
}

func (f *fakeSystem) FreeSystemID() (id int, err error) {
	err = f.do("FreeSystemID", func() error { id = 301; return nil })
	return
}

func (f *fakeSystem) DeleteUser(name string) error {
	return f.do("DeleteUser", func() error { delete(f.users, name); return nil })
}

// Chown keeps the owner under the name that the file gets after its rename.
func (f *fakeSystem) Chown(file *os.File, uid, gid int) error {
	return f.do("Chown", func() error {
		rel, _ := filepath.Rel(f.root, file.Name())
		rel = strings.Replace(strings.TrimSuffix(rel, ".tmp"), ".partial", "", 1)
		f.owners[rel] = fmt.Sprintf("%d:%d", uid, gid)
		return nil
	})
}

func (f *fakeSystem) ServiceLoaded(label string) (loaded bool, err error) {
	err = f.do("ServiceLoaded", func() error { loaded = f.has(label); return nil })
	return
}

func (f *fakeSystem) LoadService(name, file string) error {
	return f.do("LoadService", func() error {
		if f.loaded[name] || f.ending[name] > 0 {
			return errors.New("fake: already loaded")
		}
		if _, err := os.Stat(file); err != nil {
			return err
		}
		f.loaded[name] = true
		return nil
	})
}

func (f *fakeSystem) UnloadService(label string) error {
	return f.do("UnloadService", func() error { return f.end(label) })
}

func (f *fakeSystem) AgentLoaded(uid int, label string) (loaded bool, err error) {
	err = f.do("AgentLoaded", func() error { loaded = f.has(fmt.Sprintf("gui/%d/%s", uid, label)); return nil })
	return
}

func (f *fakeSystem) BootstrapAgent(uid int, plist string) error {
	return f.do("BootstrapAgent", func() error {
		key := fmt.Sprintf("gui/%d/%s", uid, strings.TrimSuffix(filepath.Base(plist), ".plist"))
		if f.loaded[key] || f.ending[key] > 0 {
			return errors.New("fake: already loaded")
		}
		if f.noSession {
			return errors.New("fake: no graphical session")
		}
		f.loaded[key] = true
		return nil
	})
}

func (f *fakeSystem) BootoutAgent(uid int, label string) error {
	return f.do("BootoutAgent", func() error { return f.end(fmt.Sprintf("gui/%d/%s", uid, label)) })
}

func (f *fakeSystem) AgentAnswers(string) bool {
	return !f.silent && f.loaded["gui/501/"+SSHAgentLabel]
}

func (f *fakeSystem) PortBusy(addr string) (busy bool, err error) {
	err = f.do("PortBusy", func() error { busy = f.busy && !f.loaded[Label]; return nil })
	return
}

func (f *fakeSystem) called(names ...string) bool {
	for _, c := range f.calls {
		for _, n := range names {
			if c == n {
				return true
			}
		}
	}
	return false
}

// world is a temp root with an owner's home and a binary to install.
type world struct {
	root, home, binary string
	layout             Layout
}

func newWorld(t *testing.T) *world {
	t.Helper()
	dir := t.TempDir()
	w := &world{root: filepath.Join(dir, "root"), home: filepath.Join(dir, "home")}
	w.layout = DefaultLayoutFor("darwin")
	w.layout.Root = w.root
	w.binary = filepath.Join(dir, "vakhter-build")
	w.put(w.binary, "binary v1", 0o755)
	data := OwnerDataDir(w.home)
	w.put(filepath.Join(data, "policy.d", "tools.yaml"), "tools", 0o644)
	w.put(filepath.Join(data, "policy.d", "sub", "callers.yaml"), "callers", 0o644)
	w.put(filepath.Join(data, "ca.pem"), "CA CERT", 0o644)
	w.put(filepath.Join(data, "ca-key.pem"), "CA KEY", 0o600)
	w.put(filepath.Join(data, "old-ca", "ca.pem"), "OLD CERT", 0o644)
	w.put(filepath.Join(data, "tokens.json"), "TOKENS", 0o600)
	return w
}

func (w *world) put(path, content string, mode os.FileMode) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		panic(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		panic(err)
	}
}

func (w *world) options() Options {
	return Options{Owner: 501, OwnerHome: w.home, SelfBinary: w.binary,
		ApproveName: "mac.tail1234.ts.net", ApproveAddr: "100.64.0.1:8443"}
}

// listing is every path under the root with mode, owner and bytes, plus what
// the fake system holds.
func (w *world) listing(t *testing.T, f *fakeSystem) string {
	t.Helper()
	var lines []string
	err := filepath.WalkDir(w.root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, _ := d.Info()
		rel, _ := filepath.Rel(w.root, path)
		content := ""
		if d.Type().IsRegular() {
			b, _ := os.ReadFile(path)
			content = string(b)
		}
		lines = append(lines, fmt.Sprintf("%s %v owner=%s %q", rel, info.Mode(), f.owners[rel], content))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n") + fmt.Sprintf("\nusers=%v loaded=%v", f.users, f.loaded)
}

func (w *world) read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(w.root, path))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestInstallBuildsTheSystem(t *testing.T) {
	w := newWorld(t)
	f := newFake(w.root)
	rep, err := Install(f, w.layout, w.options())
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range rep.Steps {
		if s.Already {
			t.Errorf("a first run says %q is done already", s.Name)
		}
	}
	if len(rep.Steps) != 8 {
		t.Errorf("steps: %+v", rep.Steps)
	}
	l := w.layout
	if f.users[User] != 301 || !f.loaded[Label] || !f.loaded[CertLabel] {
		t.Errorf("users=%v loaded=%v", f.users, f.loaded)
	}
	for path, want := range map[string]string{
		l.Binary:                             "binary v1",
		filepath.Join(l.State, "owner"):      "501\n",
		filepath.Join(l.State, "ca-key.pem"): "CA KEY",
		filepath.Join(l.State, "policy.d", "sub", "callers.yaml"): "callers",
		filepath.Join(l.State, "old-ca", "ca.pem"):                "OLD CERT",
		filepath.Join(l.Public, "ca.pem"):                         "CA CERT",
	} {
		if got := w.read(t, path); got != want {
			t.Errorf("%s = %q, want %q", path, got, want)
		}
	}
	if _, err := os.Stat(filepath.Join(w.root, l.State, "tokens.json")); err == nil {
		t.Error("tokens.json was copied")
	}
	plist := w.read(t, l.Daemon.File)
	for _, want := range []string{
		"<string>" + l.Binary + "</string>", "<string>--state</string>",
		"<string>" + l.State + "</string>", "<string>" + l.Public + "</string>",
		"<string>/Library/Application Support/vakhter/run/vakhter.sock</string>",
		"<string>--approve-name</string>", "<string>mac.tail1234.ts.net</string>",
		"<string>--approve-addr</string>", "<string>100.64.0.1:8443</string>",
		"<key>UserName</key>\n\t<string>_vakhter</string>", "<key>KeepAlive</key>",
		"<key>RunAtLoad</key>", "<string>" + l.State + "/serve.log</string>",
	} {
		if !strings.Contains(plist, want) {
			t.Errorf("plist lacks %q:\n%s", want, plist)
		}
	}
	certPlist := w.read(t, l.Renewal.File)
	for _, want := range []string{
		"<string>" + CertLabel + "</string>", "<string>" + l.Binary + "</string>",
		"<string>cert</string>", "<string>renew</string>",
		"<key>StartCalendarInterval</key>", "<key>Hour</key>\n\t\t<integer>4</integer>",
	} {
		if !strings.Contains(certPlist, want) {
			t.Errorf("renewal plist lacks %q:\n%s", want, certPlist)
		}
	}
	for _, not := range []string{"UserName", "KeepAlive", "RunAtLoad"} {
		if strings.Contains(certPlist, not) {
			t.Errorf("renewal plist has %s: it runs once a day, as root", not)
		}
	}
	for path, want := range map[string]string{
		l.Binary: "0:0", l.Renewal.File: "0:0", l.State: "301:301", l.Public: "301:301",
		filepath.Join(l.State, "policy.d", "tools.yaml"): "301:301",
		filepath.Join(l.State, "owner"):                  "301:301",
		l.Daemon.File:                                    "0:0",
	} {
		rel := strings.TrimPrefix(path, "/")
		if got := f.owners[rel]; got != want {
			t.Errorf("owner of %s = %q, want %q", path, got, want)
		}
	}
	if st, _ := os.Stat(filepath.Join(w.root, l.State)); st.Mode().Perm() != 0o700 {
		t.Errorf("state mode %v", st.Mode())
	}
}

func TestPlistEscapesValues(t *testing.T) {
	l := DefaultLayoutFor("darwin")
	got, err := renderPlist(l, Options{ApproveName: `a<b>&"c`})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "a&lt;b&gt;&amp;&#34;c") {
		t.Errorf("not escaped:\n%s", got)
	}
}

func TestSecondInstallChangesNothing(t *testing.T) {
	w := newWorld(t)
	f := newFake(w.root)
	if _, err := Install(f, w.layout, w.options()); err != nil {
		t.Fatal(err)
	}
	before := w.listing(t, f)
	f.calls = nil
	if _, err := Install(f, w.layout, w.options()); err != nil {
		t.Fatal(err)
	}
	if after := w.listing(t, f); after != before {
		t.Errorf("tree changed:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	if f.called("CreateUser", "FreeSystemID", "LoadService", "UnloadService", "DeleteUser") {
		t.Errorf("second run made changes: %v", f.calls)
	}
}

func TestLaterInstallDoesNotCopyAgain(t *testing.T) {
	w := newWorld(t)
	f := newFake(w.root)
	if _, err := Install(f, w.layout, w.options()); err != nil {
		t.Fatal(err)
	}
	data := OwnerDataDir(w.home)
	w.put(filepath.Join(data, "policy.d", "tools.yaml"), "changed in home", 0o644)
	w.put(filepath.Join(data, "ca-key.pem"), "NEW KEY", 0o600)
	if _, err := Install(f, w.layout, w.options()); err != nil {
		t.Fatal(err)
	}
	if got := w.read(t, filepath.Join(w.layout.State, "policy.d", "tools.yaml")); got != "tools" {
		t.Errorf("policy.d copied again: %q", got)
	}
	if got := w.read(t, filepath.Join(w.layout.State, "ca-key.pem")); got != "CA KEY" {
		t.Errorf("ca-key.pem copied again: %q", got)
	}
}

func TestChangedBinaryIsReplacedAndDaemonRestarted(t *testing.T) {
	w := newWorld(t)
	f := newFake(w.root)
	if _, err := Install(f, w.layout, w.options()); err != nil {
		t.Fatal(err)
	}
	w.put(w.binary, "binary v2", 0o755)
	f.calls = nil
	if _, err := Install(f, w.layout, w.options()); err != nil {
		t.Fatal(err)
	}
	if got := w.read(t, w.layout.Binary); got != "binary v2" {
		t.Errorf("binary = %q", got)
	}
	if !f.called("UnloadService") || !f.called("LoadService") || !f.loaded[Label] {
		t.Errorf("daemon not restarted: %v", f.calls)
	}
	if f.called("CreateUser") {
		t.Error("user made again")
	}
}

// A run that fails at any call, then runs again, ends as a clean run does.
func TestFailureAtEveryCallThenRerunEndsLikeCleanRun(t *testing.T) {
	clean := newWorld(t)
	cf := newFake(clean.root)
	if _, err := Install(cf, clean.layout, clean.options()); err != nil {
		t.Fatal(err)
	}
	want := normalize(clean.listing(t, cf), clean.root)
	total := len(cf.calls)

	for _, post := range []bool{false, true} {
		for k := 1; k <= total; k++ {
			w := newWorld(t)
			f := newFake(w.root)
			f.failAt, f.failPost = k, post
			if _, err := Install(f, w.layout, w.options()); !errors.Is(err, errInjected) {
				t.Fatalf("k=%d post=%v: err = %v, want the injected failure", k, post, err)
			}
			f.failAt = 0
			if _, err := Install(f, w.layout, w.options()); err != nil {
				t.Fatalf("k=%d post=%v: rerun: %v", k, post, err)
			}
			if got := normalize(w.listing(t, f), w.root); got != want {
				t.Fatalf("k=%d post=%v: end state differs:\n%s\nwant:\n%s", k, post, got, want)
			}
		}
	}
}

func normalize(s, root string) string { return strings.ReplaceAll(s, root, "ROOT") }

// A failure in the middle of a changed-binary run must still end with the new
// binary loaded.
func TestFailureDuringBinaryReplaceThenRerun(t *testing.T) {
	probe := newWorld(t)
	pf := newFake(probe.root)
	Install(pf, probe.layout, probe.options())
	probe.put(probe.binary, "binary v2", 0o755)
	pf.calls = nil
	Install(pf, probe.layout, probe.options())
	total := len(pf.calls)

	for k := 1; k <= total; k++ {
		w := newWorld(t)
		f := newFake(w.root)
		Install(f, w.layout, w.options())
		w.put(w.binary, "binary v2", 0o755)
		f.calls, f.failAt = nil, k
		Install(f, w.layout, w.options())
		f.failAt = 0
		if _, err := Install(f, w.layout, w.options()); err != nil {
			t.Fatalf("k=%d: %v", k, err)
		}
		if got := w.read(t, w.layout.Binary); got != "binary v2" || !f.loaded[Label] {
			t.Fatalf("k=%d: binary=%q loaded=%v", k, got, f.loaded)
		}
	}
}

func TestUninstallKeepsStateWithoutPurge(t *testing.T) {
	w := newWorld(t)
	f := newFake(w.root)
	if _, err := Install(f, w.layout, w.options()); err != nil {
		t.Fatal(err)
	}
	if err := Uninstall(f, f, w.layout, false); err != nil {
		t.Fatal(err)
	}
	l := w.layout
	if len(f.users) != 0 || len(f.loaded) != 0 {
		t.Errorf("users=%v loaded=%v", f.users, f.loaded)
	}
	for _, gone := range []string{l.Daemon.File, l.Renewal.File, l.Binary, l.SocketDir} {
		if _, err := os.Stat(filepath.Join(w.root, gone)); err == nil {
			t.Errorf("%s still there", gone)
		}
	}
	if got := w.read(t, filepath.Join(l.State, "ca-key.pem")); got != "CA KEY" {
		t.Errorf("state lost: %q", got)
	}

	// Install after an uninstall that kept state takes the state back
	// for the new user and does not copy from home again.
	f.owners = map[string]string{}
	if _, err := Install(f, w.layout, w.options()); err != nil {
		t.Fatal(err)
	}
	if got := f.owners[strings.TrimPrefix(filepath.Join(l.State, "ca-key.pem"), "/")]; got != "301:301" {
		t.Errorf("kept state not chowned: %q", got)
	}
}

func TestUninstallWithPurgeRemovesState(t *testing.T) {
	w := newWorld(t)
	f := newFake(w.root)
	if _, err := Install(f, w.layout, w.options()); err != nil {
		t.Fatal(err)
	}
	if err := Uninstall(f, f, w.layout, true); err != nil {
		t.Fatal(err)
	}
	for _, gone := range []string{w.layout.State, w.layout.Public, filepath.Dir(w.layout.State)} {
		if _, err := os.Stat(filepath.Join(w.root, gone)); err == nil {
			t.Errorf("%s still there", gone)
		}
	}
}

func TestUninstallFailureThenRerunEndsLikeCleanRun(t *testing.T) {
	setup := func() (*world, *fakeSystem) {
		w := newWorld(t)
		f := newFake(w.root)
		if _, err := Install(f, w.layout, w.options()); err != nil {
			t.Fatal(err)
		}
		f.calls = nil
		return w, f
	}
	cw, cf := setup()
	if err := Uninstall(cf, cf, cw.layout, true); err != nil {
		t.Fatal(err)
	}
	want := normalize(cw.listing(t, cf), cw.root)
	for _, post := range []bool{false, true} {
		for k := 1; k <= len(cf.calls); k++ {
			w, f := setup()
			f.failAt, f.failPost = k, post
			if err := Uninstall(f, f, w.layout, true); !errors.Is(err, errInjected) {
				t.Fatalf("k=%d: err = %v", k, err)
			}
			f.failAt = 0
			if err := Uninstall(f, f, w.layout, true); err != nil {
				t.Fatal(err)
			}
			if got := normalize(w.listing(t, f), w.root); got != want {
				t.Fatalf("k=%d post=%v: differs:\n%s\nwant:\n%s", k, post, got, want)
			}
		}
	}
}

func TestInstallNeedsOwnerAndBinary(t *testing.T) {
	w := newWorld(t)
	f := newFake(w.root)
	o := w.options()
	o.Owner = 0
	if _, err := Install(f, w.layout, o); err == nil {
		t.Error("owner 0 accepted")
	}
	o = w.options()
	o.SelfBinary = filepath.Join(w.home, "missing")
	if _, err := Install(f, w.layout, o); err == nil {
		t.Error("missing binary accepted")
	}
}

func TestInstallSaysTheOldServeHoldsThePortOnlyWhenItDoes(t *testing.T) {
	w := newWorld(t)
	f := newFake(w.root)
	f.busy = true
	rep, err := Install(f, w.layout, w.options())
	if err != nil || !rep.OldServe {
		t.Fatalf("an old serve holds the port: %v %+v", err, rep)
	}
	rep, err = Install(f, w.layout, w.options())
	if err != nil || rep.OldServe {
		t.Fatalf("the daemon holds the port: %v %+v", err, rep)
	}

	w = newWorld(t)
	rep, err = Install(newFake(w.root), w.layout, w.options())
	if err != nil || rep.OldServe {
		t.Fatalf("no process holds the port: %v %+v", err, rep)
	}
}

// A rerun says every step is done already, and a half-done Mac gets only the
// missing steps done.
func TestARerunReportsEveryStepDoneAndARepairDoesOnlyWhatIsMissing(t *testing.T) {
	w := newWorld(t)
	f := newFake(w.root)
	if _, err := Install(f, w.layout, w.options()); err != nil {
		t.Fatal(err)
	}
	rep, err := Install(f, w.layout, w.options())
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range rep.Steps {
		if !s.Already {
			t.Errorf("a rerun does %q again", s.Name)
		}
	}

	os.Remove(filepath.Join(w.root, w.layout.Renewal.File))
	delete(f.loaded, CertLabel)
	rep, err = Install(f, w.layout, w.options())
	if err != nil {
		t.Fatal(err)
	}
	var did []string
	for _, s := range rep.Steps {
		if !s.Already {
			did = append(did, s.Name)
		}
	}
	if len(did) != 1 || did[0] != "certificate renewal LaunchDaemon" {
		t.Errorf("a repair did %q", did)
	}
}

func TestThePasskeyAddressGoesIntoTheDaemonDefinitionAndAnInstallReadsItBack(t *testing.T) {
	for _, w := range map[string]*world{"launchd": newWorld(t), "systemd": newLinuxWorld(t)} {
		f := newFake(w.root)
		if got, err := InstalledRPID(w.layout); err != nil || got != "" {
			t.Fatalf("%v: nothing installed: %q %v", w.layout.Manager, got, err)
		}
		if _, err := Install(f, w.layout, w.options()); err != nil {
			t.Fatal(err)
		}
		if got, err := InstalledRPID(w.layout); err != nil || got != "" {
			t.Fatalf("%v: no flag: %q %v", w.layout.Manager, got, err)
		}
		o := w.options()
		o.ApproveRPID = "tail1234.ts.net"
		if _, err := Install(f, w.layout, o); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(w.read(t, w.layout.Daemon.File), "--approve-rp-id") {
			t.Fatalf("%v: the definition has no --approve-rp-id", w.layout.Manager)
		}
		if got, err := InstalledRPID(w.layout); err != nil || got != "tail1234.ts.net" {
			t.Fatalf("%v: %q %v", w.layout.Manager, got, err)
		}
	}
}

func TestTheWordsOfAUnitLineAreReadBackAsTheyWereGiven(t *testing.T) {
	args := []string{"/bin/vakhter", "serve", `a b"c%d$e\f`, "line\nbreak", ""}
	unit, err := renderDaemonUnit(DefaultLayoutFor("linux"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	unit = []byte(strings.Replace(string(unit), "ExecStart=", "ExecStart="+unitLine(args)+"\nOld=", 1))
	got, err := unitExecStart(unit)
	if err != nil || !slices.Equal(got, args) {
		t.Fatalf("%q %v", got, err)
	}
}

func TestTheCommandIsALinkToTheInstalledProgram(t *testing.T) {
	w := newWorld(t)
	f := newFake(w.root)
	command, binary := filepath.Join(w.root, w.layout.Command), filepath.Join(w.root, w.layout.Binary)
	w.put(command, "an old copy", 0o755) // from make install
	for range 2 {
		if _, err := Install(f, w.layout, w.options()); err != nil {
			t.Fatal(err)
		}
		if to, err := os.Readlink(command); err != nil || to != binary {
			t.Fatalf("%q %v", to, err)
		}
	}
	// setup, run again through the link, installs the same program.
	o := w.options()
	o.SelfBinary = command
	if rep, err := Install(f, w.layout, o); err != nil || rep.BinaryChanged || w.read(t, w.layout.Binary) != "binary v1" {
		t.Fatalf("%+v %v", rep, err)
	}
	if err := Uninstall(f, f, w.layout, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(command); err == nil {
		t.Error("uninstall leaves a link to nothing")
	}
}

func TestUninstallKeepsACommandThatIsNotItsLink(t *testing.T) {
	w := newWorld(t)
	f := newFake(w.root)
	if _, err := Install(f, w.layout, w.options()); err != nil {
		t.Fatal(err)
	}
	command := filepath.Join(w.root, w.layout.Command)
	os.Remove(command)
	w.put(command, "a build of the owner", 0o755)
	if err := Uninstall(f, f, w.layout, true); err != nil {
		t.Fatal(err)
	}
	if got := w.read(t, w.layout.Command); got != "a build of the owner" {
		t.Errorf("%q", got)
	}
}

func (*fakeSystem) Sync(*os.File) error { return nil }

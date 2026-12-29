// Package upgrade is the upgrader: the root job on each computer that installs
// the newest signed release. The program that ran before watches the new one, and
// puts the old program and the old state back when the new one does not answer.
// It opens no network address.
package upgrade

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/install"
	"github.com/glebglazov/vakhter/internal/release"
)

// Upgrader installs the newest signed release. The functions are what it needs
// from the command line, so this package does not know the control socket.
type Upgrader struct {
	Sys    install.System
	Layout install.Layout
	Dir    string         // only root may change it
	Target release.Target // of this computer
	// Place runs PROGRAM upgrader place: a program installs itself, because
	// only it knows its own service files.
	Place func(ctx context.Context, program string) error
	// Up waits until a gateway with this program file answers.
	Up        func(ctx context.Context, program approval.Hash) error
	HasMacApp bool // this computer has the Mac app, so a release brings its new one
	// Finish runs PROGRAM upgrader finish, for the parts outside the gateway.
	Finish func(ctx context.Context, program string) error
	// Take gets the loaded secrets from the gateway, which are only in its
	// memory, and giveBack gives them to the gateway that runs then.
	Take func(ctx context.Context) (giveBack func())
}

func (u Upgrader) newProgram() string { return u.path(filepath.Join(newDir, "vakhter")) }

// Run ends an install that stopped half way, and then installs the release that
// waits, if there is one. changed says whether the result is new.
func (u Upgrader) Run(ctx context.Context) (res Result, changed bool, err error) {
	before, err := ReadResult(u.Dir)
	if err != nil || before == nil {
		before = &Result{} // it is only for people to read, so it starts again
	}
	res = *before
	err = u.run(ctx, &res)
	if res != *before {
		changed = true
		err = errors.Join(err, u.write(resultFile, res))
	}
	return res, changed, err
}

func (u Upgrader) run(ctx context.Context, res *Result) error {
	var j journal
	open, err := read(u.path(journalFile), &j)
	if err != nil {
		return err
	}
	if open {
		if err := u.resume(ctx, &j); err != nil {
			return err
		}
		if j.Phase != keeping {
			if err := u.tell(res, j); err != nil {
				return err
			}
		}
	}
	s, ok, err := ReadSettings(u.Dir)
	if err == nil && !ok {
		err = errors.New("the upgrader has no settings: run sudo vakhter setup")
	}
	if err != nil {
		return err
	}
	on, err := u.followRoster()
	res.Roster = on.Version
	if err != nil {
		return err
	}
	w, number, err := u.next(on, s)
	if err != nil {
		if number == 0 {
			return err
		}
		*res = Result{Release: number, Outcome: Refused, Reason: short(err), Roster: on.Version}
		return nil
	}
	if w == nil {
		return nil
	}
	f, ok := w.content.Files[u.Target]
	if !ok {
		*res = Result{Release: number, Commit: w.content.Commit, Outcome: Refused, Reason: "it has no program for " + string(u.Target), Roster: on.Version}
		return nil
	}
	if ready, err := u.copy(number, f, u.newProgram()); err != nil || !ready {
		return err
	}
	if err := u.remove(MacAppFile); err != nil { // of a release that never came whole
		return err
	}
	if app, ok := w.content.Files[release.MacApp]; ok && u.HasMacApp {
		if ready, err := u.copy(number, app, u.path(MacAppFile)); err != nil || !ready {
			return err
		}
	}
	j = journal{Phase: keeping, Number: number, Commit: w.content.Commit, Releases: w.chain.Signed()}
	if err := u.install(ctx, &j); err != nil {
		return err
	}
	return u.tell(res, j)
}

// copy takes a file of the release from the gateway into the folder of root, and
// checks it there. ready is false while the file still comes.
func (u Upgrader) copy(number uint64, f release.File, to string) (ready bool, err error) {
	have, err := install.CopyProgram(u.Sys, u.Layout, "release/files/"+f.Hash.String(), to, f.Size)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	case err != nil:
		return false, err
	case have != f.Hash:
		return false, fmt.Errorf("a file that the gateway has for release %d is not the one that was signed", number)
	}
	return true, nil
}

// tell writes how an install ended, and only then forgets the install: after a
// power loss between the two, the next run tells it again.
func (u Upgrader) tell(res *Result, j journal) error {
	res.Release, res.Commit, res.Reason, res.Outcome = j.Number, j.Commit, j.Reason, Installed
	if j.Phase == wentBack {
		res.Outcome = WentBack
	}
	if err := u.write(resultFile, *res); err != nil {
		return err
	}
	return u.forget()
}

func (u Upgrader) forget() error {
	return errors.Join(u.remove(journalFile), os.RemoveAll(u.path(oldDir)), os.RemoveAll(u.path(newDir)))
}

func (u Upgrader) enter(j *journal, p phase) error {
	j.Phase = p
	return u.write(journalFile, *j)
}

// install does a new release. An error that comes back leaves the journal, so
// the next run goes on from there.
func (u Upgrader) install(ctx context.Context, j *journal) error {
	same, err := sameFile(u.newProgram(), u.Layout.At(u.Layout.Binary))
	if err != nil {
		return err
	}
	if same { // setup brought it already
		if err := u.enter(j, stays); err != nil {
			return err
		}
		return u.end(ctx, j)
	}
	if err := u.enter(j, keeping); err != nil {
		return err
	}
	giveBack := u.Take(ctx)
	defer func() { giveBack() }()
	err = install.StopDaemon(u.Sys, u.Layout)
	if err == nil {
		err = install.Keep(u.Sys, u.Layout, u.path(oldDir))
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil { // such as a full disk: the gateway must not stop every 10 minutes
		j.Reason = short(err)
		if err := errors.Join(install.StartDaemon(u.Sys, u.Layout), os.RemoveAll(u.path(oldDir))); err != nil {
			return err
		}
		if err := u.enter(j, wentBack); err != nil {
			return err
		}
		return u.end(ctx, j)
	}
	if err := u.enter(j, installing); err != nil {
		return err
	}
	return u.try(ctx, j)
}

// resume goes on after a stop half way. A release that only stopped at keeping
// is then tried again.
func (u Upgrader) resume(ctx context.Context, j *journal) error {
	switch j.Phase {
	case keeping:
		if err := install.StartDaemon(u.Sys, u.Layout); err != nil {
			return err
		}
		return u.forget() // a copy that stopped half way may fill the disk
	case installing:
		return u.try(ctx, j)
	case goingBack:
		return u.goBack(ctx, j)
	case stays, wentBack:
		if err := install.StartDaemon(u.Sys, u.Layout); err != nil {
			return err
		}
		return u.end(ctx, j)
	}
	return fmt.Errorf("%s: unknown phase %q", u.path(journalFile), j.Phase)
}

// try starts the new program. After a stop half way it does that again, for the
// files of the service may be half old and half new.
func (u Upgrader) try(ctx context.Context, j *journal) error {
	want, err := hashOf(u.newProgram())
	if err == nil {
		err = u.Place(ctx, u.newProgram())
	}
	if err == nil {
		err = u.Up(ctx, want)
	}
	if ctx.Err() != nil { // the computer goes off: that says nothing about the release
		return ctx.Err()
	}
	if err != nil {
		j.Reason = short(err)
		if err := u.enter(j, goingBack); err != nil {
			return err
		}
		return u.goBack(ctx, j)
	}
	if err := u.enter(j, stays); err != nil {
		return err
	}
	return u.end(ctx, j)
}

func (u Upgrader) goBack(ctx context.Context, j *journal) error {
	if err := u.stateBack(); err != nil {
		return err
	}
	if err := u.Place(ctx, install.KeptProgram(u.path(oldDir))); err != nil {
		return fmt.Errorf("start the old program again: %w", err)
	}
	if err := u.enter(j, wentBack); err != nil {
		return err
	}
	return u.end(ctx, j)
}

func (u Upgrader) stateBack() error {
	if err := install.StopDaemon(u.Sys, u.Layout); err != nil {
		return err
	}
	return install.PutBack(u.Sys, u.Layout, u.path(oldDir))
}

// end keeps what this computer has now. The chain gets the release in each
// case, so one that did not start is never tried again.
func (u Upgrader) end(ctx context.Context, j *journal) error {
	if j.Phase == stays {
		if err := u.Finish(ctx, u.newProgram()); err != nil {
			j.Reason = short(err)
		}
		if err := u.keepProgram(u.newProgram()); err != nil {
			return err
		}
		s, _, err := ReadSettings(u.Dir)
		if err != nil {
			return err
		}
		s.Built = time.Time{}
		if err := u.write(settingsFile, s); err != nil {
			return err
		}
	}
	return u.write(chainFile, release.Bundle{Releases: j.Releases})
}

// keepProgram makes a program that works the one that the upgrader runs.
func (u Upgrader) keepProgram(program string) error {
	data, err := os.ReadFile(program)
	if err != nil {
		return err
	}
	return install.WriteRootFile(u.Sys, u.Layout.At(u.Layout.UpgraderProgram()), data, 0o755)
}

// Settle ends an install that stopped half way, before a person changes the
// gateway by hand. A release on trial is not tried again: its old program and
// state come back. replaced: the caller installs a whole program after this, so
// it is enough that the state is back when the old program does not start.
func (u Upgrader) Settle(ctx context.Context, replaced bool) error {
	var j journal
	open, err := read(u.path(journalFile), &j)
	if err != nil || !open {
		return err
	}
	if j.Phase == installing {
		j.Reason = "setup or a repair came before its trial ended"
		if err := u.enter(&j, goingBack); err != nil {
			return err
		}
	}
	err = u.resume(ctx, &j)
	if err != nil && replaced && j.Phase == goingBack && ctx.Err() == nil {
		err = u.stateBack()
		if err == nil {
			j.Phase = wentBack
			err = u.end(ctx, &j)
		}
	}
	if err != nil || j.Phase == keeping {
		return err
	}
	res, err := ReadResult(u.Dir)
	if err != nil || res == nil {
		res = &Result{}
	}
	return u.tell(res, j)
}

// Bringing says that a person installs a program from a commit of this time now.
// It comes before the install, which can stop half way: an older release must not
// replace the program then.
func (u Upgrader) Bringing(built time.Time) error {
	s, ok, err := ReadSettings(u.Dir)
	if err != nil || !ok {
		return err
	}
	s.Built = built
	return u.write(settingsFile, s)
}

// Setup gives the upgrader what a person installed by hand: the program and the
// settings.
func (u Upgrader) Setup(s Settings, program []byte) (already bool, err error) {
	s.Install.SelfBinary = ""
	if err := u.write(settingsFile, s); err != nil { // the job reads it at its start
		return false, err
	}
	return install.InstallUpgrader(u.Sys, u.Layout, program)
}

func hashOf(path string) (h approval.Hash, err error) {
	sum, err := install.FileSHA256(path)
	if err == nil {
		err = h.UnmarshalText([]byte(sum))
	}
	return h, err
}

func sameFile(a, b string) (bool, error) {
	x, err := hashOf(a)
	if err != nil {
		return false, err
	}
	y, err := hashOf(b)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return x == y, err
}

// short is a reason that fits on a line of a small screen.
func short(err error) string {
	s := strings.Join(strings.Fields(err.Error()), " ")
	if len(s) > 400 {
		s = strings.ToValidUTF8(s[:400], "") + "…"
	}
	return s
}

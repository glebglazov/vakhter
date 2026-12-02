package main

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/glebglazov/vakhter/internal/audit"
	"github.com/glebglazov/vakhter/internal/gatewayca"
	"github.com/glebglazov/vakhter/internal/policy"
	"github.com/glebglazov/vakhter/internal/proxy"
	"github.com/glebglazov/vakhter/internal/secrets"
)

// reloadEvery is how often serve looks for a change in policy.d.
var reloadEvery = 2 * time.Second

// reloader lets a change to policy.d, or a CA from vakhter ca renew, take
// effect with no restart. It swaps the gateway to the new policy only when the
// whole policy is valid, the CA covers it and each new reference loads; else
// the old policy stays.
type reloader struct {
	home    string
	gw      *proxy.Gateway
	resolve secrets.Resolver
	audit   *audit.Log
	out     io.Writer
	stamp   string // of policy.d and ca.pem when they were last read
	every   time.Duration
}

func (r *reloader) run(ctx context.Context) {
	t := time.NewTicker(r.every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			r.check(ctx)
		}
	}
}

func (r *reloader) check(ctx context.Context) {
	stamp := homeStamp(r.home)
	if stamp == r.stamp {
		return
	}
	// A file that an editor is still writing fails to load; its next write
	// changes the stamp again, and that read gets the whole file.
	r.stamp = stamp
	start := time.Now()
	changes, err := r.reload(ctx)
	if err != nil {
		fmt.Fprintf(r.out, "policy reload failed, the old policy stays: %v\n", err)
		r.audit.Write(audit.Entry{Time: start, Outcome: audit.Error, Reason: "policy reload failed"})
		return
	}
	fmt.Fprintf(r.out, "policy reloaded: %s\n", describeChanges(changes))
	r.audit.Write(audit.Entry{Time: start, Outcome: audit.Reloaded, Changes: changes, Duration: time.Since(start)})
}

// reload reads only the references that are new or changed, and keeps each
// secret that the old vault already holds, so a change asks for no Touch ID
// for secrets that are already loaded.
func (r *reloader) reload(ctx context.Context) ([]string, error) {
	pol, err := loadPolicy(r.home)
	if err != nil {
		return nil, err
	}
	old := r.gw.State()
	ca, err := gatewayca.Open(r.home, r.home)
	if err != nil {
		return nil, err
	}
	if ca.SHA1() == old.CA.SHA1() {
		ca = old.CA // keeps its cache of leaves
	}
	if err := ca.Covers(pol.Hosts()); err != nil {
		return nil, err
	}
	oldRefs := old.Policy.GrantedLocations()
	vault := secrets.Vault{}
	fresh := map[secrets.ID]secrets.Location{}
	for id, ref := range pol.GrantedLocations() {
		if was, ok := oldRefs[id]; ok && was == ref {
			vault[id] = old.Vault[id]
		} else {
			fresh[id] = ref
		}
	}
	loaded, err := secrets.Load(ctx, fresh, r.resolve)
	if err != nil {
		return nil, err
	}
	maps.Copy(vault, loaded)
	r.gw.Use(proxy.State{Policy: pol, Vault: vault, CA: ca})
	changes := grantChanges(old.Policy, pol)
	if ca != old.CA {
		changes = append(changes, "new gateway CA "+ca.SHA1())
	}
	return changes, nil
}

// homeStamp changes when a policy file is added, removed or written, or when
// ca.pem changes. An error goes into the stamp, so a reload runs and reports it.
func homeStamp(home string) string {
	var b strings.Builder
	if fi, err := os.Stat(filepath.Join(home, "ca.pem")); err == nil {
		fmt.Fprintf(&b, "ca.pem %d %d\n", fi.Size(), fi.ModTime().UnixNano())
	}
	err := filepath.WalkDir(filepath.Join(home, "policy.d"), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".yaml") {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		fmt.Fprintf(&b, "%s %d %d\n", path, fi.Size(), fi.ModTime().UnixNano())
		return nil
	})
	if err != nil {
		fmt.Fprintf(&b, "error: %v\n", err)
	}
	return b.String()
}

// grantChanges lists what a reload changed: "+gleb newrelic/nonprod" for a new
// grant, "-gleb newrelic/nonprod" for a removed one, a line for a granted
// secret whose reference or source changed, and one for a source whose
// account changed. References are pointers, not secrets.
func grantChanges(old, new policy.Policy) []string {
	before, after := grantSet(old), grantSet(new)
	var out []string
	for g := range after {
		if !before[g] {
			out = append(out, "+"+g)
		}
	}
	for g := range before {
		if !after[g] {
			out = append(out, "-"+g)
		}
	}
	oldRefs := old.GrantedLocations()
	for id, ref := range new.GrantedLocations() {
		// A changed account is one line for its source, below.
		if was, ok := oldRefs[id]; ok && (was.Reference != ref.Reference || was.Source.Name != ref.Source.Name) {
			out = append(out, fmt.Sprintf("%s now reads %s", id, ref))
		}
	}
	for _, src := range new.Sources {
		for _, was := range old.Sources {
			if was.Name == src.Name && was.Account != src.Account {
				out = append(out, fmt.Sprintf("source %s now reads 1password account %s", src.Name, src.Account))
			}
		}
	}
	sort.Strings(out)
	return out
}

func grantSet(p policy.Policy) map[string]bool {
	set := map[string]bool{}
	for _, c := range p.Callers {
		for tool, names := range c.Grants {
			for _, name := range names {
				set[fmt.Sprintf("%s %s/%s", c.Name, tool, name)] = true
			}
		}
	}
	return set
}

func describeChanges(changes []string) string {
	if len(changes) == 0 {
		return "no grant changed"
	}
	return strings.Join(changes, ", ")
}

package main

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"maps"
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

// reloader lets a change to policy.d take effect with no restart. It swaps the
// gateway to the new policy only when the whole policy is valid and each new
// reference loads; else the old policy stays.
type reloader struct {
	home    string
	gw      *proxy.Gateway
	ca      *gatewayca.CA
	resolve secrets.Resolver
	audit   *audit.Log
	out     io.Writer
	stamp   string // of policy.d when it was last read
}

func (r *reloader) run(ctx context.Context) {
	t := time.NewTicker(reloadEvery)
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
	stamp := policyStamp(filepath.Join(r.home, "policy.d"))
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
	if err := r.ca.Covers(pol.Hosts()); err != nil {
		return nil, err
	}
	old := r.gw.State()
	oldRefs := old.Policy.GrantedReferences()
	vault := secrets.Vault{}
	fresh := map[secrets.ID]secrets.Reference{}
	for id, ref := range pol.GrantedReferences() {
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
	r.gw.Use(proxy.State{Policy: pol, Vault: vault})
	return grantChanges(old.Policy, pol), nil
}

// policyStamp changes when a policy file is added, removed or written. An
// error goes into the stamp, so a reload runs and reports it.
func policyStamp(dir string) string {
	var b strings.Builder
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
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
// grant, "-gleb newrelic/nonprod" for a removed one, and a line for a granted
// secret whose reference changed. References are pointers, not secrets.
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
	oldRefs := old.GrantedReferences()
	for id, ref := range new.GrantedReferences() {
		if was, ok := oldRefs[id]; ok && was != ref {
			out = append(out, fmt.Sprintf("%s now reads %s", id, ref))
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

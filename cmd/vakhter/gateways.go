package main

import (
	"fmt"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/glebglazov/vakhter/internal/control"
)

// printGateways shows each gateway of the roster and what it missed.
func (c *cli) printGateways(states []control.GatewayState) {
	fmt.Fprintln(c.out, "gateways:")
	w := tabwriter.NewWriter(c.out, 0, 0, 2, ' ', 0)
	for i, line := range compareGateways(states, control.ThisProgram(), time.Now()) {
		fmt.Fprintf(w, "  %s\t%s\n", states[i].Name, line.text)
	}
	w.Flush()
}

// gatewayLine is what the owner reads about one gateway. fine: all there is up
// to date, and nothing waits.
type gatewayLine struct {
	text string
	fine bool
}

// compareGateways tells for each gateway if it is up to date, or what is old
// and what waits for the owner there.
// The newest program is that of the latest commit, among the gateways and the
// command that the owner runs now. Nobody asks the internet for a newer one.
func compareGateways(states []control.GatewayState, cli control.Program, now time.Time) []gatewayLine {
	newest := cli
	var top control.GatewayState
	for _, g := range states {
		if p := g.Program; !p.Modified && (newest.Modified || p.Time.After(newest.Time)) {
			newest = p
		}
		top.Release = max(top.Release, g.Release)
		top.Policy, top.Roster = max(top.Policy, g.Policy), max(top.Roster, g.Roster)
	}
	// Gateways with one version and other content are split: no version is the
	// newer one, so each of them gets the line.
	split := func(of func(control.GatewayState) (uint64, string), version uint64) bool {
		var seen []string
		for _, g := range states {
			if v, hash := of(g); g.Error == "" && v == version && hash != "" {
				seen = append(seen, hash)
			}
		}
		slices.Sort(seen)
		return len(slices.Compact(seen)) > 1
	}
	policySplit := split(func(g control.GatewayState) (uint64, string) { return g.Policy, g.PolicyFiles }, top.Policy)
	rosterSplit := split(func(g control.GatewayState) (uint64, string) { return g.Roster, g.RosterHash }, top.Roster)

	out := make([]gatewayLine, len(states))
	for i, g := range states {
		if g.Error != "" {
			out[i].text = "unknown: " + g.Error
			if g.Unpaired {
				out[i].text = g.Error
			}
			if g.Old {
				out[i].text = "old program: " + g.Error
			}
			continue
		}
		// good is what is fine, so that one problem does not hide it.
		var news, good []string
		switch p := g.Program; {
		case p.Commit == "":
			news = append(news, "a program with no commit in it, so nobody can tell its age: build it in the main checkout of the repository")
		case p.Modified:
			news = append(news, "a program with changes that are in no commit ("+programLine(p)+")")
		case p.Commit != newest.Commit && p.Time.Before(newest.Time):
			news = append(news, "old program ("+programLine(p)+", the newest is "+programLine(newest)+")")
		case p.Commit != newest.Commit && newest.Commit != "" && !newest.Modified:
			news = append(news, "another program ("+programLine(p)+")")
		default:
			good = append(good, programLine(p))
		}
		switch {
		case g.Policy < top.Policy:
			news = append(news, fmt.Sprintf("old policy (version %d, the newest is %d)", g.Policy, top.Policy))
		case policySplit:
			news = append(news, fmt.Sprintf("another policy with the same version %d as a different gateway: repair it in the vakhter app", g.Policy))
		case !g.PolicyLocal:
			good = append(good, fmt.Sprintf("policy version %d", g.Policy))
		}
		if g.PolicyLocal {
			news = append(news, fmt.Sprintf("policy changes that run only there, on top of version %d", g.Policy))
		}
		switch {
		case g.Roster < top.Roster:
			news = append(news, fmt.Sprintf("old roster (version %d, the newest is %d)", g.Roster, top.Roster))
		case rosterSplit:
			news = append(news, fmt.Sprintf("another roster with the same version %d as a different gateway: repair it in the vakhter app", g.Roster))
		}
		if g.CAWaits != nil && *g.CAWaits {
			news = append(news, "a new gateway CA waits, and calls to its new hosts fail: run vakhter ca trust there")
		}
		if g.RootsWait {
			news = append(news, "the root of an iPhone or iPad waits: run vakhter ca trust there")
		}
		if g.CALacks {
			news = append(news, "calls to new hosts fail until an iPhone or iPad signs its CA: open the vakhter app")
		}
		switch n := g.NotLoaded; {
		case n == 1:
			news = append(news, "1 secret is not loaded: run vakhter doctor there")
		case n > 1:
			news = append(news, fmt.Sprintf("%d secrets are not loaded: run vakhter doctor there", n))
		}
		if g.SecretsSame != nil && !*g.SecretsSame {
			// A load on the receiver can have the newer value, so the source
			// reads its own again before it sends them.
			on := g.SecretsFrom
			if slices.ContainsFunc(states, func(o control.GatewayState) bool {
				return o.Name == g.SecretsFrom && o.SecretsFrom == g.Name && o.SecretsSame != nil && !*o.SecretsSame
			}) {
				// Two lead gateways compare with each other. Each line must not send
				// the owner to the other one.
				on = "one of the two"
			}
			news = append(news, fmt.Sprintf("secrets differ from %s: run vakhter secrets load --refresh and vakhter secrets sync on %s", g.SecretsFrom, on))
		}
		if g.CompareWarnings > 0 {
			news = append(news, "somebody may guess secrets there: run vakhter status there")
		}
		if g.StagedBroken {
			news = append(news, "a policy change was staged there, and vakhter cannot read it: run vakhter policy stage there")
		}
		if g.PolicyWaits {
			news = append(news, "a policy change waits for approval: run vakhter policy approve there")
		}
		switch n := g.Requests; {
		case n == 1:
			news = append(news, "1 request waits for your approval: open the vakhter app")
		case n > 1:
			news = append(news, fmt.Sprintf("%d requests wait for your approval: open the vakhter app", n))
		}
		if left := g.PageCertEnds.Sub(now); !g.PageCertEnds.IsZero() && left < minCertDays*24*time.Hour {
			ends := fmt.Sprintf("ends in %d days", int(left/(24*time.Hour)))
			if left <= 0 {
				ends = "ended"
			}
			news = append(news, "the approval certificate "+ends+": run "+doctorFixCommand+" there")
		}
		news = append(news, upgraderNews(g)...)
		// An old program does not tell its release.
		tells := g.Release > 0 || !g.Program.Time.Before(newest.Time)
		switch {
		case tells && g.Release < top.Release && (g.Upgrade == nil || g.Upgrade.Release < top.Release):
			news = append(news, fmt.Sprintf("release %d is not there yet", top.Release))
		case g.Upgrade != nil && g.Upgrade.Release < g.Release:
			news = append(news, fmt.Sprintf("release %d is not installed yet", g.Release))
		}
		if g.CAWaits != nil && !*g.CAWaits && !g.RootsWait && !g.CALacks {
			good = append(good, "no gateway CA waits")
		}
		if g.SecretsSame != nil && *g.SecretsSame {
			good = append(good, "secrets in sync with "+g.SecretsFrom)
		}
		fine := "up to date (" + strings.Join(good, ", ") + ")"
		switch {
		case len(news) == 0:
			out[i] = gatewayLine{fine, true}
		case len(good) == 0:
			out[i].text = strings.Join(news, "; ")
		default:
			out[i].text = strings.Join(news, "; ") + "; the rest is " + fine
		}
	}
	return out
}

func programLine(p control.Program) string {
	return fmt.Sprintf("commit %.7s of %s", p.Commit, p.Time.Local().Format(time.DateTime))
}

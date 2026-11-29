package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/glebglazov/vakhter/internal/audit"
	"github.com/glebglazov/vakhter/internal/callers"
)

func issueToken(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("token issue", flag.ContinueOnError)
	home := homeFlag(fs)
	as := fs.String("as", "", "name of the caller, as the policy lists it")
	ttl := fs.Duration("ttl", 0, "lifetime of the token; default: 30 days for a human, the session_ttl for an agent")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *home == "" {
		return errors.New("no home: pass --home")
	}
	if *as == "" {
		return errors.New("--as is required")
	}
	if *ttl < 0 {
		return errors.New("--ttl must not be negative")
	}
	pol, err := loadPolicy(*home)
	if err != nil {
		return err
	}
	caller, ok := pol.Caller(*as)
	if !ok {
		return fmt.Errorf("--as: the policy has no caller %q", *as)
	}
	lifetime, err := caller.TokenTTL(*ttl)
	if err != nil {
		return err
	}
	log, err := audit.Open(filepath.Join(*home, "audit.log"))
	if err != nil {
		return err
	}
	defer log.Close()
	now := time.Now()
	token, err := callers.Open(filepath.Join(*home, "tokens.json")).Issue(caller.Name, lifetime, now)
	if err != nil {
		return err
	}
	entry := audit.Entry{Time: now, Caller: caller.Name, CallerKind: caller.Kind, Token: callers.TokenID(token), Outcome: audit.Issued}
	if lifetime > 0 {
		entry.Expires = now.Add(lifetime)
	}
	log.Write(entry)
	fmt.Fprintln(stdout, token)
	return nil
}

func listTokens(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("token list", flag.ContinueOnError)
	home := homeFlag(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *home == "" {
		return errors.New("no home: pass --home")
	}
	tokens, err := callers.Open(filepath.Join(*home, "tokens.json")).List()
	if err != nil {
		return err
	}
	now := time.Now()
	for _, t := range tokens {
		expires := "never"
		if t.Expires != nil {
			expires = t.Expires.Local().Format(time.RFC3339)
			if !now.Before(*t.Expires) {
				expires += " (expired)"
			}
		}
		fmt.Fprintf(stdout, "%s  %s  expires %s\n", t.ID, t.Name, expires)
	}
	return nil
}

var tokenID = regexp.MustCompile(`^[0-9a-f]{8}$`)

// revokeTokens removes tokens by ID, as token list and the audit log show it,
// or each token of one caller. A whole token is taken too, and only its ID is
// printed.
func revokeTokens(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("token revoke", flag.ContinueOnError)
	home := homeFlag(fs)
	as := fs.String("as", "", "revoke each token of this caller")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *home == "" {
		return errors.New("no home: pass --home")
	}
	var ids []string
	for _, a := range fs.Args() {
		switch {
		case strings.HasPrefix(a, "vkt_"):
			ids = append(ids, callers.TokenID(a))
		case tokenID.MatchString(a):
			ids = append(ids, a)
		default:
			return errors.New("an argument is not a token ID: give the 8 hex characters that token list shows")
		}
	}
	if (*as == "") == (len(ids) == 0) {
		return errors.New("give either --as NAME or token IDs")
	}
	match := func(t callers.Token) bool { return slices.Contains(ids, t.ID) }
	if *as != "" {
		match = func(t callers.Token) bool { return t.Name == *as }
	}
	log, err := audit.Open(filepath.Join(*home, "audit.log"))
	if err != nil {
		return err
	}
	defer log.Close()
	revoked, err := callers.Open(filepath.Join(*home, "tokens.json")).Revoke(match)
	if err != nil {
		return err
	}
	if len(revoked) == 0 {
		return errors.New("no token matches")
	}
	now := time.Now()
	for _, t := range revoked {
		log.Write(audit.Entry{Time: now, Caller: t.Name, Token: t.ID, Outcome: audit.Revoked})
		fmt.Fprintf(stdout, "revoked %s  %s\n", t.ID, t.Name)
	}
	return nil
}

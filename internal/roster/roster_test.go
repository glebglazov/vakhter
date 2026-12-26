package roster_test

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/approval/approvaltest"
	"github.com/glebglazov/vakhter/internal/gatewaykey"
	"github.com/glebglazov/vakhter/internal/roster"
)

var update = flag.Bool("update", false, "write testdata/approval/rosters.json again, with new keys")

const examplesFile = "../../testdata/approval/rosters.json"

// example is one step: a gateway that took Have, in order, gets Next.
type example struct {
	Name    string            `json:"name"`
	Have    []approval.Signed `json:"have"`
	Next    approval.Signed   `json:"next"`
	Refused string            `json:"refused,omitempty"` // a part of the Go error; empty: it takes Next
}

type app struct {
	roster.Approver
	key approvaltest.Key
}

func newApp(t *testing.T, name string, kind roster.ApproverKind) app {
	k := approvaltest.NewKey(t)
	return app{roster.Approver{Name: name, Kind: kind, Approve: k.Public(), Read: approvaltest.NewKey(t).Public()}, k}
}

func newGateway(t *testing.T, name string) roster.Gateway {
	k, err := gatewaykey.LoadOrCreate(filepath.Join(t.TempDir(), "key"))
	if err != nil {
		t.Fatal(err)
	}
	return roster.Gateway{Name: name, Key: k.Public()}
}

func makeExamples(t *testing.T) []example {
	phone, pad, mac := newApp(t, "iPhone", roster.Phone), newApp(t, "iPad", roster.Phone), newApp(t, "Mac mini", roster.Mac)
	stranger := newApp(t, "iPhone 2", roster.Phone)
	laptop, server := newGateway(t, "laptop"), newGateway(t, "server")

	sign := func(by app, r roster.Roster) approval.Signed { return by.key.Sign(approval.KindRoster, r) }
	one := roster.Roster{Version: 1, Approvers: []roster.Approver{phone.Approver}, Gateways: []roster.Gateway{laptop}}
	s1 := sign(phone, one)
	// after is a copy of r as the version after the ones in prev.
	after := func(r roster.Roster, version uint64, prev ...approval.Signed) roster.Roster {
		r.Version, r.Prev = version, nil
		for _, p := range prev {
			r.Prev = append(r.Prev, p.Hash())
		}
		r.Approvers, r.Gateways = slices.Clone(r.Approvers), slices.Clone(r.Gateways)
		return r
	}
	two := after(one, 2, s1)
	two.Approvers = append(two.Approvers, pad.Approver, mac.Approver)
	two.Policy = approval.Signed{Kind: approval.KindPolicy, Body: []byte("{}")}.Hash()
	s2 := sign(phone, two)
	three := after(two, 3, s2)
	three.Gateways = append(three.Gateways, server)
	s3 := sign(pad, three)
	three2 := after(two, 3, s2)
	three2.Approvers = three2.Approvers[:2]
	s3b := sign(phone, three2)
	four2 := after(three2, 4, s3b)
	s4b := sign(phone, four2)

	var out []example
	add := func(name, refused string, next approval.Signed, have ...approval.Signed) {
		if have == nil {
			have = []approval.Signed{}
		}
		out = append(out, example{name, have, next, refused})
	}
	add("the first version", "", s1)
	add("a phone adds an iPad and a Mac", "", s2, s1)
	add("the new iPad adds a gateway", "", s3, s1, s2)
	add("one version repairs a split, on one side", "", sign(phone, after(three, 5, s3, s4b)), s1, s2, s3)
	add("one version repairs a split, on the other side", "", sign(phone, after(three, 5, s3, s4b)), s1, s2, s3b, s4b)

	add("version 2 as the first one", "cannot be the first", s2)
	add("a first version that its signer is not on", "not an approver", sign(stranger, one))
	macFirst := one
	macFirst.Approvers = []roster.Approver{phone.Approver, mac.Approver}
	add("a first version that a Mac signed", "may not change the roster", sign(mac, macFirst))
	add("a Mac changes the roster", "may not change the roster", sign(mac, three), s1, s2)
	intruder := after(one, 2, s1)
	intruder.Approvers = append(intruder.Approvers, stranger.Approver)
	add("a new phone lets itself in", "not an approver", sign(stranger, intruder), s1)
	noPad := after(two, 3, s2)
	noPad.Approvers = []roster.Approver{phone.Approver}
	s3c := sign(phone, noPad)
	add("a removed iPad signs", "not an approver", sign(pad, after(two, 4, s3c)), s1, s2, s3c)
	forged := s2
	forged.Sig = s1.Sig
	add("the signature of another version", "signature is not from", forged, s1)
	add("the same version again", "does not come after", s2, s1, s2)
	add("an old version", "does not come after", s1, s1, s2)
	add("a missed version", "does not come after", s4b, s1, s2)
	add("a missed version that let the signer in", "not an approver", s3, s1)
	add("the other side of a split", "does not come after", s3b, s1, s2, s3)
	add("a jump in the number", "wrong number", sign(phone, after(two, 9, s1)), s1)
	add("a number that stays", "wrong number", sign(phone, after(two, 2, s1, s2)), s1, s2)
	add("a policy sent as a roster", `kind "policy"`, phone.key.Sign(approval.KindPolicy, two), s1)
	add("an unknown field", "unknown field", phone.key.SignBytes(approval.KindRoster, []byte(strings.Replace(string(s2.Body), `{`, `{"more":1,`, 1))), s1)

	bad := func(name, refused string, change func(*roster.Roster)) {
		r := after(two, 2, s1)
		change(&r)
		add(name, refused, sign(phone, r), s1)
	}
	bad("no phone is left", "nobody could change it", func(r *roster.Roster) { r.Approvers = []roster.Approver{mac.Approver} })
	bad("an approver of an unknown kind", "unknown kind", func(r *roster.Roster) { r.Approvers[1].Kind = "watch" })
	bad("two approvers with one name", "have the name", func(r *roster.Roster) { r.Approvers[1].Name = "iPhone" })
	bad("a name that turns the text around", "not a name", func(r *roster.Roster) { r.Approvers[1].Name = "iPad\u202e" })
	bad("a read key that also approves", "on the roster twice", func(r *roster.Roster) { r.Approvers[1].Read = r.Approvers[1].Approve })
	bad("the approve key of another approver", "on the roster twice", func(r *roster.Roster) { r.Approvers[1].Read = r.Approvers[0].Approve })
	bad("a gateway name with a dot", "not a gateway name", func(r *roster.Roster) { r.Gateways[0].Name = "laptop.example.com" })
	bad("two gateways with one key", "same name or key", func(r *roster.Roster) {
		r.Gateways = append(r.Gateways, roster.Gateway{Name: "server", Key: laptop.Key})
	})
	bad("two gateways with one name", "same name or key", func(r *roster.Roster) {
		r.Gateways = append(r.Gateways, roster.Gateway{Name: "laptop", Key: server.Key})
	})
	bad("no version before it", "must name one version", func(r *roster.Roster) { r.Prev = nil })
	bad("the same version before it twice", "twice", func(r *roster.Roster) { r.Prev = append(r.Prev, r.Prev[0]) })
	return out
}

func (e example) run() (roster.Roster, error) {
	var r roster.Roster
	take := func(s approval.Signed) (roster.Roster, error) {
		if r.Version == 0 {
			return roster.First(s)
		}
		return r.Accept(s)
	}
	for i, s := range e.Have {
		var err error
		if r, err = take(s); err != nil {
			return r, fmt.Errorf("have %d: %w", i, err)
		}
	}
	return take(e.Next)
}

// The Swift app reads the same file, so an app and a gateway take and refuse
// the same rosters.
func TestExamples(t *testing.T) {
	if *update {
		data, err := json.MarshalIndent(makeExamples(t), "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(examplesFile, append(data, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(examplesFile)
	if err != nil {
		t.Fatal(err)
	}
	var examples []example
	if err := json.Unmarshal(data, &examples); err != nil {
		t.Fatal(err)
	}
	if len(examples) == 0 {
		t.Fatal("no examples")
	}
	for _, e := range examples {
		t.Run(e.Name, func(t *testing.T) {
			r, err := e.run()
			switch {
			case e.Refused == "" && err != nil:
				t.Fatal(err)
			case e.Refused == "" && r.Hash() != e.Next.Hash():
				t.Errorf("hash %s, want %s", r.Hash(), e.Next.Hash())
			case e.Refused != "" && err == nil:
				t.Fatal("it was taken")
			case e.Refused != "" && (!strings.Contains(err.Error(), e.Refused) || strings.HasPrefix(err.Error(), "have ")):
				t.Errorf("refused with %q, want %q", err, e.Refused)
			}
		})
	}
}

func TestAcceptNeedsARoster(t *testing.T) {
	phone := newApp(t, "iPhone", roster.Phone)
	s := phone.key.Sign(approval.KindRoster, roster.Roster{Version: 1, Approvers: []roster.Approver{phone.Approver}})
	if _, err := (roster.Roster{}).Accept(s); err == nil {
		t.Error("the empty roster accepted a version")
	}
}

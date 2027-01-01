package approval

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/glebglazov/vakhter/internal/gatewaykey"
)

// SendGood is how long a send is good at most. A gateway that is off gets it
// when it comes back in that time.
const SendGood = 24 * time.Hour

// sendSkew is how far the clocks of two gateways may be apart.
const sendSkew = 5 * time.Minute

// Send is the body of KindSend: which secrets go to which gateways, and until
// when. It does not name who sends them: any lead gateway of the policy may
// bring it. Each receiver finds itself in To and takes the ID once.
type Send struct {
	ID   string     `json:"id"`
	Ends int64      `json:"ends"` // Unix seconds
	To   []Receiver `json:"to"`
}

// Receiver is one gateway of a Send. The app knows its name from the roster.
type Receiver struct {
	Gateway gatewaykey.PublicKey `json:"gateway"`
	Secrets []string             `json:"secrets"` // tool/secret, sorted
}

// Check refuses a send that is not good at now, or that could say two things.
func (s Send) Check(now time.Time) error {
	ends := time.Unix(s.Ends, 0)
	switch {
	case s.ID == "" || len(s.ID) > 64:
		return errors.New("a send with no ID")
	case !now.Before(ends):
		return errors.New("the send is too old")
	case ends.After(now.Add(SendGood + sendSkew)):
		return fmt.Errorf("the send is good for more than %s", SendGood)
	case len(s.To) == 0:
		return errors.New("a send to no gateway")
	}
	for i, r := range s.To {
		if len(r.Secrets) == 0 || !slices.IsSorted(r.Secrets) || len(slices.Compact(slices.Clone(r.Secrets))) != len(r.Secrets) {
			return errors.New("a send whose secrets are missing, twice there or not sorted")
		}
		if slices.ContainsFunc(s.To[:i], func(o Receiver) bool { return o.Gateway.Equal(r.Gateway) }) {
			return errors.New("a send with the same gateway twice")
		}
	}
	return nil
}

// For gives the secrets that the send brings to the gateway with this key.
func (s Send) For(key gatewaykey.PublicKey) []string {
	for _, r := range s.To {
		if r.Gateway.Equal(key) {
			return r.Secrets
		}
	}
	return nil
}

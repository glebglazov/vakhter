package control

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"time"
)

// ErrNoGateway is the error of a call that could not reach the socket at all,
// as against one that the gateway answered with an error.
var ErrNoGateway = errors.New("the gateway does not answer")

// Call sends one operation to the socket and returns its result. A challenge
// that comes first goes to onChallenge, which may take as long as it needs:
// the gateway holds the connection until the proof, the expiry or this
// client's leaving. Dropping the connection cancels the operation.
func Call[R any](ctx context.Context, socket, op string, args any, onChallenge func(Challenge) error) (R, error) {
	var zero R
	body, err := json.Marshal(args)
	if err != nil {
		return zero, err
	}
	if args == nil {
		body = nil
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", socket)
	if err != nil {
		return zero, fmt.Errorf("%w at %s: %w", ErrNoGateway, socket, err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	defer stop()

	// A refused peer gets its answer before the gateway reads the request, so
	// a failed write still leaves a reply to read.
	werr := json.NewEncoder(conn).Encode(Request{Op: op, Args: body})
	dec := json.NewDecoder(bufio.NewReader(conn))
	for {
		var r Reply
		if err := dec.Decode(&r); err != nil {
			if ctx.Err() != nil {
				return zero, ctx.Err()
			}
			return zero, fmt.Errorf("the gateway closed the connection: %w", errors.Join(werr, err))
		}
		switch {
		case r.Error != "":
			return zero, errors.New(r.Error)
		case r.Challenge != nil:
			if onChallenge == nil {
				return zero, errors.New("the gateway asks for a proof")
			}
			if err := onChallenge(*r.Challenge); err != nil {
				return zero, err
			}
		default:
			var out R
			if len(r.Result) > 0 {
				if err := json.Unmarshal(r.Result, &out); err != nil {
					return zero, err
				}
			}
			return out, nil
		}
	}
}

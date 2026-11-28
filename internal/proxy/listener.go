package proxy

import (
	"net"
	"sync"
)

// oneConnListener lets an http.Server serve exactly one connection. Accept
// returns the conn once, then blocks until the conn closes, so Serve returns
// only when the caller is done.
type oneConnListener struct {
	conn *doneConn
	once sync.Once
}

func newOneConnListener(c net.Conn) *oneConnListener {
	return &oneConnListener{conn: &doneConn{Conn: c, done: make(chan struct{})}}
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	first := false
	l.once.Do(func() { first = true })
	if first {
		return l.conn, nil
	}
	<-l.conn.done
	return nil, net.ErrClosed
}

func (l *oneConnListener) Close() error   { return nil }
func (l *oneConnListener) Addr() net.Addr { return l.conn.LocalAddr() }

type doneConn struct {
	net.Conn
	done chan struct{}
	once sync.Once
}

func (c *doneConn) Close() error {
	c.once.Do(func() { close(c.done) })
	return c.Conn.Close()
}

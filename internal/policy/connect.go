package policy

import (
	"fmt"
	"strconv"
	"strings"
)

// Connect is the connect address of a tool: where the gateway opens each
// connection for a call to a host of the tool. The zero value means no
// override: the gateway connects to the host itself.
type Connect struct {
	Host string
	Port int
}

// DefaultConnectPort is the port of a connect address that names none.
const DefaultConnectPort = 443

// ParseConnect reads the connect: value of a tool, HOST or HOST:PORT, and
// refuses a scheme, a path, an empty host and a port outside 1 to 65535.
func ParseConnect(v string) (Connect, error) {
	switch {
	case strings.Contains(v, "://"):
		return Connect{}, fmt.Errorf("%q: give a host name, with no scheme", v)
	case strings.ContainsAny(v, "/?#@ "):
		return Connect{}, fmt.Errorf("%q: give HOST or HOST:PORT, with no path, user or space", v)
	}
	host, port := v, DefaultConnectPort
	if i := strings.LastIndex(v, ":"); i >= 0 {
		host = v[:i]
		n, err := strconv.Atoi(v[i+1:])
		if err != nil || n < 1 || n > 65535 {
			return Connect{}, fmt.Errorf("%q: the port must be a number from 1 to 65535", v)
		}
		port = n
	}
	switch {
	case host == "":
		return Connect{}, fmt.Errorf("%q: the host is empty", v)
	case !hostName.MatchString(host):
		return Connect{}, fmt.Errorf("%q: the host must be a lowercase host name", v)
	}
	return Connect{Host: host, Port: port}, nil
}

func (c Connect) IsZero() bool { return c == Connect{} }

// String is HOST:PORT.
func (c Connect) String() string { return fmt.Sprintf("%s:%d", c.Host, c.Port) }

// Text is String, or "none" for the zero value, for a line of a diff.
func (c Connect) Text() string {
	if c.IsZero() {
		return "none"
	}
	return c.String()
}

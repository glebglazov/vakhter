package control

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

// The kernel names the process that connected, and the gateway shows its name.
func TestReadPeerNamesTheProcessThatConnected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := ln.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	p, err := ReadPeer(server)
	if err != nil {
		t.Fatal(err)
	}
	if p.UID != os.Getuid() || p.PID != os.Getpid() {
		t.Fatalf("peer %+v, want uid %d pid %d", p, os.Getuid(), os.Getpid())
	}
	if processName(p.PID) == "" {
		t.Fatal("no process name for a live process")
	}
	if processName(1<<30) != "" {
		t.Fatal("a name for a process that does not exist")
	}
}

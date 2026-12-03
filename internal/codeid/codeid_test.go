//go:build darwin && cgo

package codeid

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// The test binary is also the peer: with VK_CODEID_SOCKET set, it connects to
// that socket and waits, and the test reads its signature from the other end.
func TestMain(m *testing.M) {
	if sock := os.Getenv("VK_CODEID_SOCKET"); sock != "" {
		conn, err := net.Dial("unix", sock)
		if err != nil {
			os.Exit(2)
		}
		conn.Read(make([]byte, 1)) // until the parent closes
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	data, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, data, 0o755); err != nil {
		t.Fatal(err)
	}
}

// peerOf starts the program at path as a peer and returns what the gateway
// side reads about it. after runs once the peer is connected.
func peerOf(t *testing.T, path string, after func()) (Identity, error) {
	t.Helper()
	dir, err := os.MkdirTemp("", "ci")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "s")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cmd := exec.Command(path)
	cmd.Env = append(os.Environ(), "VK_CODEID_SOCKET="+sock)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Wait()
	defer cmd.Process.Kill()
	ln.SetDeadline(time.Now().Add(10 * time.Second))
	conn, err := ln.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if after != nil {
		after()
	}
	return OfPeer(conn)
}

func TestAPeerHasTheHashOfItsFile(t *testing.T) {
	self, _ := os.Executable()
	want, err := Static(self)
	if err != nil {
		t.Skipf("the test binary has no valid signature: %v", err)
	}
	got, err := peerOf(t, self, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.CDHash != want.CDHash || len(got.CDHash) < 40 {
		t.Fatalf("peer %q, file %q", got.CDHash, want.CDHash)
	}
	if got.Runtime {
		t.Fatal("a Go test binary has no hardened runtime")
	}
}

func TestACopyThatIsReplacedAfterItStartedIsRefused(t *testing.T) {
	self, _ := os.Executable()
	if _, err := Static(self); err != nil {
		t.Skipf("the test binary has no valid signature: %v", err)
	}
	dir := t.TempDir()
	copyPath := filepath.Join(dir, "prog")
	copyFile(t, self, copyPath)
	got, err := peerOf(t, copyPath, func() {
		// An agent swaps the file after the start, to make the peer look like another program.
		other := filepath.Join(dir, "other")
		copyFile(t, "/usr/bin/true", other)
		if err := os.Rename(other, copyPath); err != nil {
			t.Fatal(err)
		}
	})
	if err == nil {
		t.Fatalf("a peer whose file changed under it passed as %s", got.CDHash)
	}
}

func TestAFileChangedInOneByteIsNotAcceptedAsSigned(t *testing.T) {
	self, _ := os.Executable()
	if _, err := Static(self); err != nil {
		t.Skipf("the test binary has no valid signature: %v", err)
	}
	data, _ := os.ReadFile(self)
	data[len(data)/3] ^= 0xff
	path := filepath.Join(t.TempDir(), "changed")
	os.WriteFile(path, data, 0o755)
	if id, err := Static(path); err == nil {
		t.Fatalf("a changed file passed as %s", id.CDHash)
	}
}

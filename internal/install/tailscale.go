package install

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// ApprovePort is the port of the approval page on the tailnet address.
const ApprovePort = 7843

// Tailnet is what the approval page needs to know about this machine's place on
// the tailnet: the name that its certificate is for, and the address it
// listens on.
type Tailnet struct {
	Name string     // the MagicDNS name, without the trailing dot
	IP   netip.Addr // the tailnet IPv4 address
}

// ApproveAddr is where the approval page listens.
func (t Tailnet) ApproveAddr() string { return netip.AddrPortFrom(t.IP, ApprovePort).String() }

// Tailscale is the part of Tailscale that setup and the renewal use. The
// certificate call asks the Tailscale service for a certificate on the
// network, so tests put a fake here.
type Tailscale interface {
	// Tailnet reads the name and the address of this machine. It fails when HTTPS
	// certificates are not on for the tailnet.
	Tailnet() (Tailnet, error)
	// Peers lists the other devices of the tailnet, with whether each is online.
	Peers() ([]Peer, error)
	// Cert gets the certificate and the key of the name, and writes both.
	Cert(name, certFile, keyFile string) error
}

// Peer is another device of the tailnet. The tailnet names do not tell two
// phones apart, so doctor matches a passkey's address against IPs.
type Peer struct {
	Name   string
	IPs    []netip.Addr
	Online bool
}

// statusJSON is the part of `tailscale status --json` that is read.
type statusJSON struct {
	BackendState string
	CertDomains  []string
	Self         struct {
		DNSName      string
		TailscaleIPs []string
	}
	Peer map[string]struct {
		HostName     string
		DNSName      string
		TailscaleIPs []string
		Online       bool
	}
}

func parsePeers(data []byte) ([]Peer, error) {
	var st statusJSON
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("tailscale status: %w", err)
	}
	var out []Peer
	for _, p := range st.Peer {
		peer := Peer{Name: strings.TrimSuffix(p.DNSName, "."), Online: p.Online}
		if peer.Name == "" {
			peer.Name = p.HostName
		}
		for _, s := range p.TailscaleIPs {
			if ip, err := netip.ParseAddr(s); err == nil {
				peer.IPs = append(peer.IPs, ip)
			}
		}
		out = append(out, peer)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func parseTailnet(data []byte) (Tailnet, error) {
	var st statusJSON
	if err := json.Unmarshal(data, &st); err != nil {
		return Tailnet{}, fmt.Errorf("tailscale status: %w", err)
	}
	if st.BackendState != "" && st.BackendState != "Running" {
		return Tailnet{}, fmt.Errorf("Tailscale is %s on this machine: start it and sign in", st.BackendState)
	}
	name := strings.TrimSuffix(st.Self.DNSName, ".")
	if name == "" {
		return Tailnet{}, errors.New("this machine has no tailnet name: is it on a tailnet with MagicDNS?")
	}
	var tn Tailnet
	for _, s := range st.Self.TailscaleIPs {
		if ip, err := netip.ParseAddr(s); err == nil && ip.Is4() {
			tn = Tailnet{Name: name, IP: ip}
			break
		}
	}
	if !tn.IP.IsValid() {
		return Tailnet{}, errors.New("this machine has no tailnet IPv4 address")
	}
	for _, d := range st.CertDomains {
		if d == name {
			return tn, nil
		}
	}
	return Tailnet{}, fmt.Errorf("HTTPS certificates are off for the tailnet, so %s has no certificate: turn on HTTPS in the Tailscale admin console, on the DNS page", name)
}

// TailscaleCLI is the real Tailscale, through its command line.
type TailscaleCLI struct{}

func tailscaleBinary() string {
	if path, err := exec.LookPath("tailscale"); err == nil {
		return path
	}
	// sudo may run with a PATH that lacks Homebrew. The Mac app has its
	// command line inside the app.
	for _, path := range []string{
		"/opt/homebrew/bin/tailscale",
		"/usr/local/bin/tailscale",
		"/Applications/Tailscale.app/Contents/MacOS/Tailscale",
	} {
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}
	return "tailscale"
}

func (TailscaleCLI) Tailnet() (Tailnet, error) {
	out, err := exec.Command(tailscaleBinary(), "status", "--json").Output()
	if err != nil {
		return Tailnet{}, fmt.Errorf("tailscale status: %w", err)
	}
	return parseTailnet(out)
}

func (TailscaleCLI) Peers() ([]Peer, error) {
	out, err := exec.Command(tailscaleBinary(), "status", "--json").Output()
	if err != nil {
		return nil, fmt.Errorf("tailscale status: %w", err)
	}
	return parsePeers(out)
}

func (TailscaleCLI) Cert(name, certFile, keyFile string) error {
	out, err := exec.Command(tailscaleBinary(), "cert", "--cert-file", certFile, "--key-file", keyFile, name).CombinedOutput()
	if err != nil {
		return fmt.Errorf("tailscale cert %s: %w: %s", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// CertFiles are the certificate and the key of the approval page.
func (l Layout) CertFiles() (cert, key string) {
	return filepath.Join(l.State, "approve.crt"), filepath.Join(l.State, "approve.key")
}

// renewBefore is how long before its end a certificate counts as due.
const renewBefore = 14 * 24 * time.Hour

// RenewCert gets the certificate of the approval page and gives both files to
// _vakhter, which serves them. The page loads the pair again when a file's
// time changes, so the gateway needs no restart. It returns the tailnet it
// made the certificate for.
func RenewCert(sys System, ts Tailscale, l Layout) (Tailnet, error) {
	_, tn, err := ensureCert(sys, ts, l, time.Time{})
	return tn, err
}

// EnsureCert is RenewCert unless the files already hold a certificate for the
// name that is good beyond renewBefore from now. It says whether it asked
// Tailscale for a new certificate.
func EnsureCert(sys System, ts Tailscale, l Layout, now time.Time) (renewed bool, tn Tailnet, err error) {
	return ensureCert(sys, ts, l, now)
}

// ensureCert with a zero now always renews.
func ensureCert(sys System, ts Tailscale, l Layout, now time.Time) (bool, Tailnet, error) {
	id, ok, err := sys.UserID(User)
	if err != nil {
		return false, Tailnet{}, err
	}
	if !ok {
		return false, Tailnet{}, fmt.Errorf("the system user %s does not exist: run sudo vakhter setup first", User)
	}
	tn, err := ts.Tailnet()
	if err != nil {
		return false, Tailnet{}, err
	}
	cert, key := l.CertFiles()
	renewed := now.IsZero() || !certCurrent(l.on(cert), l.on(key), tn.Name, now)
	if renewed {
		if err := fetchCert(sys, ts, l, tn.Name, id); err != nil {
			return false, Tailnet{}, err
		}
	}
	return renewed, tn, nil
}

// fetchCert has Tailscale write the pair into a new folder of root, and puts
// it in state from there. Tailscale runs as root here and follows a link, so it
// must not write into a folder of _vakhter.
func fetchCert(sys System, ts Tailscale, l Layout, name string, id int) error {
	dir, err := os.MkdirTemp(l.on(filepath.Dir(l.State)), "cert-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	cert, key := l.CertFiles()
	newCert, newKey := filepath.Join(dir, filepath.Base(cert)), filepath.Join(dir, filepath.Base(key))
	if err := ts.Cert(name, newCert, newKey); err != nil {
		return err
	}
	for _, f := range []struct {
		from, to string
		mode     os.FileMode
	}{{newCert, cert, 0o644}, {newKey, key, 0o600}} {
		data, err := os.ReadFile(f.from)
		if err != nil {
			return err
		}
		if _, err := writeFile(sys, l.on(f.to), data, f.mode, id, id); err != nil {
			return err
		}
	}
	return nil
}

// certCurrent says whether the pair loads, is for the name, and is good
// beyond renewBefore from now.
func certCurrent(certFile, keyFile, name string, now time.Time) bool {
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil || len(pair.Certificate) == 0 {
		return false
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return false
	}
	return leaf.VerifyHostname(name) == nil && now.Add(renewBefore).Before(leaf.NotAfter)
}

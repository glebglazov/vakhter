package install

import (
	"path/filepath"
	"runtime"
)

// SocketName is the control socket's file name inside Layout.SocketDir.
const SocketName = "vakhter.sock"

// ProxyAddr is where the gateway's proxy listens and where vakhter run sends
// the calls.
const ProxyAddr = "127.0.0.1:7841"

// Service is one job of the service manager: its name in the manager, and the
// file that defines it. For launchd the name is a label and the file a plist.
type Service struct {
	Name string
	File string
}

// Layout says where each part lives. The fields are the paths on the running
// system. Root is put in front of them when the steps touch files, so a test
// can use a temp folder. In production Root is empty.
type Layout struct {
	Root    string
	Manager Manager
	Binary  string // root:wheel (macOS) or root:root (Linux), 0755
	State   string // _vakhter 0700
	Public  string // _vakhter 0755
	// SocketDir is _vakhter 0755. On macOS install makes it, and it is not
	// /var/run, which macOS clears at boot. With systemd the daemon's unit
	// makes it at each start (see Manager.makesSocketDir).
	SocketDir string
	Daemon    Service // the gateway daemon; root-owned file, 0644
	// Renewal is the daily renewal of the approval page's certificate. For
	// systemd it is the timer, and RenewalRun is the service the timer starts.
	Renewal    Service
	RenewalRun string
	// PromptBinary and PromptPlist are the Touch ID prompt program and the
	// LaunchAgent that starts it in the owner's session. Root owns both, and
	// nobody else may write them: the gateway checks this before it trusts
	// the program. Both are empty where there is no prompt program (Linux).
	PromptBinary string // root:wheel 0755
	PromptPlist  string // root:wheel 0644
	// SSHAgentPlist is the LaunchAgent of the owner SSH agent, which serves
	// the owner's SSH keys to the owner's apps. Root owns it, so no process of
	// the owner can change what it runs. Empty where there is none (Linux).
	SSHAgentPlist string // root:wheel 0644
}

// DefaultLayout is the production layout of the system that runs now.
func DefaultLayout() Layout { return DefaultLayoutFor(runtime.GOOS) }

// DefaultLayoutFor is the production layout of a system, by its GOOS name. A
// system that is not Linux gets the macOS layout.
func DefaultLayoutFor(goos string) Layout {
	if goos == "linux" {
		return Layout{
			Manager:    ManagerSystemd,
			Binary:     "/usr/local/libexec/vakhter/vakhter",
			State:      "/var/lib/vakhter/state",
			Public:     "/var/lib/vakhter/public",
			SocketDir:  "/run/vakhter",
			Daemon:     Service{SystemdService, "/etc/systemd/system/" + SystemdService},
			Renewal:    Service{SystemdTimer, "/etc/systemd/system/" + SystemdTimer},
			RenewalRun: "/etc/systemd/system/" + SystemdCertService,
		}
	}
	return Layout{
		Manager:   ManagerLaunchd,
		Binary:    "/usr/local/libexec/vakhter/vakhter",
		State:     "/Library/Application Support/vakhter/state",
		Public:    "/Library/Application Support/vakhter/public",
		SocketDir: "/Library/Application Support/vakhter/run",
		Daemon:    Service{Label, "/Library/LaunchDaemons/" + Label + ".plist"},
		Renewal:   Service{CertLabel, "/Library/LaunchDaemons/" + CertLabel + ".plist"},

		PromptBinary: "/usr/local/libexec/vakhter/vakhter-prompt",
		PromptPlist:  "/Library/LaunchAgents/" + PromptLabel + ".plist",

		SSHAgentPlist: "/Library/LaunchAgents/" + SSHAgentLabel + ".plist",
	}
}

// HasPromptProgram says whether this system has the Touch ID prompt program.
func (l Layout) HasPromptProgram() bool { return l.PromptBinary != "" }

// HasSSHAgent says whether this system has the owner SSH agent.
func (l Layout) HasSSHAgent() bool { return l.SSHAgentPlist != "" }

// OwnerAgentSocket is the fixed socket of the owner SSH agent, in a folder of
// the owner's vakhter home that only the owner may enter.
func OwnerAgentSocket(home string) string {
	return filepath.Join(OwnerDataDir(home), "ssh-agent", "agent.sock")
}

// OwnerAgentLog is where the owner SSH agent writes, for example each
// connection that it refuses.
func OwnerAgentLog(home string) string {
	return filepath.Join(home, "Library", "Logs", "vakhter-ssh-agent.log")
}

// OwnerDataDir is the folder of the owner's own vakhter files under the
// owner's home: the policy folder, the token files, the CA bundle that run
// makes. It is where os.UserConfigDir puts a folder, so the owner's process
// and root, who runs under sudo and knows only the home, name one folder.
func OwnerDataDir(home string) string {
	if runtime.GOOS == "darwin" {
		return filepath.Join(home, "Library", "Application Support", "vakhter")
	}
	return filepath.Join(home, ".config", "vakhter")
}

func (l Layout) on(path string) string { return filepath.Join(l.Root, path) }

// At is the path on the running system: the layout's own path under Root.
func (l Layout) At(path string) string { return l.on(path) }

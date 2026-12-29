package install

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
)

// SSHAgentOptions is what InstallSSHAgent needs from the CLI.
type SSHAgentOptions struct {
	Owner     int    // the uid that runs sudo; the LaunchAgent loads in its session
	OwnerHome string // where the socket and the log of the agent are
	TokenFile string // the human token file of the owner
	// Restart starts the agent again when it runs: the binary that it runs
	// has changed.
	Restart bool
}

// SSHAgentReport says what InstallSSHAgent did.
type SSHAgentReport struct {
	Steps []Step
	// NotRunning is why the agent does not run yet: the owner has no graphical
	// session, so it starts at the next login, or it does not answer.
	NotRunning string
}

// InstallSSHAgent writes the LaunchAgent of the owner SSH agent, root-owned,
// and loads it in the owner's session. The agent runs the installed binary.
// Each step does nothing when it is done already: the agent starts again only
// when its plist or its binary changed.
func InstallSSHAgent(sys System, agents OwnerAgents, l Layout, o SSHAgentOptions) (SSHAgentReport, error) {
	var rep SSHAgentReport
	if o.Owner <= 0 || o.OwnerHome == "" || o.TokenFile == "" {
		return rep, errors.New("install: the owner SSH agent needs the owner, the home and the token file")
	}
	plist, err := renderSSHAgentPlist(l, o)
	if err != nil {
		return rep, err
	}
	path := l.on(l.SSHAgentPlist)
	changed := differs(path, plist)
	if changed || o.Restart {
		if err := stopAgent(agents, o.Owner, SSHAgentLabel); err != nil {
			return rep, err
		}
	}
	if _, err := writeFile(sys, path, plist, 0o644, 0, 0); err != nil {
		return rep, err
	}
	rep.Steps = append(rep.Steps, Step{"owner SSH agent LaunchAgent " + l.SSHAgentPlist, !changed})
	loaded, err := agents.AgentLoaded(o.Owner, SSHAgentLabel)
	if err != nil {
		return rep, err
	}
	if !loaded {
		if err := agents.BootstrapAgent(o.Owner, path); err != nil {
			rep.NotRunning = err.Error()
			return rep, nil
		}
	}
	sock := OwnerAgentSocket(o.OwnerHome)
	answers, err := waitFor(func() (bool, error) { return agents.AgentAnswers(sock), nil })
	if err != nil {
		return rep, err
	}
	if !answers {
		rep.NotRunning = fmt.Sprintf("nothing answers on %s after %s: see %s", sock, jobWait, OwnerAgentLog(o.OwnerHome))
		return rep, nil
	}
	rep.Steps = append(rep.Steps, Step{"owner SSH agent running in your session", loaded})
	return rep, nil
}

// uninstallSSHAgent stops the owner SSH agent and removes its plist.
func uninstallSSHAgent(agents OwnerAgents, l Layout) error {
	if owner := stateOwner(l); owner > 0 {
		if err := stopAgent(agents, owner, SSHAgentLabel); err != nil {
			return err
		}
	}
	if err := os.Remove(l.on(l.SSHAgentPlist)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

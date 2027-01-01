// Command vakhter is the tool gateway. serve runs the forward proxy and the
// control socket as the system user; every other command but run, setup, cert renew and
// uninstall asks the gateway over that socket. run starts a command with its
// token references filled and its HTTPS sent through the gateway. aws
// credentials is the credential_process that gives STS keys to the AWS CLI and SDKs.
// A link to this binary that is named for another command is a shim: it runs
// that command through run. shims sync makes the links; a link in the agent
// shims folder starts its harness as a new agent session. shell-init prints
// the profile code that puts the shims on PATH and sets the owner's token.
// ssh-agent serves the SSH keys of the caller, which the gateway holds; with
// --listen it is the owner SSH agent, for the owner's apps.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/glebglazov/vakhter/internal/install"
	"github.com/glebglazov/vakhter/internal/secrets"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if name := filepath.Base(os.Args[0]); !strings.HasPrefix(name, "vakhter") {
		os.Exit(shimMain(ctx, name, os.Args[1:]))
	}
	c := &cli{out: os.Stdout, errOut: os.Stderr, in: os.Stdin}
	if err := run(ctx, os.Args[1:], c); err != nil {
		fmt.Fprintln(os.Stderr, "vakhter:", err)
		os.Exit(1)
	}
}

const usage = `usage:
  vakhter serve --state DIR --public DIR [--socket PATH] [--listen ADDR] [--approve-name NAME --approve-addr ADDR [--approve-rp-id PASSKEY-ADDRESS]]
  vakhter status   (also what each other gateway of the roster runs, and if it is old)
  vakhter token issue --as NAME [--ttl 12h] | token list | token revoke (--as NAME | ID...)
  vakhter policy show [--as CALLER] | policy stage [--removals-now] [DIR] | policy approve   (nothing applies before the approval; --removals-now applies what the files take away on this gateway at once)
  vakhter approval test   (asks for an approval that changes nothing, to try your devices)
  vakhter ca renew | ca trust   (trust asks about the root of each iPhone and iPad, or starts to use the gateway CA that waits)
  vakhter proof enroll [--name NAME] | proof remove REF | proof list   (only for a gateway that approves with passkeys and not with the app)
  vakhter proof device add --name NAME | proof device remove NAME | proof device list   (the addresses that a passkey may approve from)
  vakhter proof export [--name NAME] | proof import [FILE]   (export prints the public half of each passkey; import on another gateway of the same passkey address reads it)
  vakhter notices key --team TEAM-ID --key-id KEY-ID   (root; reads the .p8 file of an Apple push key from stdin, so that this gateway sends notices to the vakhter apps)
  vakhter secrets load [SOURCE...] [--refresh]   (reads the secrets of the sources that you read, with your own session, and sends them with one proof)
  vakhter secrets sync   (sends the loaded secrets to each gateway that gets them from this one; you approve in the vakhter app: once from a lead gateway, else once for each gateway)
  vakhter audit [-n N]
  vakhter cert renew                 (root; the daily job runs it)
  vakhter source set NAME            (root; reads the secret zero from stdin)
  vakhter setup [--as CALLER] [--with app|passkey] [--name PASSKEY] [--approve-rp-id PASSKEY-ADDRESS]   (root: sudo vakhter setup; installs or updates the gateway, and pairs it with the vakhter app or enrolls a passkey. Run it again when it stopped half way)
  vakhter reset [--with app|passkey] [--name PASSKEY]   (root: sudo vakhter reset; for lost phones, or to change between the app and passkeys: removes everybody who can approve on this gateway, then adds one as setup does. The policy and the secrets stay)
  vakhter uninstall [--purge]   (root)
  vakhter up [--no-release] [--refresh] [--from REPOSITORY] [--no-app] [--no-testflight]   (everything that waits, with one approval in the vakhter app: the newest vakhter, the staged policy change, and the secrets that this gateway and the others need. Get your newest policy files first. --no-release leaves vakhter itself as it is. --refresh reads each secret again, after you changed one)
  vakhter upgrade [--from REPOSITORY] [--no-app] [--no-testflight]   (builds the newest vakhter and its Mac app, and installs them on every computer: you sign it once on your iPhone or iPad. When the iPhone app changed, it uploads that one to TestFlight. Needs git and go, and Xcode for the apps. Default is https://github.com/glebglazov/vakhter)
  vakhter upgrader run   (root; the upgrader job runs it: installs the newest release that an iPhone or iPad signed)
  vakhter doctor [--socket PATH] [--json]   (leads you from nothing to a working gateway: lists the checks, then ends with the next step and who does it: agent, sudo, phone or person. --json prints {"checks":[{"name","verdict":"pass|fail|warn|skip","detail","fix","who"}],"next":{same fields}|null}; next is the first check that needs a fix, null when none does. An agent loops: run it, do the agent steps, hand the others to the person)
  vakhter run [--public DIR] [--proxy ADDR] [--socket PATH] -- CMD [ARGS...]
  vakhter aws credentials [--gateway ADDR] [--socket PATH] TOOL[/SECRET]   (the credential_process of an AWS profile: prints STS keys as JSON; with TOOL only, the gateway gives the one secret of TOOL that the caller has a grant for)
  vakhter init [DIR]                 (writes a starter policy source into a new or empty folder; default is the folder that policy stage reads)
  vakhter shell-init zsh|bash [--as NAME]   (prints the code for your profile: eval "$(vakhter shell-init zsh)" puts the agent shims and the shims first on PATH and sets VAKHTER_TOKEN from your token file, except in an agent session)
  vakhter shims sync [--agent] [--dir DIR] NAME...   (makes a shim for each NAME: a link to vakhter that runs the real command through vakhter run, or plain when the gateway is down; removes the shims that it made earlier for other names; prints DIR, default is the shims folder of your vakhter home, to put first on PATH. With --agent, each NAME is a harness such as claude, and its agent shim in the agent shims folder starts it as a new agent session with no VAKHTER_TOKEN)
  vakhter skill install   (writes the skill that teaches your agents to use vakhter in ~/.agents/skills, and in ~/.claude/skills when you have ~/.claude; run it again after an upgrade. It keeps a file that you changed)
  vakhter ssh-agent [--gateway ADDR] [--socket PATH]   (an SSH agent for the keys that the gateway holds: prints SSH_AUTH_SOCK=PATH, then serves; run starts one by itself when the caller has an SSH key)
  vakhter ssh-agent --listen PATH --token-file FILE [--gateway ADDR] [--only-uid UID] [--launchd-setenv]   (the owner SSH agent: serves the keys of the token in FILE on PATH to the apps of this user, and refuses each process that an agent session started; setup runs it as a LaunchAgent on macOS)
Commands that talk to the gateway take --socket PATH (default $VAKHTER_SOCKET, else the installed socket).`

// sandbox runs the sandbox of the developers. Only a build with the tag
// sandbox has it (sandbox.go); it is nil in the vakhter that you install.
var sandbox func(ctx context.Context, args []string, c *cli) error

// cli is what a command writes to and reads from. serve uses resolve for its
// secrets when it is set; with none it reads them through each source's
// service account.
type cli struct {
	out, errOut io.Writer
	in          io.Reader
	resolve     secrets.Resolver
}

func run(ctx context.Context, args []string, c *cli) error {
	switch {
	case len(args) == 0:
		fmt.Fprintln(c.out, "vakhter is a tool gateway. Run vakhter doctor to see the next step, and read docs/getting-started.md of the vakhter repository. vakhter help lists every command.")
		return nil
	case args[0] == "help" || args[0] == "-h" || args[0] == "--help":
		fmt.Fprintln(c.out, usage)
		return nil
	case args[0] == "sandbox" && sandbox != nil:
		return sandbox(ctx, args[1:], c)
	case len(args) >= 1 && args[0] == "serve":
		return c.serve(ctx, args[1:])
	case len(args) >= 1 && args[0] == "status":
		return c.status(ctx, args[1:])
	case len(args) >= 2 && args[0] == "token" && args[1] == "issue":
		return c.issueToken(ctx, args[2:])
	case len(args) >= 2 && args[0] == "token" && args[1] == "revoke":
		return c.revokeTokens(ctx, args[2:])
	case len(args) >= 2 && args[0] == "token" && args[1] == "list":
		return c.listTokens(ctx, args[2:])
	case len(args) >= 2 && args[0] == "policy" && args[1] == "show":
		return c.showPolicy(ctx, args[2:])
	case len(args) >= 2 && args[0] == "policy" && args[1] == "stage":
		return c.stagePolicy(ctx, args[2:])
	case len(args) >= 2 && args[0] == "policy" && args[1] == "approve":
		return c.approvePolicy(ctx, args[2:])
	case len(args) >= 2 && args[0] == "approval" && args[1] == "test":
		return c.testApproval(ctx, args[2:])
	case len(args) >= 2 && args[0] == "ca" && args[1] == "renew":
		return c.renewCA(ctx, args[2:])
	case len(args) >= 2 && args[0] == "ca" && args[1] == "trust":
		return c.trustCA(ctx, args[2:])
	case len(args) >= 2 && args[0] == "proof" && args[1] == "enroll":
		return c.enrollProof(ctx, args[2:])
	case len(args) >= 2 && args[0] == "proof" && args[1] == "remove":
		return c.removeProof(ctx, args[2:])
	case len(args) >= 2 && args[0] == "proof" && args[1] == "list":
		return c.listProofs(ctx, args[2:])
	case len(args) >= 2 && args[0] == "proof" && args[1] == "export":
		return c.exportProofs(ctx, args[2:])
	case len(args) >= 2 && args[0] == "proof" && args[1] == "import":
		return c.importProofs(ctx, args[2:])
	case len(args) >= 3 && args[0] == "proof" && args[1] == "device" && args[2] == "add":
		return c.addDevice(ctx, args[3:])
	case len(args) >= 3 && args[0] == "proof" && args[1] == "device" && args[2] == "remove":
		return c.removeDevice(ctx, args[3:])
	case len(args) >= 3 && args[0] == "proof" && args[1] == "device" && args[2] == "list":
		return c.listDevices(ctx, args[3:])
	case len(args) >= 1 && args[0] == "reset":
		return c.reset(ctx, args[1:])
	case len(args) >= 2 && args[0] == "notices" && args[1] == "key":
		return c.setNoticesKey(ctx, args[2:])
	case len(args) >= 1 && args[0] == "audit":
		return c.readAudit(ctx, args[1:])
	case len(args) >= 2 && args[0] == "secrets" && args[1] == "load":
		return c.secretsLoad(ctx, args[2:])
	case len(args) >= 2 && args[0] == "secrets" && args[1] == "sync":
		return c.secretsSync(ctx, args[2:])
	case len(args) >= 2 && args[0] == "source" && args[1] == "set":
		return c.setSource(ctx, args[2:])
	case len(args) >= 2 && args[0] == "cert" && args[1] == "renew":
		return c.renewCert(args[2:])
	case len(args) >= 1 && args[0] == "init":
		return c.initPolicy(args[1:])
	case len(args) >= 1 && args[0] == "shell-init":
		return c.shellInit(ctx, args[1:])
	case len(args) >= 1 && args[0] == "doctor":
		return c.doctor(ctx, args[1:])
	case len(args) >= 1 && args[0] == "setup":
		return c.setup(ctx, args[1:])
	case args[0] == "up":
		return c.up(ctx, args[1:])
	case args[0] == "upgrade":
		return c.upgrade(ctx, args[1:])
	case args[0] == "upgrader":
		return c.upgrader(ctx, args[1:])
	case len(args) >= 1 && args[0] == "uninstall":
		return c.uninstall(ctx, args[1:])
	case len(args) >= 2 && args[0] == "aws" && args[1] == "credentials":
		return c.awsCredentials(ctx, args[2:])
	case len(args) >= 2 && args[0] == "shims" && args[1] == "sync":
		return c.syncShims(args[2:])
	case len(args) >= 2 && args[0] == "skill" && args[1] == "install":
		return c.installSkill(args[2:])
	case len(args) >= 1 && args[0] == "ssh-agent":
		return c.sshAgent(ctx, args[1:])
	case len(args) >= 1 && args[0] == "run":
		return runCommand(ctx, args[1:])
	}
	return errors.New(usage)
}

// defaultHome is the user's own folder for vakhter files: the policy folder,
// the token files, and the CA bundle that run makes.
func defaultHome() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return install.OwnerDataDir(home)
}

func defaultSocket() string {
	if s := os.Getenv("VAKHTER_SOCKET"); s != "" {
		return s
	}
	return filepath.Join(layout.At(layout.SocketDir), install.SocketName)
}

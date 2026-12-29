package scripts_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func dryRun(t *testing.T, gateways ...string) (string, error) {
	t.Helper()
	return dryRunWith(t, nil, gateways...)
}

func dryRunWith(t *testing.T, env []string, gateways ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("sh", append([]string{"deploy.sh"}, gateways...)...)
	cmd.Env = append([]string{"PATH=/usr/bin:/bin", "HOME=/tmp/nohome", "BINDIR=/tmp/nobin", "DRY_RUN=1", "DEPLOY_DRY_UNAME=Linux aarch64"}, env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestDryRunPrintsEveryStepForEachGateway(t *testing.T) {
	out, err := dryRun(t, "local", "me@fake.example")
	if err != nil {
		t.Fatalf("deploy failed: %v\n%s", err, out)
	}
	for _, want := range []string{
		"+ install -m 755 bin/vakhter /tmp/nobin/vakhter",
		"+ sudo bin/vakhter setup",
		"+ ssh me@fake.example uname -sm",
		"GOOS=linux GOARCH=arm64",
		"+ scp -q -S ssh bin/vakhter-linux-arm64 me@fake.example:vakhter-deploy-",
		"+ ssh -t me@fake.example sudo install -m 755 vakhter-deploy-",
		"compare sha256 of bin/vakhter-linux-arm64 with ssh me@fake.example sha256sum /usr/local/bin/vakhter",
		"+ ssh -t me@fake.example sudo /usr/local/bin/vakhter setup",
		"+ /tmp/nobin/vakhter status",
		"+ ssh me@fake.example /usr/local/bin/vakhter status",
		"deploy: done",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestDeployNamesTheFailedStep(t *testing.T) {
	cmd := exec.Command("sh", "deploy.sh", "me@fake.example")
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=/tmp/nohome", "DRY_RUN=1", "DEPLOY_DRY_UNAME=Plan9 mips"}
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "FAILED at step: me@fake.example: detect platform") {
		t.Fatalf("want failure naming the step, got err=%v\n%s", err, out)
	}
}

func TestDeployWithNoGatewaysFails(t *testing.T) {
	if out, err := dryRun(t); err == nil {
		t.Fatalf("want failure, got success:\n%s", out)
	}
}

func TestDeployRejectsAGatewayThatStartsWithADash(t *testing.T) {
	out, err := dryRun(t, "-oProxyCommand=evil")
	if err == nil || !strings.Contains(out, "starts with -") || strings.Contains(out, "+ ") {
		t.Fatalf("want a refusal before any step, got err=%v\n%s", err, out)
	}
}

func TestDeployWithTheAppIntegrationOffRunsSetupWithPasswordSignIn(t *testing.T) {
	out, err := dryRunWith(t, []string{"OP_BIOMETRIC_UNLOCK_ENABLED=false"}, "local", "me@fake.example")
	if err != nil {
		t.Fatalf("deploy failed: %v\n%s", err, out)
	}
	for _, want := range []string{
		"+ sudo bin/vakhter setup --password-signin\n",
		"+ ssh -t me@fake.example sudo /usr/local/bin/vakhter setup --password-signin\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestDeployWithTheAppIntegrationOnRunsSetupWithNoFlag(t *testing.T) {
	out, err := dryRun(t, "local")
	if err != nil || !strings.Contains(out, "+ sudo bin/vakhter setup\n") {
		t.Fatalf("err=%v\n%s", err, out)
	}
}

func TestDeployKeepsACommandThatIsALink(t *testing.T) {
	dir := t.TempDir()
	if err := os.Symlink("/usr/local/libexec/vakhter/vakhter", filepath.Join(dir, "vakhter")); err != nil {
		t.Fatal(err)
	}
	out, err := dryRunWith(t, []string{"LOCAL_BINDIR=" + dir}, "local")
	if err != nil || strings.Contains(out, "+ install") || !strings.Contains(out, "+ sudo bin/vakhter setup\n") {
		t.Fatalf("err=%v\n%s", err, out)
	}
}

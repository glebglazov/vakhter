package scripts_test

import (
	"os/exec"
	"strings"
	"testing"
)

func dryRun(t *testing.T, gateways ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("sh", append([]string{"deploy.sh"}, gateways...)...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=/tmp/nohome", "DRY_RUN=1", "DEPLOY_DRY_UNAME=Linux aarch64"}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestDryRunPrintsEveryStepForEachGateway(t *testing.T) {
	out, err := dryRun(t, "local", "me@fake.example")
	if err != nil {
		t.Fatalf("deploy failed: %v\n%s", err, out)
	}
	for _, want := range []string{
		"+ install -m 755 bin/vakhter /tmp/nohome/.local/bin/vakhter",
		"+ sudo /tmp/nohome/.local/bin/vakhter setup",
		"+ ssh me@fake.example uname -sm",
		"GOOS=linux GOARCH=arm64",
		"+ scp -q bin/vakhter-linux-arm64 me@fake.example:vakhter-deploy-",
		"compare sha256",
		"+ ssh -t me@fake.example sudo install -m 755 vakhter-deploy-",
		"+ /tmp/nohome/.local/bin/vakhter status",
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

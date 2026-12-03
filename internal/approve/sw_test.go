package approve

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// The worker runs in a browser, so this test runs it in node with a fake
// service worker scope: the notices it shows and closes are the observable result.
const swHarness = `
const fs = require("fs"), vm = require("vm");
const handlers = {}, shown = [];
const registration = {
  showNotification: async (title, o) => { for (let i = shown.length - 1; i >= 0; i--) if (shown[i].tag === o.tag) shown.splice(i, 1); shown.push({ title, ...o, closed: false }); },
  getNotifications: async ({ tag }) => shown.filter((n) => n.tag === tag).map((n) => ({ close: () => { shown.splice(shown.indexOf(n), 1); } })),
};
const self = { addEventListener: (t, f) => { handlers[t] = f; }, registration, skipWaiting() {}, clients: { claim() {} }, location: { origin: "https://x" } };
vm.runInNewContext(fs.readFileSync(process.argv[2], "utf8"), { self, URL, setTimeout: (f) => f() });
async function push(msg) {
  let done;
  handlers.push({ data: { json: () => msg }, waitUntil: (p) => { done = p; } });
  await done;
}
(async () => {
  await push({ nonce: "abc_123", title: "Approve with your passkey", body: "Issue a token" });
  if (shown.length !== 1 || shown[0].tag !== "abc_123") throw new Error("the notice is not shown: " + JSON.stringify(shown));
  await push({ nonce: "other", title: "t", body: "b" });
  await push({ close: "abc_123" });
  if (shown.some((n) => n.tag === "abc_123")) throw new Error("the notice of the operation stays");
  if (!shown.some((n) => n.tag === "other")) throw new Error("the close took away the notice of another operation");
  await push({ close: "no/such nonce" }); // not a nonce: shown as a plain notice, never closes anything
  if (!shown.some((n) => n.tag === "vakhter")) throw new Error("a push must always show a notice");
  console.log("ok");
})().catch((e) => { console.error(e.message); process.exit(1); });
`

func TestACloseMessageRemovesTheNoticeOfThatOperationOnly(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	dir := t.TempDir()
	harness := filepath.Join(dir, "harness.js")
	if err := os.WriteFile(harness, []byte(swHarness), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(node, harness, filepath.Join("web", "sw.js")).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

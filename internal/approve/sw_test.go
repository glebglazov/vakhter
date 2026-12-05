package approve

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// The worker runs in a browser, so this test runs it in node with a fake
// service worker scope: the notices it shows and closes are the observable result.
const swScope = `
const fs = require("fs"), vm = require("vm");
const handlers = {}, shown = [];
const registration = {
  showNotification: async (title, o) => { for (let i = shown.length - 1; i >= 0; i--) if (shown[i].tag === o.tag) shown.splice(i, 1); shown.push({ title, ...o, closed: false }); },
  getNotifications: async ({ tag }) => shown.filter((n) => n.tag === tag).map((n) => ({ close: () => { shown.splice(shown.indexOf(n), 1); } })),
};
const opened = [], navigated = [];
const window = { navigate: async (u) => { navigated.push(u); }, focus: async () => {} };
const clients = { claim() {}, matchAll: async () => [window], openWindow: async (u) => { opened.push(u); } };
const self = { addEventListener: (t, f) => { handlers[t] = f; }, registration, skipWaiting() {}, clients, location: { origin: "https://x" } };
vm.runInNewContext(fs.readFileSync(process.argv[2], "utf8"), { self, URL, setTimeout: (f) => f() });
async function push(msg) {
  let done;
  handlers.push({ data: { json: () => msg }, waitUntil: (p) => { done = p; } });
  await done;
}
async function tap(tag) {
  const n = shown.find((n) => n.tag === tag);
  let done;
  handlers.notificationclick({ notification: { ...n, close() {} }, waitUntil: (p) => { done = p; } });
  await done;
}
`

const swHarness = swScope + `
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

// On a notice hub, a tap on the notice of another gateway opens the page of
// that gateway, and a tap on the hub's own notice moves the open window.
const swTapHarness = swScope + `
(async () => {
  await push({ nonce: "mac_op", title: "macbook-tds-1: Approve", body: "b", url: "https://mac.ts.net:7843/op/mac_op" });
  await tap("mac_op");
  if (opened[0] !== "https://mac.ts.net:7843/op/mac_op" || navigated.length) throw new Error("tap on the Mac's notice: " + JSON.stringify({ opened, navigated }));
  await push({ nonce: "own_op", title: "t", body: "b" });
  await tap("own_op");
  if (navigated[0] !== "https://x/op/own_op" || opened.length !== 1) throw new Error("tap on the own notice: " + JSON.stringify({ opened, navigated }));
  await push({ nonce: "bad", title: "t", body: "b", url: "javascript:alert(1)" });
  await tap("bad");
  if (navigated[1] !== "https://x/op/bad") throw new Error("a link that is not https was followed: " + JSON.stringify({ opened, navigated }));
  console.log("ok");
})().catch((e) => { console.error(e.message); process.exit(1); });
`

func TestATapOnTheNoticeOfAnotherGatewayOpensThatGatewaysPage(t *testing.T) {
	runWorker(t, swTapHarness)
}

func TestACloseMessageRemovesTheNoticeOfThatOperationOnly(t *testing.T) {
	runWorker(t, swHarness)
}

func runWorker(t *testing.T, harnessJS string) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	dir := t.TempDir()
	harness := filepath.Join(dir, "harness.js")
	if err := os.WriteFile(harness, []byte(harnessJS), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(node, harness, filepath.Join("web", "sw.js")).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

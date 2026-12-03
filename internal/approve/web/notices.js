// The list page's notices button. It asks for the permission, subscribes the
// browser to the gateway's push key, and posts the subscription to the
// gateway, which accepts it only from the address of an enrolled passkey.
(function () {
  "use strict";
  let busy = false;
  // Show new operations; wait while a prompt or a request is open.
  setInterval(() => { if (!busy) location.reload(); }, 3000);

  const box = document.getElementById("notices");
  if (!box || !box.dataset.vapid) return;
  const button = document.getElementById("notices-on");
  const status = document.getElementById("notices-status");

  const fromB64 = (s) => {
    s = s.replace(/-/g, "+").replace(/_/g, "/");
    const bin = atob(s + "=".repeat((4 - (s.length % 4)) % 4));
    return Uint8Array.from(bin, (c) => c.charCodeAt(0));
  };
  const say = (msg, canTurnOn) => {
    status.textContent = msg;
    button.hidden = !canTurnOn;
    button.disabled = false;
  };

  async function send(sub) {
    const res = await fetch("/notices", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(sub.toJSON()),
    });
    if (!res.ok) {
      let detail = "";
      try { detail = (await res.json()).error || ""; } catch (e) { /* no body */ }
      throw new Error(detail || "The gateway refused this device (" + res.status + ").");
    }
  }

  // The page reloads every few seconds to show new operations, so a phone
  // posts a subscription that it already posted at most once a day.
  const POSTED = "vakhter.notices.posted";
  async function remember(sub) {
    let last = {};
    try { last = JSON.parse(localStorage.getItem(POSTED) || "{}"); } catch (e) { /* none */ }
    if (last.endpoint === sub.endpoint && Date.now() - last.at < 24 * 3600 * 1000) return;
    await send(sub);
    localStorage.setItem(POSTED, JSON.stringify({ endpoint: sub.endpoint, at: Date.now() }));
  }

  async function check() {
    if (!("serviceWorker" in navigator) || !("PushManager" in window) || !("Notification" in window)) {
      say("This browser cannot get notices. On an iPhone, add this page to the Home Screen first, then open it from there.", false);
      return;
    }
    if (Notification.permission === "denied") {
      say("Notices are blocked. Allow them for vakhter in Settings, then open this page again.", false);
      return;
    }
    const reg = await navigator.serviceWorker.register("/sw.js");
    await navigator.serviceWorker.ready;
    const sub = await reg.pushManager.getSubscription();
    if (sub && Notification.permission === "granted") {
      await remember(sub);
      say("Notices are on for this device.", false);
      return;
    }
    say("Notices are off.", true);
  }

  async function turnOn() {
    // The permission prompt must come from the tap itself, so it is asked first.
    const permission = await Notification.requestPermission();
    if (permission !== "granted") {
      say("Notices are blocked. Allow them for vakhter in Settings, then open this page again.", false);
      return;
    }
    const reg = await navigator.serviceWorker.register("/sw.js");
    await navigator.serviceWorker.ready;
    const sub = await reg.pushManager.subscribe({
      userVisibleOnly: true,
      applicationServerKey: fromB64(box.dataset.vapid),
    });
    await send(sub);
    localStorage.setItem(POSTED, JSON.stringify({ endpoint: sub.endpoint, at: Date.now() }));
    say("Notices are on for this device.", false);
  }

  button.addEventListener("click", async () => {
    busy = true;
    button.disabled = true;
    try {
      await turnOn();
    } catch (e) {
      say(e && e.message ? e.message : String(e), true);
    }
    busy = false;
  });

  check().catch((e) => say(e && e.message ? e.message : String(e), false));
})();

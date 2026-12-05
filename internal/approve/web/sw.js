// The service worker of the approval page. It shows a notice when the gateway
// sends one, and a tap on the notice opens the page of that operation. On a
// notice hub, the notice of another gateway carries the link to the page of
// that gateway, which the hub made from the gateway's name, and a tap opens
// that page: it shows that gateway's own text and takes the proof itself. The
// notice proves nothing: the page still needs the passkey. When the operation
// ends by another proof, such as Touch ID at the Mac, the gateway sends a close
// message with the nonce, and the worker takes the notice away.
"use strict";

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (event) => event.waitUntil(self.clients.claim()));

// A nonce is base64url; anything else cannot be a link to an operation.
const NONCE = /^[A-Za-z0-9_-]{1,128}$/;

self.addEventListener("push", (event) => {
  // iOS drops the subscription of a worker that shows no notice for a push,
  // so a message that does not read still shows a plain one.
  let msg = {};
  try { msg = event.data.json(); } catch (e) { /* the plain notice below */ }
  const text = (v, fallback) => (typeof v === "string" && v ? v : fallback);
  const closed = text(msg.close, "");
  if (NONCE.test(closed)) {
    event.waitUntil(closeNotice(closed));
    return;
  }
  const nonce = text(msg.nonce, "");
  event.waitUntil(self.registration.showNotification(text(msg.title, "vakhter"), {
    body: text(msg.body, "An operation waits for your passkey."),
    tag: NONCE.test(nonce) ? nonce : "vakhter",
    icon: "/icon-192.png",
    data: { nonce: NONCE.test(nonce) ? nonce : "", url: pageLink(msg.url) },
  }));
});

// pageLink keeps only an https link, the one that the hub made.
function pageLink(v) {
  try {
    const url = new URL(typeof v === "string" ? v : "");
    return url.protocol === "https:" ? url.href : "";
  } catch (e) {
    return "";
  }
}

// closeNotice removes the notice that the operation with this nonce tagged.
// iOS drops the subscription of a worker that gets a push and shows nothing,
// so the notice is replaced by a quiet one first, and that one is taken away
// a moment later.
const CLOSE_AFTER_MS = 1500;
async function closeNotice(nonce) {
  await self.registration.showNotification("vakhter", {
    body: "Approved already.",
    tag: nonce,
    silent: true,
    icon: "/icon-192.png",
    data: { nonce: "" },
  });
  await new Promise((resolve) => setTimeout(resolve, CLOSE_AFTER_MS));
  for (const n of await self.registration.getNotifications({ tag: nonce })) n.close();
}

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const data = event.notification.data || {};
  const url = data.url || new URL(data.nonce ? "/op/" + data.nonce : "/", self.location.origin).href;
  if (new URL(url).origin !== self.location.origin) {
    // The page of another gateway: a window of this app cannot move there.
    event.waitUntil(self.clients.openWindow(url));
    return;
  }
  event.waitUntil((async () => {
    const open = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
    for (const client of open) {
      try {
        await client.navigate(url);
        return await client.focus();
      } catch (e) { /* this window cannot be moved; try the next or open one */ }
    }
    return self.clients.openWindow(url);
  })());
});

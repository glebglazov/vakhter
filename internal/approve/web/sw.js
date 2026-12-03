// The service worker of the approval page. It shows a notice when the gateway
// sends one, and a tap on the notice opens the page of that operation. The
// notice proves nothing: the page still needs the passkey.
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
  const nonce = text(msg.nonce, "");
  event.waitUntil(self.registration.showNotification(text(msg.title, "vakhter"), {
    body: text(msg.body, "An operation waits for your passkey."),
    tag: NONCE.test(nonce) ? nonce : "vakhter",
    icon: "/icon-192.png",
    data: { nonce: NONCE.test(nonce) ? nonce : "" },
  }));
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const nonce = event.notification.data && event.notification.data.nonce;
  const url = new URL(nonce ? "/op/" + nonce : "/", self.location.origin).href;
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

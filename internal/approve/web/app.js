// Reads its inputs from data attributes on #page, so the page has no inline
// script. The gateway checks everything; this file only moves bytes between
// the passkey and the gateway.
(function () {
  "use strict";
  const page = document.getElementById("page");
  const button = document.getElementById("go");
  const result = document.getElementById("result");

  const fromB64 = (s) => {
    s = s.replace(/-/g, "+").replace(/_/g, "/");
    const bin = atob(s + "=".repeat((4 - (s.length % 4)) % 4));
    return Uint8Array.from(bin, (c) => c.charCodeAt(0));
  };
  const toB64 = (buf) => {
    let bin = "";
    for (const b of new Uint8Array(buf)) bin += String.fromCharCode(b);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };
  const list = (name) => (page.dataset[name] ? page.dataset[name].split(",") : []);
  const show = (ok, msg) => {
    result.className = ok ? "ok" : "bad";
    result.textContent = msg;
  };

  async function post(body) {
    const res = await fetch(location.pathname, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    let detail = "";
    try { detail = (await res.json()).error || ""; } catch (e) { /* no body */ }
    if (!res.ok) throw new Error(detail || "The gateway refused this (" + res.status + ").");
  }

  async function approve() {
    const cred = await navigator.credentials.get({
      publicKey: {
        challenge: fromB64(page.dataset.challenge),
        rpId: page.dataset.party,
        allowCredentials: list("credentials").map((id) => ({ type: "public-key", id: fromB64(id) })),
        userVerification: "required",
        timeout: Number(page.dataset.timeout),
      },
    });
    await post({
      id: toB64(cred.rawId),
      clientDataJSON: toB64(cred.response.clientDataJSON),
      authenticatorData: toB64(cred.response.authenticatorData),
      signature: toB64(cred.response.signature),
    });
    show(true, page.dataset.done || "Approved. You can close this page.");
  }

  async function enroll() {
    const cred = await navigator.credentials.create({
      publicKey: {
        challenge: fromB64(page.dataset.challenge),
        rp: { id: page.dataset.party, name: "vakhter" },
        user: { id: fromB64(page.dataset.userid), name: "vakhter", displayName: "vakhter" },
        pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        authenticatorSelection: { residentKey: "preferred", userVerification: "required" },
        attestation: "none",
        excludeCredentials: list("exclude").map((id) => ({ type: "public-key", id: fromB64(id) })),
        timeout: Number(page.dataset.timeout),
      },
    });
    const r = cred.response;
    await post({
      id: toB64(cred.rawId),
      clientDataJSON: toB64(r.clientDataJSON),
      authenticatorData: toB64(r.getAuthenticatorData()),
      publicKey: toB64(r.getPublicKey()),
      algorithm: r.getPublicKeyAlgorithm(),
    });
    show(true, "Passkey saved. You can close this page.");
  }

  button.addEventListener("click", async () => {
    button.disabled = true;
    show(true, "Waiting for Face ID...");
    try {
      if (!window.PublicKeyCredential) throw new Error("This browser has no passkey support.");
      await (page.dataset.mode === "enroll" ? enroll() : approve());
    } catch (e) {
      show(false, e && e.message ? e.message : String(e));
      button.disabled = false;
    }
  });
})();

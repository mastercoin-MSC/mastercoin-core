// Mastercoin in-page dApp provider (window.mastercoin).
// Injected into the page world by content.js; communicates only via scoped
// window.postMessage requests with random request IDs.

(() => {
  if (window.mastercoin && window.mastercoin.isMastercoin) return;

  const CHANNEL = "mastercoin-provider-v1";
  const pending = new Map();

  function nextId() {
    const buf = new Uint8Array(12);
    crypto.getRandomValues(buf);
    return Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  window.addEventListener("message", (event) => {
    if (event.source !== window) return;
    if (event.origin !== window.location.origin) return;
    const msg = event.data;
    if (!msg || msg.channel !== CHANNEL || msg.direction !== "from-extension") return;
    const entry = pending.get(msg.id);
    if (!entry) return;
    pending.delete(msg.id);
    clearTimeout(entry.timer);
    if (msg.ok) {
      entry.resolve(msg.result);
    } else {
      entry.reject(new Error(msg.error || "Mastercoin provider error"));
    }
  });

  function request({ method, params = {} } = {}) {
    if (typeof method !== "string" || !method) {
      return Promise.reject(new Error("method must be a non-empty string"));
    }
    const id = nextId();
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error("Mastercoin provider request timed out"));
      }, 60_000);
      pending.set(id, { resolve, reject, timer });
      window.postMessage(
        { channel: CHANNEL, direction: "from-page", id, method, params },
        window.location.origin
      );
    });
  }

  const provider = Object.freeze({
    isMastercoin: true,
    version: "0.1.0",
    request,
    connect: () => request({ method: "mastercoin_connect" }),
    getAddress: () => request({ method: "mastercoin_getAddress" }),
    classifyAddress: (address) =>
      request({ method: "mastercoin_classifyAddress", params: { address } }),
    buildPaymentUri: (params) =>
      request({ method: "mastercoin_buildPaymentUri", params }),
    verifyL1Anchor: (payloadHex) =>
      request({ method: "mastercoin_verifyL1Anchor", params: { payload_hex: payloadHex } }),
    // Freebay 1-Tap Checkout: strictly validated in content/background and
    // NEVER auto-signed — it only queues a request that the user must
    // explicitly confirm in the extension popup.
    requestFreebayCheckout: (invoiceOrListing) =>
      request({
        method: "mastercoin_requestFreebayCheckout",
        params: { checkout: invoiceOrListing },
      }),
    // Mastercoin Commerce Stack (POS, Subscriptions, Classifieds, Merchant Bridge, SDK):
    // Draft checkouts and subscription mandates NEVER auto-sign — they queue TOCTOU
    // digest-pinned approval requests in the extension popup.
    requestDraftCheckout: (uriOrDraft) =>
      request({
        method: "mastercoin_requestDraftCheckout",
        params: { draft: uriOrDraft },
      }),
    requestSubscriptionMandate: (mandate) =>
      request({
        method: "mastercoin_requestSubscriptionMandate",
        params: { mandate },
      }),
    // Read-only offline RFC 9162 Merkle inclusion & BigInt conservation verifier (no popup).
    verifyCommerceReceipt: (receipt) =>
      request({
        method: "mastercoin_verifyCommerceReceipt",
        params: { receipt },
      }),
    disconnect: () => request({ method: "mastercoin_disconnect" }),
  });

  Object.defineProperty(window, "mastercoin", {
    value: provider,
    writable: false,
    configurable: false,
  });

  window.dispatchEvent(new Event("mastercoin#initialized"));
})();

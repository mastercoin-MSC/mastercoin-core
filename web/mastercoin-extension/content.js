// Isolated-world content script bridging window.mastercoin <-> MV3 background worker.
// Enforces a strict method allowlist so web pages can NEVER request secrets or vault bytes.

(() => {
  const CHANNEL = "mastercoin-provider-v1";
  const ALLOWED_METHODS = new Set([
    "mastercoin_connect",
    "mastercoin_getAddress",
    "mastercoin_classifyAddress",
    "mastercoin_buildPaymentUri",
    "mastercoin_verifyL1Anchor",
    "mastercoin_requestFreebayCheckout",
    "mastercoin_requestDraftCheckout",
    "mastercoin_requestSubscriptionMandate",
    "mastercoin_verifyCommerceReceipt",
    "mastercoin_disconnect",
  ]);
  const MAX_PAYLOAD_BYTES = 16 * 1024;

  // Inject inpage.js once into the page context.
  const script = document.createElement("script");
  script.src = chrome.runtime.getURL("inpage.js");
  script.async = false;
  script.onload = () => script.remove();
  (document.head || document.documentElement).appendChild(script);

  window.addEventListener("message", (event) => {
    if (event.source !== window) return;
    if (event.origin !== window.location.origin) return;
    const msg = event.data;
    if (!msg || msg.channel !== CHANNEL || msg.direction !== "from-page") return;
    if (typeof msg.id !== "string" || msg.id.length > 64) return;

    const reply = (ok, resultOrErr) => {
      window.postMessage(
        {
          channel: CHANNEL,
          direction: "from-extension",
          id: msg.id,
          ok,
          ...(ok ? { result: resultOrErr } : { error: String(resultOrErr) }),
        },
        window.location.origin
      );
    };

    if (!ALLOWED_METHODS.has(msg.method)) {
      reply(false, `Unsupported or disallowed method: ${String(msg.method)}`);
      return;
    }

    let serializedLen = 0;
    try {
      serializedLen = JSON.stringify(msg.params ?? {}).length;
    } catch {
      reply(false, "Invalid non-serializable params");
      return;
    }
    if (serializedLen > MAX_PAYLOAD_BYTES) {
      reply(false, "Request payload exceeds 16 KiB limit");
      return;
    }

    chrome.runtime.sendMessage(
      {
        type: "dapp_request",
        method: msg.method,
        params: msg.params ?? {},
      },
      (resp) => {
        if (chrome.runtime.lastError) {
          reply(false, chrome.runtime.lastError.message);
          return;
        }
        if (!resp || !resp.ok) {
          reply(false, (resp && resp.error) || "Request rejected");
          return;
        }
        reply(true, resp.result);
      }
    );
  });
})();

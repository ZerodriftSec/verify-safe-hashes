(() => {
  "use strict";

  const SOURCE = "safe-signing-observer-v1";
  const MAX_BRIDGE_BYTES = 2 * 1024 * 1024;

  window.addEventListener("message", (event) => {
    if (event.source !== window || !event.data || event.data.source !== SOURCE) {
      return;
    }
    let serialized;
    try {
      serialized = JSON.stringify(event.data);
    } catch (_error) {
      return;
    }
    if (new TextEncoder().encode(serialized).byteLength > MAX_BRIDGE_BYTES) {
      chrome.runtime.sendMessage({
        source: SOURCE,
        version: 1,
        error: "Signing request exceeded the observer size limit. Cancel signing."
      });
      return;
    }
    chrome.runtime.sendMessage(event.data);
  });
})();

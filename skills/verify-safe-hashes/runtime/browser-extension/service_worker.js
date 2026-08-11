"use strict";

const SOURCE = "safe-signing-observer-v1";
const CAPTURE_PREFIX = "SafeSigningCaptures/safe-signing-request-";
const MAX_CAPTURE_BYTES = 2 * 1024 * 1024;
const ALLOWED_METHODS = new Set([
  "eth_signTypedData",
  "eth_signTypedData_v3",
  "eth_signTypedData_v4"
]);

function validSender(sender) {
  try {
    const url = new URL(sender.url);
    return url.protocol === "https:" && url.hostname === "app.safe.global";
  } catch (_error) {
    return false;
  }
}

function validRequest(request) {
  if (!request || typeof request !== "object" || Array.isArray(request)) {
    return false;
  }
  const keys = Object.keys(request).sort();
  if (keys.join(",") !== "id,jsonrpc,method,params") {
    return false;
  }
  return request.jsonrpc === "2.0"
    && ALLOWED_METHODS.has(request.method)
    && Array.isArray(request.params);
}

function setBadge(text, color) {
  chrome.action.setBadgeBackgroundColor({ color });
  chrome.action.setBadgeText({ text });
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || message.source !== SOURCE || message.version !== 1 || !validSender(sender)) {
    return false;
  }
  if (message.error) {
    setBadge("STOP", "#B3261E");
    sendResponse({ ok: false, error: message.error });
    return false;
  }
  if (!validRequest(message.request)) {
    setBadge("STOP", "#B3261E");
    sendResponse({ ok: false, error: "Invalid signing request capture" });
    return false;
  }

  const serialized = `${JSON.stringify(message.request, null, 2)}\n`;
  const byteLength = new TextEncoder().encode(serialized).byteLength;
  if (byteLength > MAX_CAPTURE_BYTES) {
    setBadge("STOP", "#B3261E");
    sendResponse({ ok: false, error: "Signing request exceeded the capture limit" });
    return false;
  }

  const timestamp = new Date().toISOString().replace(/[:]/g, "-");
  const filename = `${CAPTURE_PREFIX}${timestamp}-${crypto.randomUUID()}.json`;
  const dataUrl = `data:application/json;charset=utf-8,${encodeURIComponent(serialized)}`;
  chrome.downloads.download(
    { url: dataUrl, filename, conflictAction: "uniquify", saveAs: false },
    (downloadId) => {
      if (chrome.runtime.lastError || typeof downloadId !== "number") {
        setBadge("STOP", "#B3261E");
        sendResponse({
          ok: false,
          error: chrome.runtime.lastError
            ? chrome.runtime.lastError.message
            : "Capture download failed"
        });
        return;
      }
      setBadge("1", "#146C2E");
      sendResponse({ ok: true, downloadId });
    }
  );
  return true;
});

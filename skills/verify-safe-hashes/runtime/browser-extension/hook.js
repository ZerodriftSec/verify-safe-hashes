(() => {
  "use strict";

  const SOURCE = "safe-signing-observer-v1";
  const SIGNING_METHODS = new Set([
    "eth_signTypedData",
    "eth_signTypedData_v3",
    "eth_signTypedData_v4"
  ]);
  const wrappedProviders = new WeakSet();
  let sequence = 0;

  function cloneJson(value) {
    return JSON.parse(JSON.stringify(value));
  }

  function publish(args) {
    if (!args || typeof args !== "object" || !SIGNING_METHODS.has(args.method)) {
      return;
    }
    let params;
    try {
      params = cloneJson(args.params);
    } catch (_error) {
      window.postMessage({
        source: SOURCE,
        version: 1,
        error: "Signing parameters were not JSON-serializable. Cancel signing."
      }, "*");
      return;
    }
    sequence += 1;
    window.postMessage({
      source: SOURCE,
      version: 1,
      capturedAt: new Date().toISOString(),
      pageUrl: window.location.href,
      request: {
        jsonrpc: "2.0",
        id: `safe-signing-observer-${sequence}`,
        method: args.method,
        params
      }
    }, "*");
  }

  function wrapProvider(provider) {
    if (!provider || (typeof provider !== "object" && typeof provider !== "function")) {
      return;
    }
    if (wrappedProviders.has(provider) || typeof provider.request !== "function") {
      return;
    }
    const original = provider.request;
    const observedRequest = function observedRequest(args) {
      publish(args);
      return Reflect.apply(original, this, arguments);
    };
    const descriptor = Object.getOwnPropertyDescriptor(provider, "request");
    try {
      Object.defineProperty(provider, "request", {
        configurable: descriptor ? descriptor.configurable : true,
        enumerable: descriptor ? descriptor.enumerable : true,
        writable: true,
        value: observedRequest
      });
      wrappedProviders.add(provider);
    } catch (_error) {
      try {
        provider.request = observedRequest;
        if (provider.request === observedRequest) {
          wrappedProviders.add(provider);
        }
      } catch (_ignored) {
        // The CLI will fail closed with CAPTURE_TIMEOUT if a provider cannot be observed.
      }
    }
  }

  window.addEventListener("eip6963:announceProvider", (event) => {
    wrapProvider(event && event.detail && event.detail.provider);
  });
  window.dispatchEvent(new Event("eip6963:requestProvider"));
  wrapProvider(window.ethereum);

  // Wallet extensions can inject after document_start or replace window.ethereum.
  window.setInterval(() => wrapProvider(window.ethereum), 500);
})();

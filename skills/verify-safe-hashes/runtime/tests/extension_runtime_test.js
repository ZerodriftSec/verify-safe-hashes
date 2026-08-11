"use strict";

const assert = require("assert");
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const root = path.resolve(__dirname, "..");

async function testHook() {
  const listeners = new Map();
  const posted = [];
  const timers = [];
  const provider = {
    request(args) {
      return Promise.resolve({ forwarded: args });
    }
  };
  const windowObject = {
    ethereum: provider,
    location: { href: "https://app.safe.global/home" },
    addEventListener(name, listener) {
      listeners.set(name, listener);
    },
    dispatchEvent(event) {
      const listener = listeners.get(event.type);
      if (listener) listener(event);
    },
    postMessage(message) {
      posted.push(message);
    },
    setInterval(callback) {
      timers.push(callback);
      return timers.length;
    }
  };
  const context = vm.createContext({
    window: windowObject,
    Event: class Event { constructor(type) { this.type = type; } },
    Date,
    JSON,
    Object,
    Reflect,
    Set,
    WeakSet
  });
  vm.runInContext(fs.readFileSync(path.join(root, "browser-extension", "hook.js"), "utf8"), context);
  const params = ["0x" + "99".repeat(20), { primaryType: "SafeTx" }];
  const result = await provider.request({ method: "eth_signTypedData_v4", params });
  assert.strictEqual(result.forwarded.method, "eth_signTypedData_v4");
  assert.strictEqual(posted.length, 1);
  assert.strictEqual(posted[0].request.method, "eth_signTypedData_v4");
  assert.deepStrictEqual(JSON.parse(JSON.stringify(posted[0].request.params)), params);
  await provider.request({ method: "eth_chainId", params: [] });
  assert.strictEqual(posted.length, 1);
}

async function testServiceWorker() {
  let listener;
  let downloadOptions;
  const badges = [];
  const chrome = {
    runtime: {
      lastError: null,
      onMessage: { addListener(value) { listener = value; } }
    },
    action: {
      setBadgeBackgroundColor(value) { badges.push(value); },
      setBadgeText(value) { badges.push(value); }
    },
    downloads: {
      download(options, callback) {
        downloadOptions = options;
        callback(7);
      }
    }
  };
  const context = vm.createContext({
    chrome,
    crypto: { randomUUID: () => "12345678-1234-4234-8234-123456789abc" },
    Date,
    encodeURIComponent,
    JSON,
    Set,
    TextEncoder,
    URL
  });
  vm.runInContext(
    fs.readFileSync(path.join(root, "browser-extension", "service_worker.js"), "utf8"),
    context
  );
  const request = {
    jsonrpc: "2.0",
    id: "observer-1",
    method: "eth_signTypedData_v4",
    params: ["0x" + "99".repeat(20), { primaryType: "SafeTx" }]
  };
  let response;
  const asyncResponse = listener(
    { source: "safe-signing-observer-v1", version: 1, request },
    { url: "https://app.safe.global/home" },
    (value) => { response = value; }
  );
  assert.strictEqual(asyncResponse, true);
  assert.strictEqual(response.ok, true);
  assert.strictEqual(downloadOptions.saveAs, false);
  assert(downloadOptions.filename.startsWith("SafeSigningCaptures/safe-signing-request-"));
  const encoded = downloadOptions.url.split(",", 2)[1];
  assert.deepStrictEqual(JSON.parse(decodeURIComponent(encoded)), request);
  assert(badges.length >= 2);

  downloadOptions = undefined;
  const invalid = listener(
    { source: "safe-signing-observer-v1", version: 1, request },
    { url: "https://evil.example/" },
    () => {}
  );
  assert.strictEqual(invalid, false);
  assert.strictEqual(downloadOptions, undefined);
}

Promise.resolve()
  .then(testHook)
  .then(testServiceWorker)
  .then(() => process.stdout.write("extension runtime tests passed\n"))
  .catch((error) => {
    process.stderr.write(`${error.stack || error}\n`);
    process.exit(1);
  });

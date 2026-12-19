"use strict";

const assert = require("node:assert/strict");

// Calls main.js without js-controller: stand-ins for the adapter-core base
// class and for the request client the classic login uses.
const corePath = require.resolve("@iobroker/adapter-core");
const requestPath = require.resolve("request");
const mainPath = require.resolve("../../main.js");

describe("MySkoda classic login refused by Škoda", () => {
  const previous = {};
  let createAdapter;
  let adapter;
  let logs;
  let exchanged;
  let respond;

  before(function () {
    // Loading main.js pulls in every dependency; on a cold file cache that can
    // take several seconds.
    this.timeout(30000);
    class Adapter {
      on() {}
      async extendObjectAsync() {}
      async delObjectAsync() {}
      setState(id, val) {
        this.states = { ...this.states, [id]: val };
      }
      clearTimeout() {}
    }
    const request = (options, callback) => respond(options, callback);
    request.get = request;
    request.post = request;
    request.jar = () => ({});
    for (const path of [corePath, requestPath, mainPath]) previous[path] = require.cache[path];
    require.cache[corePath] = { id: corePath, filename: corePath, loaded: true, exports: { Adapter } };
    require.cache[requestPath] = { id: requestPath, filename: requestPath, loaded: true, exports: request };
    delete require.cache[mainPath];
    createAdapter = require(mainPath);
  });

  after(() => {
    for (const path of [corePath, requestPath, mainPath]) {
      if (previous[path]) require.cache[path] = previous[path];
      else delete require.cache[path];
    }
  });

  beforeEach(() => {
    adapter = createAdapter({});
    adapter.config = { type: "skodae" };
    logs = [];
    adapter.log = {
      debug() {},
      info: (message) => logs.push(["info", String(message)]),
      warn: (message) => logs.push(["warn", String(message)]),
      error: (message) => logs.push(["error", String(message)]),
    };
  });

  // Run the MySkoda token exchange against a canned response.
  const exchange = (statusCode, body) =>
    new Promise((done) => {
      respond = (options, callback) => {
        exchanged = options.url;
        callback(null, { statusCode }, body);
      };
      adapter.getTokens({ uri: { query: "code=fixture-code&state=fixture" } }, "verifier", () => done("rejected"), () => done("resolved"));
    });

  // _handleLoginFailure, with restart timers and cleared intervals captured
  // instead of scheduled or cleared.
  let clearedIntervals;
  let timerCallbacks;
  const handleFailure = () => {
    const timers = [];
    clearedIntervals = [];
    timerCallbacks = [];
    const real = { setTimeout: global.setTimeout, clearInterval: global.clearInterval };
    global.setTimeout = (callback, ms) => {
      timers.push(ms);
      timerCallbacks.push(callback);
      return 0;
    };
    global.clearInterval = (handle) => clearedIntervals.push(handle);
    try {
      adapter._handleLoginFailure();
    } finally {
      global.setTimeout = real.setTimeout;
      global.clearInterval = real.clearInterval;
    }
    return timers;
  };

  it("reports the refused token exchange once and does not restart the adapter", async () => {
    assert.equal(await exchange(403, "Access Denied"), "rejected");
    assert.match(exchanged, /mysmob\.api\.connect\.skoda-auto\.cz\/api\/v1\/authentication\/exchange-authorization-code/);
    assert.deepEqual(handleFailure(), []);
    assert.equal(logs.length, 1);
    assert.equal(logs[0][0], "warn");
    assert.match(logs[0][1], /HTTP 403.*Classic login disabled until the next adapter restart/);
  });

  for (const statusCode of [401, 500]) {
    it(`keeps the 30-min restart for an HTTP ${statusCode} at the token exchange`, async () => {
      assert.equal(await exchange(statusCode, "error"), "rejected");
      assert.equal(adapter.skodaClassicRefused, undefined);
      assert.deepEqual(handleFailure(), [30 * 60 * 1000]);
      assert.ok(logs.some(([level, message]) => level === "error" && message === "Restart Adapter in 30min"));
    });
  }

  it("stops the classic token refresh and a pending re-login after a refusal", async () => {
    const clearedTimeouts = [];
    adapter.refreshTokenInterval = "refresh-interval";
    adapter.reloginTimeout = "relogin-timeout";
    adapter.clearTimeout = (handle) => clearedTimeouts.push(handle);
    await exchange(403, "Access Denied");
    assert.deepEqual(handleFailure(), []);
    assert.ok(clearedIntervals.includes("refresh-interval"));
    assert.deepEqual(clearedTimeouts, ["relogin-timeout"]);
  });

  it("recovers an EU Data Act setup that failed before the refusal", async () => {
    adapter.euDataActSetupError = "Authorize returned HTTP 503";
    await exchange(403, "Access Denied");
    assert.deepEqual(handleFailure(), [30 * 60 * 1000]);
    assert.ok(logs.some(([level, message]) => level === "warn" && message === "MySkoda: EU Data Act setup failed (Authorize returned HTTP 503). Will restart adapter in 30 min."));
  });

  it("leaves a refused EU Data Act login alone after the refusal", async () => {
    adapter.euDataActSetupError = "Login failed: password incorrect (login.errors.password_invalid).";
    await exchange(403, "Access Denied");
    assert.deepEqual(handleFailure(), []);
    assert.ok(logs.some(([level, message]) => level === "error" && message.startsWith("MySkoda: EU Data Act login refused.")));
    assert.equal(adapter.states["info.connection"], false);
  });

  it("does not fall back to the legacy command endpoint after a refusal", async () => {
    let requested = false;
    respond = () => {
      requested = true;
    };
    adapter.skodaClassicRefused = true;
    adapter.skodaApiKeys = {};
    await assert.rejects(adapter.setSkodaESettings("TESTVIN", "charging", "start"));
    assert.equal(requested, false);
    assert.ok(logs.some(([level, message]) => level === "warn" && message === "MySkoda: charging is only available with the classic login."));
  });

  it("neither refreshes the classic token nor restarts after a refusal", async () => {
    let requested = false;
    respond = () => {
      requested = true;
    };
    adapter.skodaClassicRefused = true;
    await assert.rejects(adapter.refreshToken(), /refused/);
    assert.equal(requested, false);
  });

  it("drops a restart that a failed token refresh scheduled before the refusal", async () => {
    respond = (options, callback) => callback(null, { statusCode: 500 }, "error");
    let scheduled;
    const realSetTimeout = global.setTimeout;
    global.setTimeout = (callback) => {
      scheduled = callback;
      return 0;
    };
    try {
      await assert.rejects(adapter.refreshToken());
    } finally {
      global.setTimeout = realSetTimeout;
    }
    let restarted = false;
    adapter.restart = () => {
      restarted = true;
    };
    adapter.skodaClassicRefused = true;
    scheduled();
    assert.equal(restarted, false);
  });

  it("ignores a token refresh answered after the refusal, even with an unreadable body", async () => {
    let answer;
    respond = (options, callback) => {
      answer = callback;
    };
    let restarted = false;
    adapter.restart = () => {
      restarted = true;
    };
    const refresh = adapter.refreshToken();
    adapter.skodaClassicRefused = true;
    answer(null, { statusCode: 200 }, "not json");
    await assert.rejects(refresh, /refused/);
    assert.equal(restarted, false);
  });

  it("drops the 30-min restart of an earlier login failure after a later refusal", async () => {
    await exchange(500, "Internal Server Error");
    assert.deepEqual(handleFailure(), [30 * 60 * 1000]);
    let restarted = false;
    adapter.restart = () => {
      restarted = true;
    };
    adapter.skodaClassicRefused = true;
    timerCallbacks[0]();
    assert.equal(restarted, false);
  });

  it("shares one read of the persisted keys so a parallel poll does not mint a key", async () => {
    let reads = 0;
    let minted = false;
    let usedKey;
    adapter.config.atoken = "valid-token";
    adapter.skodaApi = { listKeys: async () => ({}), mintKey: async () => (minted = true) };
    adapter.getStateAsync = async () => {
      reads++;
      await new Promise((resolve) => setImmediate(resolve));
      return { val: JSON.stringify({ TESTVIN: { key: "persisted-key" } }) };
    };
    adapter._skodaPublicCommand = async (vin, key) => {
      usedKey = key;
      return true;
    };
    const [polled] = await Promise.all([
      adapter.ensureSkodaApiKey("TESTVIN"),
      adapter.setSkodaESettings("TESTVIN", "charging", "start"),
    ]);
    assert.equal(polled, "persisted-key");
    assert.equal(usedKey, "persisted-key");
    assert.equal(minted, false);
    assert.equal(reads, 1);
  });

  it("reports disconnected when EU Data Act already gave up before the refusal", async () => {
    adapter.euDataAct = { authStopped: true };
    await exchange(403, "Access Denied");
    handleFailure();
    assert.equal(adapter.states["info.connection"], false);
  });

  it("uses a persisted public API key for commands after a refusal", async () => {
    let usedKey;
    adapter.skodaClassicRefused = true;
    adapter.skodaApi = {};
    adapter.skodaApiKeysLoaded = false;
    adapter.getStateAsync = async () => ({ val: JSON.stringify({ TESTVIN: { key: "persisted-key" } }) });
    adapter._skodaPublicCommand = async (vin, key) => {
      usedKey = key;
      return true;
    };
    await adapter.setSkodaESettings("TESTVIN", "charging", "start");
    assert.equal(usedKey, "persisted-key");
  });

  it("does not mint a public API key or poll the wallbox with the refused token", async () => {
    let minted = false;
    let wallbox = false;
    adapter.skodaClassicRefused = true;
    adapter.config.atoken = "stale-token";
    adapter.skodaApi = { listKeys: async () => (minted = true), mintKey: async () => (minted = true) };
    adapter.skodaApiKeysLoaded = true;
    adapter.skodaApiKeys = {};
    assert.equal(await adapter.ensureSkodaApiKey("TESTVIN"), null);
    assert.equal(minted, false);
    adapter.vinArray = [];
    adapter.pairedWallbox = true;
    adapter.getWcData = () => {
      wallbox = true;
    };
    adapter.updateStatus();
    assert.equal(wallbox, false);
  });

  it("does not poll the legacy status endpoint after a refusal", async () => {
    let legacy = false;
    adapter.skodaClassicRefused = true;
    adapter.skodaApi = null;
    adapter.getSkodaEStatusLegacy = async () => {
      legacy = true;
    };
    await adapter.getSkodaEStatus("TESTVIN");
    assert.equal(legacy, false);
  });
});

"use strict";

const assert = require("node:assert/strict");

// main.js needs js-controller through adapter-core. A minimal stand-in for the
// Adapter base class is enough to call the EU Data Act poll directly.
const corePath = require.resolve("@iobroker/adapter-core");
const mainPath = require.resolve("../../main.js");

describe("EU Data Act poll on a portal rate limit", () => {
  let createAdapter;
  let adapter;
  let logs;
  const previous = {};

  before(function () {
    // Loading main.js pulls in every dependency; on a cold file cache that can
    // take several seconds.
    this.timeout(30000);
    class Adapter {
      on() {}
      async extendObjectAsync() {}
      async delObjectAsync() {}
      async setStateAsync() {}
      async setStateChangedAsync() {}
    }
    previous.core = require.cache[corePath];
    previous.main = require.cache[mainPath];
    require.cache[corePath] = { id: corePath, filename: corePath, loaded: true, exports: { Adapter } };
    delete require.cache[mainPath];
    createAdapter = require(mainPath);
  });

  after(() => {
    for (const [path, entry] of [[corePath, previous.core], [mainPath, previous.main]]) {
      if (entry) require.cache[path] = entry;
      else delete require.cache[path];
    }
  });

  const rateLimited = (retryAfterMs) => {
    const err = new Error("GET https://portal/list -> HTTP 429 body=Too Many Requests");
    err.status = 429;
    err.retryAfterMs = retryAfterMs;
    return err;
  };

  beforeEach(() => {
    adapter = createAdapter({});
    logs = [];
    adapter.log = {
      debug() {},
      info: (message) => logs.push(["info", message]),
      warn: (message) => logs.push(["warn", message]),
      error: (message) => logs.push(["error", message]),
    };
    adapter.euDataActIdentifiers = { VIN1: "ID1" };
    adapter.euDataActBackoffUntil = {};
  });

  const pausedSeconds = (since) => Math.round((adapter.euDataActBackoffUntil.VIN1 - since) / 1000);

  it("pauses the vehicle for the requested cooldown and does not log an error", async () => {
    let lists = 0;
    adapter.euDataAct = {
      listDatasets: async () => {
        lists++;
        throw rateLimited(120000);
      },
    };
    const since = Date.now();
    await adapter.getEuDataActStatus("VIN1");
    assert.equal(pausedSeconds(since), 120);
    assert.deepEqual(logs, [["info", "EU Data Act: VIN1 portal rate limit (HTTP 429); pausing 120 s."]]);
    // The next poll inside the cooldown leaves the portal alone.
    await adapter.getEuDataActStatus("VIN1");
    assert.equal(lists, 1);
  });

  it("pauses at least one poll and at most an hour", async () => {
    adapter.euDataAct = { listDatasets: async () => { throw rateLimited(null); } };
    let since = Date.now();
    await adapter.getEuDataActStatus("VIN1");
    assert.equal(pausedSeconds(since), 60);

    adapter.euDataActBackoffUntil = {};
    adapter.euDataAct = { listDatasets: async () => { throw rateLimited(5 * 60 * 60 * 1000); } };
    since = Date.now();
    await adapter.getEuDataActStatus("VIN1");
    assert.equal(pausedSeconds(since), 3600);
  });

  it("keeps a metadata cooldown from startup discovery for the first poll", async () => {
    adapter.euDataActIdentifiers = {};
    let metadata = 0;
    adapter.euDataAct = {
      listVehicles: async () => [{ vin: "VIN1" }],
      getMetadata: async () => {
        metadata++;
        throw rateLimited(120000);
      },
    };
    const since = Date.now();
    await adapter.discoverEuDataActVehicles();
    assert.equal(pausedSeconds(since), 120);
    assert.equal(logs.filter(([level]) => level === "warn").length, 0);
    await adapter.getEuDataActStatus("VIN1");
    assert.equal(metadata, 1);
  });

  it("runs only one poll per vehicle at a time", async () => {
    const pending = [];
    adapter.euDataAct = { listDatasets: () => new Promise((resolve) => pending.push(resolve)) };
    const settle = () => new Promise((resolve) => setImmediate(resolve));
    const first = adapter.getEuDataActStatus("VIN1");
    await settle();
    await adapter.getEuDataActStatus("VIN1");
    assert.equal(pending.length, 1);
    pending[0]([]);
    await first;
    const second = adapter.getEuDataActStatus("VIN1");
    await settle();
    assert.equal(pending.length, 2);
    pending[1]([]);
    await second;
  });

  it("classifies a rate limit by its status before any message text", async () => {
    const err = rateLimited(120000);
    err.message = "GET https://portal/list -> HTTP 429 body=No files available";
    adapter.euDataAct = { listDatasets: async () => { throw err; } };
    const since = Date.now();
    await adapter.getEuDataActStatus("VIN1");
    assert.equal(pausedSeconds(since), 120);
  });

  it("backs off on a rate-limited metadata lookup instead of skipping it silently", async () => {
    adapter.euDataActIdentifiers = {};
    adapter.euDataAct = { getMetadata: async () => { throw rateLimited(90000); } };
    const since = Date.now();
    await adapter.getEuDataActStatus("VIN1");
    assert.equal(pausedSeconds(since), 90);
    assert.equal(logs.filter(([level]) => level === "error").length, 0);
  });
});

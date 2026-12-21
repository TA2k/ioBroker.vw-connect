"use strict";

const assert = require("node:assert/strict");
const sinon = require("sinon");
const tibber = require("../../lib/tibber");
const { EuDataActClient } = require("../../lib/euDataAct");

// Load the actual adapter with a minimal adapter-core, as in skodaClassicLogin.
// No controller, credentials or network access are needed for these regressions.
describe("Tibber as an independent vehicle source (#484)", () => {
  let createAdapter;
  let adapter;
  let clock;
  let devices;
  let detail;
  let portal;
  let classic;
  const minute = 60000;

  before(function () {
    this.timeout(30000);
    const core = require.resolve("@iobroker/adapter-core");
    const main = require.resolve("../../main");
    const saved = [require.cache[core], require.cache[main]];
    class Adapter {
      on() {}
      subscribeStates() {}
      extendObject() {}
      async extendObjectAsync() {}
      async delObjectAsync() {}
      setState() {}
    }
    try {
      const mock = new (require("node:module").Module)(core);
      mock.loaded = true;
      mock.exports = { Adapter };
      require.cache[core] = mock;
      delete require.cache[main];
      createAdapter = require(main);
    } finally {
      [core, main].forEach((key, i) => {
        if (saved[i]) require.cache[key] = saved[i];
        else delete require.cache[key];
      });
    }
  });

  beforeEach(() => {
    clock = sinon.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "setInterval", "clearInterval"] });
    adapter = createAdapter({});
    adapter.log = { info: sinon.spy(), warn: sinon.spy(), error: sinon.spy(), debug() {} };
    adapter.config = { type: "id", interval: 5, tibberClientId: "demo", tibberClientSecret: "fixture", tibberInterval: 1 };
    adapter.setState = sinon.spy();
    adapter.getStateAsync = sinon.stub().resolves({ val: "stored" });
    adapter.setStateAsync = sinon.stub().resolves();
    adapter.restart = sinon.spy();
    adapter.json2iob = { parse: sinon.stub().resolves() };
    classic = sinon.stub(adapter, "login").resolves();
    sinon.stub(adapter, "getPersonalData").resolves();
    sinon.stub(adapter, "getVehicles").resolves();
    portal = sinon.stub(EuDataActClient.prototype, "login").resolves();
    sinon.stub(adapter, "discoverEuDataActVehicles").resolves();
    devices = sinon.stub(tibber.TibberClient.prototype, "listVehicles")
      .resolves([{ id: "car", externalId: "vendor:TEST", homeId: "home" }]);
    detail = sinon.stub(tibber.TibberClient.prototype, "getDevice").resolves({
      capabilities: [{ id: "storage.stateOfCharge", value: 63 }, { id: "range.remaining", value: 248000, unit: "m" }],
    });
  });

  afterEach(() => sinon.restore());

  // onReady starts each source independently. Drain their promises without
  // depending on which service happens to respond first.
  async function start(config = {}) {
    Object.assign(adapter.config, config);
    await adapter.onReady();
    await clock.tickAsync(0);
  }

  function connected(expected) {
    assert.deepEqual(adapter.setState.withArgs("info.connection").lastCall.args, ["info.connection", expected, true]);
  }

  it("uses the stored Tibber token without starting either manufacturer login", async () => {
    await start();
    assert.ok(detail.calledOnceWith("home", "car"));
    assert.ok(adapter.json2iob.parse.calledWith("TEST.statustibber", sinon.match({ soc: 63, rangeKm: 248 })));
    assert.ok(adapter.json2iob.parse.calledWith("TEST.statustibber.rawData"));
    assert.ok(!classic.called && !portal.called);
    connected(true);
  });

  const manufacturer = { user: "fixture", password: "fixture" };
  const withoutTibber = { tibberClientId: "", tibberClientSecret: "" };

  it("does not start any source with incomplete credentials", async () => {
    await start({ tibberClientSecret: " " });
    assert.ok(!devices.called && !classic.called && !portal.called);
    assert.ok(adapter.log.warn.called);
    connected(false);
  });

  it("leaves an unpaired OAuth client waiting for the first callback", async () => {
    adapter.getStateAsync.resolves(null);
    await start();
    assert.ok(!devices.called && !portal.called && !classic.called);
    assert.ok(adapter.log.info.calledWithMatch(/no refresh token/));
    connected(false);
  });

  it("keeps the portal-only path independent of Tibber", async () => {
    await start({ ...manufacturer, ...withoutTibber });
    assert.ok(!devices.called && !classic.called && portal.calledOnce);
    connected(true);
    adapter.euDataAct.onAuthStop();
    connected(false);
  });

  it("does not disable a successful classic login on Tibber failure", async () => {
    devices.rejects(new Error("offline"));
    await start({ ...manufacturer, type: "skodae", tibberClientId: "test" });
    assert.ok(classic.calledOnce);
    adapter.euDataAct.onAuthStop();
    connected(true);
  });

  it("keeps Tibber online when the portal session expires, then detects a total outage", async () => {
    await start({ ...manufacturer, type: "audietron" });
    adapter.euDataAct.onAuthStop();
    connected(true);
    detail.rejects(new Error("offline"));
    await clock.tickAsync(minute);
    connected(false);
    detail.resolves({ capabilities: [] });
    await clock.tickAsync(minute);
    connected(true);
  });

  it("does not count a constructed client as a connection", async () => {
    devices.rejects(new Error("offline"));
    await start(manufacturer);
    connected(true);
    adapter.euDataAct.onAuthStop();
    connected(false);
  });

  it("retries failed or empty discovery and caches the successful list", async () => {
    devices.onFirstCall().rejects(new Error("timeout"));
    devices.onSecondCall().resolves([]);
    await start();
    connected(false);
    await clock.tickAsync(minute);
    connected(false);
    await clock.tickAsync(2 * minute);
    connected(true);
    assert.equal(devices.callCount, 3);
    assert.equal(detail.callCount, 2);
  });

  it("keeps the working vehicle when a sibling fails", async () => {
    devices.resolves([{ id: "one" }, { id: "two" }]);
    detail.onFirstCall().rejects(new Error("offline"));
    await start();
    connected(true);
    assert.ok(adapter.json2iob.parse.calledWith("two.statustibber"));
  });

  it("does not overlap slow requests or reconnect after unloading", async () => {
    const pending = sinon.promise();
    detail.returns(pending);
    await start();
    await clock.tickAsync(3 * minute);
    assert.ok(detail.calledOnce);
    adapter.onUnload(() => {});
    pending.resolve({ capabilities: [] });
    await clock.tickAsync(3 * minute);
    connected(false);
    assert.ok(detail.calledOnce && !adapter.json2iob.parse.called);
    assert.equal(clock.countTimers(), 0);
  });

  it("retries only the failed portal if Tibber succeeds after the portal failed", async () => {
    const pending = sinon.promise();
    devices.onFirstCall().returns(pending);
    portal.onFirstCall().rejects(new Error("HTTP 503"));
    await start(manufacturer);
    connected(false);
    pending.resolve([{ id: "car" }]);
    await clock.tickAsync(30 * minute);
    assert.ok(portal.calledTwice && !adapter.restart.called);
    assert.ok(devices.calledOnce);
    connected(true);
  });

  it("still restarts for a transient portal failure without a working Tibber source", async () => {
    portal.rejects(new Error("HTTP 503"));
    devices.rejects(new Error("offline"));
    await start(manufacturer);
    await clock.tickAsync(30 * minute);
    assert.ok(adapter.restart.calledOnce);
    connected(false);
  });

  it("never retries a rejected portal password or drops a working Tibber session", async () => {
    const pending = sinon.promise();
    portal.returns(pending);
    await start(manufacturer);
    connected(true);
    pending.reject(new Error("login failed"));
    await clock.tickAsync(31 * minute);
    assert.ok(portal.calledOnce && !adapter.restart.called);
    connected(true);
  });

  it("isolates a classic login retry and releases the timers on unload", async () => {
    classic.onFirstCall().rejects(new Error("offline"));
    await start({ ...manufacturer, type: "skodae" });
    await clock.tickAsync(30 * minute);
    assert.ok(classic.calledTwice && !adapter.restart.called);
    connected(true);
    adapter.onUnload(() => {});
    assert.equal(clock.countTimers(), 0);
    connected(false);
  });

  it("accepts a pasted callback once and persists the token before clearing the code", async () => {
    const exchange = sinon.stub(tibber, "exchangeCode").resolves({ refresh_token: "issued" });
    const callback = "http://localhost/?code=one%2Btwo&state=iobroker";
    adapter.getStateAsync.resolves(null);
    adapter.getForeignObjectAsync = sinon.stub().resolves({ native: { tibberCode: callback } });
    adapter.setForeignObjectAsync = sinon.stub().resolves();
    await start({ tibberCode: callback });
    assert.ok(exchange.calledOnceWith("demo", "fixture", "one+two"));
    assert.ok(adapter.setStateAsync.calledWith("info.tibberRefreshToken", "issued", true));
    sinon.assert.callOrder(adapter.setStateAsync, adapter.setForeignObjectAsync, devices);
    assert.equal(adapter.setForeignObjectAsync.firstCall.args[1].native.tibberCode, "");
    connected(true);
  });

  it("keeps the portal connected if a pasted code was already consumed", async () => {
    sinon.stub(tibber, "exchangeCode").rejects(new Error("invalid grant"));
    await start({ ...manufacturer, tibberCode: "used" });
    assert.ok(!devices.called && !adapter.setStateAsync.called);
    connected(true);
  });

  it("does not keep submitting a rejected refresh token", async () => {
    devices.rejects(Object.assign(new Error("rejected"), { authRejected: true }));
    await start();
    await clock.tickAsync(10 * minute);
    assert.ok(devices.calledOnce && !adapter.restart.called);
    assert.ok(adapter.log.warn.calledWithMatch(/authorize again/));
    connected(false);
  });

  it("does not submit an OAuth error URL as an authorization code", async () => {
    const exchange = sinon.stub(tibber, "exchangeCode");
    adapter.getStateAsync.resolves(null);
    await start({ tibberCode: "http://localhost/?error=access_denied" });
    assert.ok(!exchange.called && !devices.called);
    connected(false);
  });

  it("keeps classic-only configuration working with a partial Tibber setup", async () => {
    await start({ ...manufacturer, type: "skodae", tibberClientSecret: "" });
    assert.ok(classic.calledOnce && portal.calledOnce && !devices.called);
    connected(true);
  });
});

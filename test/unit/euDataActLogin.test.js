"use strict";

const assert = require("node:assert/strict");
const http = require("node:http");
const { once } = require("node:events");
const { EuDataActClient } = require("../../lib/euDataAct");
const { main, runFlow, createLogger, traceHttp } = require("../../tools/test_login");

describe("EU Data Act login diagnostics", () => {
  let server;
  let baseUrl;
  let events;
  let client;
  let limited;
  let sleeps;

  beforeEach(async () => {
    events = [];
    limited = [];
    sleeps = [];
    server = http.createServer((req, res) => {
      if (req.url === "/limited") {
        const next = limited.shift();
        if (next) {
          res.writeHead(429, next.retryAfter == null ? {} : { "Retry-After": next.retryAfter });
          res.end("Too Many Requests");
        } else {
          res.end(JSON.stringify({ ok: true }));
        }
      } else if (req.url === "/start") {
        res.writeHead(302, { Location: "/middle?code=secret", "Set-Cookie": "session=active; Path=/" });
        res.end();
      } else if (req.url.startsWith("/middle")) {
        res.writeHead(303, { Location: "/final" });
        res.end();
      } else if (req.url === "/final") {
        res.end(JSON.stringify({ method: req.method, cookie: req.headers.cookie }));
      } else if (req.url === "/binary") {
        res.end(Buffer.from([0, 1, 2, 255]));
      } else if (req.url === "/disconnect") {
        req.socket.destroy();
      } else if (req.url === "/slow") {
        // Let the client's timeout end this request.
      } else {
        res.writeHead(503);
        res.end("Unavailable");
      }
    });
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    baseUrl = `http://127.0.0.1:${server.address().port}`;
    client = new EuDataActClient({
      email: "test@example.com",
      password: "test-password",
      trace: (event) => events.push(event),
      timeout: 1000,
    });
    client._sleep = async (ms) => {
      sleeps.push(ms);
    };
  });

  afterEach(async () => {
    const closed = new Promise((resolve, reject) => server.close((err) => err ? reject(err) : resolve()));
    server.closeAllConnections();
    await closed;
  });

  for (const method of ["GET", "POST"]) {
    it(`traces every ${method} redirect and preserves normal cookies and method changes`, async () => {
      const result = method === "POST"
        ? await client._postForm(`${baseUrl}/start`, { email: client.email, password: client.password })
        : await client._getText(`${baseUrl}/start`);
      assert.equal(result.status, 200);
      assert.deepEqual(JSON.parse(result.body), { method: "GET", cookie: "session=active" });
      const responses = events.filter((event) => event.statusCode);
      assert.deepEqual(responses.map((event) => event.statusCode), [302, 303, 200]);
      assert.deepEqual(responses.map((event) => event.method), [method, "GET", "GET"]);
      assert.deepEqual(responses.map((event) => event.url), [
        `${baseUrl}/start`, `${baseUrl}/middle?code=secret`, `${baseUrl}/final`,
      ]);
      assert.equal(responses[0].location, "/middle?code=secret");
      assert.ok(responses.every((event) => event.elapsedMs >= 0));
      assert.equal(events.filter((event) => !event.statusCode).length, 3);
      assert.ok(!JSON.stringify(events).includes(client.password));
    });
  }

  it("traces binary downloads and HTTP failures", async () => {
    const result = await client._getBuffer(`${baseUrl}/binary`);
    assert.deepEqual(result.body, Buffer.from([0, 1, 2, 255]));
    await assert.rejects(client._getJson(`${baseUrl}/failure`), /HTTP 503/);
    assert.deepEqual(events.filter((event) => event.statusCode).map((event) => event.statusCode), [200, 503]);
  });

  it("traces network failures and propagates them", async () => {
    await assert.rejects(client._getText(`${baseUrl}/disconnect`), { code: "ECONNRESET" });
    assert.equal(events.at(-1).errorCode, "ECONNRESET");
    assert.equal(events.at(-1).url, `${baseUrl}/disconnect`);
  });

  it("times out without reporting success", async () => {
    client.timeout = 30;
    await assert.rejects(client._getText(`${baseUrl}/slow`), (err) => /ECONNABORTED|ETIMEDOUT|TIMEDOUT/.test(err.code));
    assert.match(events.at(-1).errorCode, /ECONNABORTED|ETIMEDOUT|TIMEDOUT/);
  });

  it("keeps tracing optional for the adapter", async () => {
    client.trace = undefined;
    const result = await client._getText(`${baseUrl}/final`);
    assert.equal(result.status, 200);
    assert.deepEqual(events, []);
  });

  it("redacts credentials, URL query values, fragments and error body snippets", () => {
    const output = [];
    const log = createLogger(["user@example.com", "secret-password"], (line) => output.push(line));
    traceHttp(log, {
      method: "POST",
      url: "https://user:pass@example.com/auth?code=secret-code&hmac=secret-hmac#secret-fragment",
      statusCode: 302,
      location: "/login?token=secret-token",
      elapsedMs: 10,
    });
    log.debug("user@example.com secret-password user%40example.com");
    log.error("GET https://example.com/api -> HTTP 500 body=private response");
    const text = output.join("\n");
    assert.match(text, /TRACE POST https:\/\/example.com\/auth\?code=REDACTED&hmac=REDACTED#REDACTED -> HTTP 302/);
    assert.match(text, /Location: https:\/\/example.com\/login\?token=REDACTED/);
    for (const secret of ["user:", "pass@", "secret-", "user@example.com", "user%40example.com", "private response"]) {
      assert.ok(!text.includes(secret), secret);
    }
  });

  it("waits out a short Retry-After once and repeats the request", async () => {
    limited = [{ retryAfter: "2" }];
    assert.deepEqual(await client._getJson(`${baseUrl}/limited`), { ok: true });
    assert.deepEqual(sleeps, [2000]);
    assert.deepEqual(events.filter((event) => event.statusCode).map((event) => event.statusCode), [429, 200]);
  });

  it("repeats a rate-limited request at most once", async () => {
    limited = [{ retryAfter: "1" }, { retryAfter: "1" }];
    await assert.rejects(client._getJson(`${baseUrl}/limited`), (err) => err.status === 429 && err.retryAfterMs === 1000);
    assert.deepEqual(sleeps, [1000]);
  });

  it("hands a long or missing Retry-After to the caller without waiting", async () => {
    limited = [{ retryAfter: "120" }];
    await assert.rejects(client._getJson(`${baseUrl}/limited`), (err) => err.status === 429 && err.retryAfterMs === 120000);
    limited = [{ retryAfter: null }];
    await assert.rejects(client._getJson(`${baseUrl}/limited`), (err) => err.status === 429 && err.retryAfterMs === null);
    assert.deepEqual(sleeps, []);
  });
});

describe("parseRetryAfter", () => {
  const { parseRetryAfter } = require("../../lib/euDataAct")._internal;
  const now = Date.parse("2026-12-19T12:00:00Z");

  it("reads delay seconds and HTTP dates", () => {
    assert.equal(parseRetryAfter("5", now), 5000);
    assert.equal(parseRetryAfter(" 30 ", now), 30000);
    assert.equal(parseRetryAfter("Sat, 19 Dec 2026 12:00:10 GMT", now), 10000);
  });

  it("never returns less than one second", () => {
    assert.equal(parseRetryAfter("0", now), 1000);
    assert.equal(parseRetryAfter("Sat, 19 Dec 2026 11:00:00 GMT", now), 1000);
  });

  it("rejects absent, negative and unparseable values", () => {
    for (const value of [undefined, null, "", "-5", "1.5", "-1.5", "+5", "soon"]) {
      assert.equal(parseRetryAfter(value, now), null, String(value));
    }
  });
});

describe("EU Data Act login callback completion", () => {
  const portal = "https://eu-data-act.vwgroup-datahub.com";
  const idp = "https://identity.vwgroup.io";
  const identifierPath = "/signin-service/v1/test/login/identifier";
  const authenticatePath = "/signin-service/v1/test/login/authenticate";
  const apiPath = "/proxy_api/consent/me/vehicles";
  let server;
  let client;
  let requests;
  let events;
  let logs;
  let fixture;
  let flowPosts;

  beforeEach(async () => {
    requests = [];
    events = [];
    logs = [];
    flowPosts = [];
    fixture = {
      location: `${portal}/content/euda/de/en/user.html`,
      cookies: ["access_token=fixture-token; Path=/; Secure; HttpOnly"],
      status: 302,
      idpLocation: `${portal}/login?state=fixture-state&code=fixture-code`,
      apiFailures: 0,
      auth0Pages: [],
      repeatMarketing: false,
      portalRetryAfter: null,
    };
    const form = (action) =>
      `<form action="${action}"><input name="hmac" value="fixture-hmac">` +
      "<input name=\"_csrf\" value=\"fixture-csrf\"></form>";
    const auth0PageUrl = (page) =>
      `${idp}/v2/login/ui/${page.type === "marketing" ? "marketing-consent" : page.type}?relayState=fixture-relay`;
    // Every page carries its own transaction values, like the identity server.
    const pageId = (page) => page.type + (page.mdKey || "");
    // Auth0 interstitials are SPAs: no form fields in the HTML, the
    // transaction values only exist in window._IDK.Data.
    const auth0PageHtml = (page) => {
      const data = { page: page.type, state: `st-${pageId(page)}`, relayStateToken: `rs-${pageId(page)}` };
      if (page.countryCode) data.countryCode = page.countryCode;
      if (page.countryOfResidence) data.countryOfResidence = page.countryOfResidence;
      if (page.type === "consent") data.scopes = (page.scopes || ["profile", "cars"]).map((id) => ({ id, title: id }));
      if (page.type === "marketing") {
        Object.assign(data, {
          mdKey: page.mdKey,
          mdLanguage: "en",
          channels: [
            { channelId: "email", channelType: "BOUND_TO_BASIC_AGREEMENT" },
            { channelId: "sms", channelType: "NOT_USED" },
          ],
        });
      }
      return `<html><script>window._IDK = ${JSON.stringify({ Data: data })};</script></html>`;
    };
    const auth0Submit = (url, form, res) => {
      flowPosts.push({ path: url.pathname + url.search, form: Object.fromEntries(form) });
      const page = fixture.auth0Pages[0];
      // The identity server answers 500 when the transaction fields are missing.
      if (!page || form.get("state") !== `st-${pageId(page)}` || form.get("relayState") !== `rs-${pageId(page)}`) {
        res.writeHead(500);
        return res.end("Internal");
      }
      if (!fixture.repeatMarketing) fixture.auth0Pages.shift();
      const next = fixture.auth0Pages[0];
      // /skip shows the next marketing consent of a chain directly (HTTP 200).
      if (url.pathname.endsWith("/skip") && next && next.type === "marketing") {
        return res.end(auth0PageHtml(next));
      }
      res.writeHead(303, { Location: next ? auth0PageUrl(next) : fixture.idpLocation });
      return res.end();
    };
    server = http.createServer((req, res) => {
      const url = new URL(req.url, `https://${req.headers.host}`);
      requests.push({ method: req.method, url: url.href, cookie: req.headers.cookie });
      const redirect = (location) => {
        res.writeHead(302, { Location: location });
        res.end();
      };
      if (req.method === "POST" && url.pathname.startsWith("/v2/login/ui/")) {
        let raw = "";
        req.on("data", (chunk) => (raw += chunk));
        req.on("end", () => auth0Submit(url, new URLSearchParams(raw), res));
        return;
      }
      switch (url.pathname) {
        case "/services/redirect/authentication": {
          if (fixture.portalRetryAfter) {
            res.writeHead(429, { "Retry-After": fixture.portalRetryAfter });
            return res.end("Too Many Requests");
          }
          const brand = url.searchParams.get("brand");
          const target = new URL(client.buildAuthorizeUrl());
          if (["AUDI", "SKODA", "BENTLEY"].includes(brand)) {
            target.host = "group.identity.vwgroup.io";
            target.pathname = "/authorize";
            target.searchParams.set("nonce", "fixture-nonce");
            res.setHeader("Set-Cookie", "login_nonce=fixture-nonce; Path=/; Secure; HttpOnly");
          }
          if (fixture.modifyTarget) fixture.modifyTarget(target);
          const landing = new URL("redirect.html", req.headers.referer);
          landing.searchParams.set("redirect", target.href);
          return redirect(landing.href);
        }
        case "/authorize":
          return redirect("https://group.identity.vwgroup.io/u/login?state=fixture");
        case "/u/login":
          if (req.method === "POST") {
            return redirect(fixture.auth0Pages.length ? auth0PageUrl(fixture.auth0Pages[0]) : fixture.idpLocation);
          }
          res.end('<form action="/u/login"><input name="state" value="fixture"></form>');
          return;
        case "/oidc/v1/authorize":
          return redirect(`${idp}${identifierPath}`);
        case identifierPath:
          res.end(form(req.method === "POST" ? authenticatePath : identifierPath));
          return;
        case authenticatePath:
          return redirect(`${idp}/oidc/v1/oauth/sso`);
        case "/oidc/v1/oauth/sso":
          return redirect(`${idp}/oidc/v1/oauth/client/callback/success`);
        case "/oidc/v1/oauth/client/callback/success":
          return redirect(fixture.idpLocation);
        case "/login":
          return redirect("/services/callbacklogin?state=fixture-state&code=fixture-code");
        case "/services/callbacklogin":
          if (fixture.location) res.setHeader("Location", fixture.location);
          if (fixture.cookies.length) res.setHeader("Set-Cookie", fixture.cookies);
          res.statusCode = fixture.status;
          res.end();
          return;
        case apiPath:
          if (fixture.apiFailures > 0) {
            fixture.apiFailures--;
            res.writeHead(403);
          }
          res.end("[]");
          return;
        case "/v2/login/ui/country":
        case "/v2/login/ui/terms-and-conditions":
        case "/v2/login/ui/consent":
        case "/v2/login/ui/marketing-consent": {
          const page = fixture.auth0Pages[0];
          if (page.status) res.statusCode = page.status;
          res.end(auth0PageHtml(page));
          return;
        }
        case "/signin-service/v1/consent/fixture":
          res.end("<div class=\"consent-screen\">Allow or deny</div>");
          return;
        case "/signin-service/v1/error":
          res.end("Authentication failed");
          return;
        case "/error":
        case "/landing":
          res.end("Landing page");
          return;
        default:
          // The user pages are deliberately unavailable. Login must not need them.
          res.writeHead(503);
          res.end("User page unavailable");
      }
    });
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    const log = createLogger([], (line) => logs.push(line));
    client = new EuDataActClient({
      email: "test@example.com",
      password: "test-password",
      log,
      trace: (event) => {
        events.push(event);
        traceHttp(log, event);
      },
      timeout: 1000,
    });
    // Route transport to the fixture while retaining the real HTTPS URLs for
    // redirect decisions and Secure/domain/path cookie handling (now done in
    // the client's own loop). A custom axios adapter forwards each hop to the
    // local server; the logical https host is sent as Host so the fixture
    // reconstructs the real URL it records.
    client._http.defaults.adapter = (config) =>
      new Promise((resolve, reject) => {
        const u = new URL(config.url);
        const headers =
          config.headers && typeof config.headers.toJSON === "function"
            ? config.headers.toJSON()
            : { ...(config.headers || {}) };
        headers.host = u.host;
        const proxyReq = http.request(
          {
            hostname: "127.0.0.1",
            port: server.address().port,
            method: (config.method || "GET").toUpperCase(),
            path: u.pathname + u.search,
            headers,
            agent: false,
          },
          (res) => {
            const chunks = [];
            res.on("data", (chunk) => chunks.push(chunk));
            res.on("end", () => {
              const buf = Buffer.concat(chunks);
              resolve({
                data: config.responseType === "arraybuffer" ? buf : buf.toString("utf8"),
                status: res.statusCode,
                statusText: res.statusMessage || "",
                headers: res.headers,
                config,
                request: proxyReq,
              });
            });
          },
        );
        proxyReq.on("error", reject);
        if (config.data) proxyReq.write(config.data);
        proxyReq.end();
      });
  });

  afterEach(async () => {
    const closed = new Promise((resolve, reject) => server.close((err) => err ? reject(err) : resolve()));
    server.closeAllConnections();
    await closed;
  });

  function assertNoUserPageRequests() {
    assert.ok(!requests.some((entry) => new URL(entry.url).pathname.endsWith("/user.html")));
    assert.ok(!events.some((event) => new URL(event.url).pathname.endsWith("/user.html")));
  }

  for (const brand of ["AUDI", "SKODA", "BENTLEY", "VOLKSWAGEN_PASSENGER_CARS", "VOLKSWAGEN_COMMERCIAL_VEHICLES", "SEAT", "CUPRA"]) {
    it(`uses the portal redirect and preserves callback cookies for ${brand}`, async () => {
      client.brand = brand;
      await client.login();
      const start = new URL(requests[0].url);
      assert.equal(start.searchParams.get("brand"), brand);
      assert.equal(start.searchParams.get("method"), "login");
      const group = ["AUDI", "SKODA", "BENTLEY"].includes(brand);
      const auth = new URL(requests[1].url);
      assert.equal(auth.origin, group ? "https://group.identity.vwgroup.io" : idp);
      assert.equal(auth.searchParams.get("nonce"), group ? "fixture-nonce" : null);
      assert.equal(requests[1].cookie, undefined);
      if (group) assert.match(requests.at(-1).cookie, /login_nonce=fixture-nonce/);
    });
  }

  for (const [field, change] of [
    ["host", url => { url.host = "example.invalid"; }],
    ["nonce", url => url.searchParams.set("nonce", "wrong")],
    ["missing nonce", url => url.searchParams.delete("nonce")],
    ["redirect URI", url => url.searchParams.set("redirect_uri", "https://example.invalid/")],
    ["duplicate state", url => url.searchParams.append("state", "other")],
  ]) {
    it(`rejects an invalid ${field} before requesting the sign-in form`, async () => {
      client.brand = "SKODA";
      fixture.modifyTarget = change;
      await assert.rejects(client.login(), /EU Data Act/);
      assert.equal(requests.length, 1);
      assert.equal(client._loggedIn, false);
    });
  }

  it("completes both portal callbacks, stores the cookie, and goes directly to the API", async () => {
    await client.login();
    assert.equal(client._loggedIn, true);
    assert.deepEqual(requests.map((entry) => [entry.method, new URL(entry.url).pathname]), [
      ["GET", "/services/redirect/authentication"],
      ["GET", "/oidc/v1/authorize"],
      ["GET", identifierPath],
      ["POST", identifierPath],
      ["POST", authenticatePath],
      ["GET", "/oidc/v1/oauth/sso"],
      ["GET", "/oidc/v1/oauth/client/callback/success"],
      ["GET", "/login"],
      ["GET", "/services/callbacklogin"],
    ]);
    const callback = events.at(-1);
    assert.equal(callback.statusCode, 302);
    assert.equal(callback.location, fixture.location);
    assert.match(callback.url, /\/services\/callbacklogin\?/);
    assert.match(logs.join("\n"), /callback completed \(HTTP 302\).*intentionally skipped/);
    assert.ok(!logs.join("\n").includes("fixture-token"));

    assert.deepEqual(await client.listVehicles(), []);
    assert.equal(new URL(requests.at(-1).url).pathname, apiPath);
    assert.equal(requests.at(-1).cookie, "access_token=fixture-token");
    assert.equal(requests.length, 10);
    assertNoUserPageRequests();
  });

  for (const location of [
    "/content/euda/de/en/user.html",
    "/de/en/user.html",
    `${portal}/es/es/user.html`,
    "../content/euda/es/es/user.html",
  ]) {
    it(`stops before the localized destination ${location}`, async () => {
      fixture.location = location;
      client.country = "es";
      client.language = "es";
      await client.login();
      assert.equal(client._loggedIn, true);
      assert.equal(new URL(requests.at(-1).url).pathname, "/services/callbacklogin");
      assertNoUserPageRequests();
    });
  }

  for (const status of [301, 303, 307, 308]) {
    it(`accepts a completed callback with HTTP ${status} without following it`, async () => {
      fixture.status = status;
      await client.login();
      assert.equal(client._loggedIn, true);
      assert.equal(events.at(-1).statusCode, status);
      assertNoUserPageRequests();
    });
  }

  for (const [description, cookies] of [
    ["missing", []],
    ["empty", ["access_token=; Path=/; Secure"]],
    ["expired", ["access_token=fixture-token; Path=/; Secure; Expires=Thu, 01 Jan 1970 00:00:00 GMT"]],
    ["wrong path", ["access_token=fixture-token; Path=/services; Secure"]],
    ["wrong domain", ["access_token=fixture-token; Path=/; Domain=identity.vwgroup.io; Secure"]],
  ]) {
    it(`rejects a ${description} API cookie and leaves login state false`, async () => {
      client._loggedIn = true;
      fixture.cookies = cookies;
      await assert.rejects(client.login(), /usable access_token cookie/);
      assert.equal(client._loggedIn, false);
      assert.equal(new URL(requests.at(-1).url).pathname, "/services/callbacklogin");
      assertNoUserPageRequests();
    });
  }

  for (const failedLogin of [true, false]) {
    it(`stops polling after a rejected ${failedLogin ? "login" : "renewed session"}`, async () => {
      let stops = 0;
      client.onAuthStop = () => stops++;
      await client.login();
      fixture.apiFailures = 2;
      if (failedLogin) fixture.cookies = ["access_token=; Path=/; Secure; Max-Age=0"];
      await assert.rejects(client.listVehicles(), /access_token|HTTP 403/);
      const count = requests.length;
      await assert.rejects(client.listVehicles(), /paused/);
      assert.equal(requests.length, count);
      assert.equal(stops, 1);
    });
  }

  it("keeps polling alive when the session renewal is rate limited", async () => {
    let stops = 0;
    client.onAuthStop = () => stops++;
    await client.login();
    fixture.apiFailures = 1;
    fixture.portalRetryAfter = "120";
    await assert.rejects(client.listVehicles(), (err) => err.status === 429 && err.retryAfterMs === 120000);
    assert.equal(stops, 0);
    assert.equal(client.authStopped, false);
    // Once the portal lets logins through again, the next poll renews the session.
    fixture.portalRetryAfter = null;
    assert.deepEqual(await client.listVehicles(), []);
    assert.equal(client._loggedIn, true);
  });

  it("preserves the same completion boundary during automatic reauthentication", async () => {
    await client.login();
    fixture.apiFailures = 1;
    fixture.cookies = ["access_token=refreshed-fixture-token; Path=/; Secure; HttpOnly"];
    assert.deepEqual(await client.listVehicles(), []);
    assert.equal(requests.filter((entry) => new URL(entry.url).pathname === "/oidc/v1/authorize").length, 2);
    assert.equal(requests.at(-1).cookie, "access_token=refreshed-fixture-token");
    assert.equal(client._loggedIn, true);
    assertNoUserPageRequests();
  });

  it("does not treat an IDP redirect directly to user.html as completed authentication", async () => {
    fixture.idpLocation = fixture.location;
    await assert.rejects(client.login(), /HTTP 503/);
    assert.equal(client._loggedIn, false);
    assert.ok(requests.some((entry) => entry.url === fixture.location));
  });

  for (const target of [
    "https://example.com/landing",
    "https://eu-data-act.drivesomethinggreater.com.example.com/landing",
    "http://eu-data-act.drivesomethinggreater.com/landing",
  ]) {
    it(`does not accept a callback to a different origin: ${target}`, async () => {
      fixture.location = target;
      await assert.rejects(client.login(), /Login did not complete/);
      assert.equal(client._loggedIn, false);
      assert.equal(events.at(-1).url, target);
    });
  }

  it("retains consent and incorrect-password diagnostics", async () => {
    fixture.idpLocation = `${idp}/signin-service/v1/consent/fixture`;
    await assert.rejects(client.login(), /consent screen is blocking the login/);
    fixture.idpLocation = `${idp}/signin-service/v1/error?error=login.errors.password_invalid`;
    await assert.rejects(client.login(), /password incorrect/);
    assert.equal(client._loggedIn, false);
    assertNoUserPageRequests();
  });

  it("does not accept portal error pages as completion", async () => {
    fixture.location = "/error";
    await assert.rejects(client.login(), /Login failed/);
    assert.equal(client._loggedIn, false);
  });

  it("rejects callback HTTP failures and unfinished redirects even with a cookie", async () => {
    fixture.status = 500;
    await assert.rejects(client.login(), /HTTP 500/);
    fixture.status = 302;
    fixture.location = null;
    await assert.rejects(client.login(), /Login did not complete/);
    assert.equal(client._loggedIn, false);
    assertNoUserPageRequests();
  });

  it("preserves a successful non-redirect landing, but still requires the API cookie", async () => {
    fixture.status = 200;
    fixture.location = null;
    await client.login();
    assert.equal(client._loggedIn, true);
    fixture.cookies = ["access_token=; Path=/; Secure; Max-Age=0"];
    await assert.rejects(client.login(), /usable access_token cookie/);
    assert.equal(client._loggedIn, false);
    assertNoUserPageRequests();
  });

  it("submits each Auth0 interstitial with the values of its own _IDK data", async () => {
    client.brand = "SKODA";
    fixture.auth0Pages = [
      { type: "country", countryCode: "at" },
      { type: "terms-and-conditions", countryOfResidence: "DE", countryCode: "at" },
      { type: "consent", scopes: ["cars"] },
      { type: "marketing", mdKey: "KEY-A" },
      { type: "marketing", mdKey: "KEY-B" },
    ];
    await client.login();
    assert.equal(client._loggedIn, true);
    const skip = (key) => ({
      path: "/v2/login/ui/marketing-consent/skip",
      form: {
        channelemail: "true", channelsms: "not_used",
        state: `st-marketing${key}`, relayState: `rs-marketing${key}`, mdKey: key, mdLanguage: "en",
      },
    });
    assert.deepEqual(flowPosts, [
      { path: "/v2/login/ui/country", form: { state: "st-country", relayState: "rs-country", decision: "allow", countryOfResidence: "AT" } },
      {
        path: "/v2/login/ui/terms-and-conditions",
        form: { state: "st-terms-and-conditions", relayState: "rs-terms-and-conditions", decision: "allow", countryOfResidence: "DE" },
      },
      { path: "/v2/login/ui/consent", form: { state: "st-consent", relayState: "rs-consent", decision: "allow", consentedScopes: "cars" } },
      skip("KEY-A"),
      skip("KEY-B"),
    ]);
    assertNoUserPageRequests();
  });

  it("reports an HTTP error on an Auth0 interstitial instead of a layout change", async () => {
    client.brand = "SKODA";
    fixture.auth0Pages = [{ type: "consent", status: 503 }];
    await assert.rejects(client.login(), /HTTP 503/);
    assert.equal(flowPosts.length, 0);
    assert.equal(client._loggedIn, false);
  });

  it("gives up when an Auth0 marketing consent page repeats unchanged", async () => {
    client.brand = "SKODA";
    fixture.auth0Pages = [{ type: "marketing", mdKey: "KEY-A" }];
    fixture.repeatMarketing = true;
    await assert.rejects(client.login(), /Login did not complete/);
    assert.equal(flowPosts.length, 1);
    assert.equal(client._loggedIn, false);
  });
});

describe("standalone EU Data Act flow", () => {
  const vin = "WVW00000000000001";
  const anotherVin = "WVW00000000000002";
  let client;
  let log;
  let calls;

  beforeEach(() => {
    calls = [];
    log = createLogger([], () => {});
    client = {
      async login() { calls.push(["login"]); },
      async listVehicles() { calls.push(["vehicles"]); return [{ vin }, { vin: anotherVin }]; },
      async getMetadata(selectedVin) { calls.push(["metadata", selectedVin]); return { Identifier: "subscription" }; },
      async listDatasets(selectedVin, identifier) {
        calls.push(["list", selectedVin, identifier]);
        return [
          { name: "new.zip", createdOn: "2026-10-02T09:00:00Z" },
          { name: "old.zip", createdOn: "2026-10-01T09:00:00Z" },
          { name: "latest_no_content_found.zip", createdOn: "2026-10-02T10:00:00Z" },
        ];
      },
      async downloadDataset(...args) {
        calls.push(["download", ...args]);
        return { json: { vin, Data: [{ key: "soc", value: 50 }] }, fileName: "data.json", byteSize: 123 };
      },
    };
  });

  it("uses the regular client methods and downloads the newest real dataset", async () => {
    assert.equal(await runFlow(client, log), 0);
    assert.deepEqual(calls, [
      ["login"], ["vehicles"], ["metadata", vin],
      ["list", vin, "subscription"], ["download", vin, "subscription", "new.zip"],
    ]);
  });

  it("supports selecting a VIN", async () => {
    assert.equal(await runFlow(client, log, anotherVin), 0);
    assert.deepEqual(calls.at(-1), ["download", anotherVin, "subscription", "new.zip"]);
  });

  it("rejects login failures and stops before calling APIs", async () => {
    client.login = async () => { throw new Error("Login rejected"); };
    await assert.rejects(runFlow(client, log), /Login rejected/);
    assert.deepEqual(calls, []);
  });

  it("rejects missing vehicles and unknown VINs", async () => {
    await assert.rejects(runFlow(client, log, "unknown"), /was not returned/);
    client.listVehicles = async () => [];
    await assert.rejects(runFlow(client, log), /No vehicles/);
  });

  it("returns 2 when a subscription is missing", async () => {
    client.getMetadata = async () => ({});
    assert.equal(await runFlow(client, log), 2);
    assert.ok(!calls.some(([method]) => method === "list" || method === "download"));
  });

  for (const datasets of [[], [{ name: "snapshot_no_content_found.zip" }]]) {
    it(`returns 2 for ${datasets.length ? "no-content snapshots" : "an empty delivery list"}`, async () => {
      client.listDatasets = async () => datasets;
      assert.equal(await runFlow(client, log), 2);
      assert.ok(!calls.some(([method]) => method === "download"));
    });
  }

  it("does not report an empty or malformed downloaded dataset as success", async () => {
    client.downloadDataset = async () => ({ json: { Data: [] } });
    assert.equal(await runFlow(client, log), 2);
    client.downloadDataset = async () => ({ json: {} });
    await assert.rejects(runFlow(client, log), /no Data array/);
  });

  it("propagates API failures", async () => {
    client.getMetadata = async () => { throw new Error("HTTP 400"); };
    await assert.rejects(runFlow(client, log), /HTTP 400/);
  });

  it("rejects missing credentials and invalid options before connecting", async () => {
    assert.equal(await main([], {}), 1);
    assert.equal(await main(["--brand", "invalid"], {}), 1);
    assert.equal(await main(["--country", "invalid"], {}), 1);
    assert.equal(await main(["--unknown"], {}), 1);
  });
});

describe("marketingConsentCallback", () => {
  const { _internal } = require("../../lib/euDataAct");
  const { marketingConsentCallback } = _internal;
  const idp = "https://identity.vwgroup.io";
  const marketingUrl = (callback) =>
    `${idp}/signin-service/v1/consent/marketing/user-x/client-y@apps_vw-dilab_com/0` +
    `?relayState=abc&hmac=def&callback=${encodeURIComponent(callback)}`;

  it("extracts and normalizes the embedded callback of a marketing-consent page", () => {
    const cb = `${idp}/oidc/v1/oauth/client/callback/success?scopes=openid cars profile&hmac=xyz`;
    const out = marketingConsentCallback(marketingUrl(cb));
    assert.ok(out);
    const u = new URL(out);
    assert.equal(u.origin + u.pathname, `${idp}/oidc/v1/oauth/client/callback/success`);
    assert.equal(u.searchParams.get("scopes"), "openid cars profile");
    assert.ok(!/ /.test(u.search)); // spaces encoded
  });

  it("accepts the non-success callback path too", () => {
    assert.ok(marketingConsentCallback(marketingUrl(`${idp}/oidc/v1/oauth/client/callback?hmac=z`)));
  });

  it("returns null for a non-marketing (legal) consent page", () => {
    assert.equal(
      marketingConsentCallback(`${idp}/signin-service/v1/consent/users/user-x/client-y?callback=${encodeURIComponent(idp + "/oidc/v1/oauth/client/callback")}`),
      null,
    );
  });

  it("rejects a callback with a wrong host, scheme or path", () => {
    assert.equal(marketingConsentCallback(marketingUrl("https://evil.example.com/oidc/v1/oauth/client/callback")), null);
    assert.equal(marketingConsentCallback(marketingUrl("http://identity.vwgroup.io/oidc/v1/oauth/client/callback")), null);
    assert.equal(marketingConsentCallback(marketingUrl(`${idp}/some/other/path`)), null);
  });

  it("returns null when the marketing page has no callback or input is unparseable", () => {
    assert.equal(marketingConsentCallback(`${idp}/signin-service/v1/consent/marketing/user-x/client-y/0?relayState=abc`), null);
    assert.equal(marketingConsentCallback("not a url"), null);
  });
});

describe("Auth0 flow-state helpers", () => {
  const { _internal } = require("../../lib/euDataAct");
  const { classifyFlowState, extractIdkData, buildFlowStateBody, buildMarketingSkipBody, loginFields } = _internal;
  const idp = "https://identity.vwgroup.io";

  it("classifies known Auth0 interstitial pages", () => {
    assert.deepEqual(classifyFlowState(`${idp}/v2/login/ui/country?x=1`), { key: "country" });
    assert.deepEqual(classifyFlowState(`${idp}/v2/login/ui/terms-and-conditions`), { key: "terms-and-conditions" });
    assert.deepEqual(classifyFlowState(`${idp}/v2/login/ui/consent?x=1`), { key: "consent" });
    assert.deepEqual(classifyFlowState(`${idp}/v2/login/ui/marketing-consent`), { key: "marketing-consent" });
    assert.deepEqual(classifyFlowState(`${idp}/v2/login/ui/marketing-consent/skip`), { key: "marketing-consent" });
  });

  it("returns null for non-flow URLs so the login loop can exit", () => {
    assert.equal(classifyFlowState(`${idp}/u/login`), null);
    assert.equal(classifyFlowState("https://eu-data-act.drivesomethinggreater.com/services/callbacklogin"), null);
    assert.equal(classifyFlowState("not a url"), null);
    assert.equal(classifyFlowState(`${idp}/v2/login/ui/other`), null);
  });

  it("parses window._IDK.Data embedded JSON", () => {
    const html = 'blah<script>window._IDK = {"Data":{"a":1,"b":"x"},"FooterDetails":[]};</script>end';
    assert.deepEqual(extractIdkData(html), { a: 1, b: "x" });
    assert.equal(extractIdkData("no _IDK here"), null);
  });

  it("builds the allow body of country, terms and consent pages from their _IDK data", () => {
    const base = { state: "S", relayStateToken: "R" };
    assert.deepEqual(buildFlowStateBody("consent", { ...base, scopes: [{ id: "profile" }, { id: "cars" }] }, "de"), {
      state: "S", relayState: "R", decision: "allow", consentedScopes: "profile,cars",
    });
    assert.deepEqual(buildFlowStateBody("country", { ...base, countryCode: "at" }, "de"), {
      state: "S", relayState: "R", decision: "allow", countryOfResidence: "AT",
    });
    assert.deepEqual(buildFlowStateBody("terms-and-conditions", { ...base, countryOfResidence: "DE", countryCode: "at" }, "de"), {
      state: "S", relayState: "R", decision: "allow", countryOfResidence: "DE",
    });
    assert.equal(buildFlowStateBody("country", base, "de").countryOfResidence, "DE");
  });

  it("refuses an interstitial body without transaction state or consent scopes", () => {
    assert.equal(buildFlowStateBody("consent", null, "de"), null);
    assert.equal(buildFlowStateBody("country", { relayStateToken: "R" }, "de"), null);
    assert.equal(buildFlowStateBody("terms-and-conditions", { state: "S" }, "de"), null);
    assert.equal(buildFlowStateBody("consent", { state: "S", relayStateToken: "R", scopes: [] }, "de"), null);
  });

  it("builds a marketing /skip body from channels: BOUND_TO_BASIC_AGREEMENT -> true, NOT_USED -> not_used", () => {
    const data = {
      channels: [
        { channelId: "email", channelType: "BOUND_TO_BASIC_AGREEMENT" },
        { channelId: "phone", channelType: "BOUND_TO_BASIC_AGREEMENT" },
        { channelId: "app", channelType: "NOT_USED" },
      ],
      state: "S", relayStateToken: "R", mdKey: "SEAT-MA", mdLanguage: "en",
    };
    assert.deepEqual(buildMarketingSkipBody(data), {
      channelemail: "true", channelphone: "true", channelapp: "not_used",
      state: "S", relayState: "R", mdKey: "SEAT-MA", mdLanguage: "en",
    });
  });

  it("parseFirstForm accepts a form without action attribute (Auth0 universal-login)", () => {
    const html = '<form method="POST"><input name="state" value="S" /><input name="username" /></form>';
    const parsed = loginFields(html);
    assert.equal(parsed.action, null);
    assert.equal(parsed.fields.state, "S");
    assert.ok("username" in parsed.fields);
  });
});

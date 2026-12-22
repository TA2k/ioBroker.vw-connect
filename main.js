// @ts-nocheck
"use strict";

/*
 * Created with @iobroker/create-adapter v1.17.0
 */

// The adapter-core module gives you access to the core ioBroker functions
// you need to create an adapter
const utils = require("@iobroker/adapter-core");
const isUnsupportedSkodaEndpoint = require("./lib/isUnsupportedSkodaEndpoint");
const SkodaPublicApi = require("./lib/skodaPublicApi");
// VW ID device-flow login disabled 2026-08-18 (VW removed the device_code
// grant). Re-enable together with the commented block in onReady (type=id).
// const VwLoginFlow = require("./lib/vwLoginFlow");

const request = require("request");
const qs = require("qs");
const crypto = require("crypto");
const { Crypto } = require("@peculiar/webcrypto");
const { v4: uuidv4 } = require("uuid");
const traverse = require("traverse");
const geohash = require("ngeohash");
const { extractKeys } = require("./lib/extractKeys");
const { EuDataActClient, normalizeDataset: normalizeEuDataActDataset } = require("./lib/euDataAct");
const createEuDataActImporter = require("./lib/euDataActImporter");
const tibber = require("./lib/tibber");
const axios = require("axios").default;
const Json2iob = require("json2iob");
const mqtt = require("mqtt");
const uuid = require("uuid");
const { checkin_proto } = require("@eneris/push-receiver/dist/protos");
const Long = require("long");
class VwWeconnect extends utils.Adapter {
  /**
   * @param {Partial<ioBroker.AdapterOptions>} [options={}]
   */
  constructor(options) {
    super({
      ...options,
      name: "vw-connect",
    });
    this.on("ready", this.onReady.bind(this));
    // this.on("objectChange", this.onObjectChange.bind(this));
    this.on("stateChange", this.onStateChange.bind(this));
    // this.on("message", this.onMessage.bind(this));
    this.on("unload", this.onUnload.bind(this));
    this.extractKeys = extractKeys;

    this.json2iob = new Json2iob(this);
    this.euDataActImporter = createEuDataActImporter(this);
    this.jar = request.jar();
    this.userAgent = "iobroker v";
    this.skodaUserAgent = "MySkoda/Android/8.11.0/260220003";
    this.androidPackageName = "com.volkswagen.weconnect";
    this.refreshTokenInterval = null;
    this.vwrefreshTokenInterval = null;
    this.updateInterval = null;
    this.euDataActInterval = null;
    this.tibberInterval = null;
    this.connectedSources = new Set();
    this.stopping = false;
    this.fupdateInterval = null;
    this.refreshTokenTimeout = null;

    this.homeRegion = {};
    this.homeRegionSetter = {};
    this.secondAccessToken = null;

    this.ignoredPaths = {};
    this.wakeUpInProgress = {};
    // Skoda official Public API (skodae): per-VIN X-API-Key minted on the
    // mysmob BFF, persisted in info.skodaApiKeys. skodaApi is created for
    // type=skodae in onReady.
    this.skodaApi = null;
    this.skodaApiKeys = {};
    this.skodaApiKeysLoaded = false;
    this.skodaKeyMintTried = {};
    // VW-ID classic BFF data source, revived via the device-authorization
    // login flow (lib/vwLoginFlow). null until a successful device-flow login.
    this.vwLoginFlow = null;
    this.vwIdClassic = false;
    this.vwIdRefreshInterval = null;
    this.vwIdRefreshing = null;
    this.vwIdLastRefresh = 0;
    this.vinArray = [];
    // EU Data Act keeps its own vehicle list so it never races the classic
    // brand discovery (getVehicles) over the shared this.vinArray. Both
    // sources can run in parallel for the same account/VINs.
    this.euVinArray = [];
    this.etags = {};
    this.hasRemoteLock = false;
    this.isFirstLocation = true;
    this.lastTripCheck = 0;
    this.firstStart = true;
    this.blockTrip = {};

    this.statesArray = [
      {
        url: "$homeregion/fs-car/bs/departuretimer/v1/$type/$country/vehicles/$vin/timer",
        path: "timer",
        element: "timer",
      },
      {
        url: "$homeregion/fs-car/bs/climatisation/v1/$type/$country/vehicles/$vin/climater",
        path: "climater",
        element: "climater",
      },
      {
        url: "$homeregion/fs-car/bs/cf/v1/$type/$country/vehicles/$vin/position",
        path: "position",
        element: "storedPositionResponse",
        element2: "position",
        element3: "findCarResponse",
        element4: "Position",
      },
      {
        url: "$homeregion/fs-car/bs/tripstatistics/v1/$type/$country/vehicles/$vin/tripdata/$tripType?type=list",
        path: "tripdata",
        element: "tripDataList",
      },
      {
        url: "$homeregion/fs-car/bs/vsr/v1/$type/$country/vehicles/$vin/status",
        path: "status",
        element: "StoredVehicleDataResponse",
        element2: "vehicleData",
      },
      {
        url: "$homeregion/fs-car/bs/batterycharge/v1/$type/$country/vehicles/$vin/charger",
        path: "charger",
        element: "charger",
      },
      {
        url: "$homeregion/fs-car/bs/rs/v1/$type/$country/vehicles/$vin/status",
        path: "remoteStandheizung",
        element: "statusResponse",
      },
      {
        url: "$homeregion/fs-car/bs/dwap/v1/$type/$country/vehicles/$vin/history",
        path: "history",
      },
    ];
  }

  // A client object exists before its first request and can survive a failed
  // refresh. Only count confirmed sources. Independent callbacks must not
  // overwrite another source's successful connection (or revive it on unload).
  _setSourceConnected(source, connected) {
    if (this.stopping) return;
    if (connected) this.connectedSources.add(source);
    else this.connectedSources.delete(source);
    const online = this.connectedSources.size > 0;
    if (online !== this.reportedConnection) {
      this.reportedConnection = online;
      this.setState("info.connection", online, true);
    }
  }

  /**
   * Is called when databases are connected and adapter received configuration.
   */
  async onReady() {
    this.reportedConnection = false;
    this.setState("info.connection", false, true);

    // Tibber authenticates with its own OAuth client, independently of the
    // selected brand. Start it before checking the manufacturer credentials:
    // a first run supplies a callback, later runs only a stored refresh token.
    this.hasTibber = Boolean(this.config.tibberClientId?.trim() && this.config.tibberClientSecret?.trim());
    if (this.hasTibber) {
      this.runTibber().catch((err) => {
        this.log.warn(`Tibber bridge not available: ${err.message || err}`);
      });
    } else if (this.config.tibberClientId || this.config.tibberClientSecret || this.config.tibberCode) {
      this.log.warn("Tibber requires both a client ID and a client secret.");
    }

    // Tibber is read-only. Do not start EU Data Act, the classic login or
    // subscribe to stale manufacturer command states in a Tibber-only setup.
    if (!this.config.user?.trim() || !this.config.password) {
      if (!this.hasTibber) this.log.warn("Enter your Connect App user and password or configure Tibber.");
      else this.log.info("Using Tibber only; manufacturer login is not configured.");
      return;
    }
    this.userAgent += this.version;
    // Reset the connection indicator during startup
    this.type = "VW";
    this.country = "DE";
    this.clientId = "9496332b-ea03-4091-a224-8c746b885068%40apps_vw-dilab_com";
    this.xclientId = "38761134-34d0-41f3-9a73-c4be88d7d337";
    this.scope = "openid%20profile%20mbb%20email%20cars%20birthdate%20badge%20address%20vin";
    this.redirect = "carnet%3A%2F%2Fidentity-kit%2Flogin";
    this.xrequest = "de.volkswagen.carnet.eu.eremote";
    this.responseType = "id_token%20token%20code";
    this.xappversion = "5.1.2";
    this.xappname = "eRemote";
    if (this.config.type === "vw") {
      this.log.info("WeConnect App is disabled switch to ID/Volkswagen App");
      this.config.type = "id";
    }
    if (this.config.type === "skoda") {
      this.type = "Skoda";
      this.country = "CZ";
      this.clientId = "f9a2359a-b776-46d9-bd0c-db1904343117@apps_vw-dilab_com";
      this.xclientId = "afb0473b-6d82-42b8-bfea-cead338c46ef";
      this.scope = "openid mbb profile";
      this.redirect = "skodaconnect://oidc.login/";
      this.xrequest = "cz.skodaauto.connect";
      this.responseType = "code%20id_token";
      this.xappversion = "3.2.6";
      this.xappname = "cz.skodaauto.connect";
    }
    if (this.config.type === "skodae") {
      this.type = "Skoda";
      this.country = "CZ";
      this.clientId = "7f045eee-7003-4379-9968-9355ed2adb06@apps_vw-dilab_com";
      this.xclientId = "afb0473b-6d82-42b8-bfea-cead338c46ef";
      this.scope =
        "address badge birthdate cars driversLicense dealers email mileage mbb nationalIdentifier openid phone profession profile vin";
      this.redirect = "myskoda%3A%2F%2Fredirect%2Flogin%2F";
      this.xrequest = "cz.skodaauto.connect";
      this.responseType = "code";
      this.xappversion = "8.0.0";
      this.xappname = "cz.skodaauto.connect";
      this.xbrand = "skoda";
      // Official Skoda Public API client. The classic mysmob login below still
      // runs (its token mints the per-VIN X-API-Key); polling + commands then
      // use the official API, falling back to the legacy mysmob poller.
      this.skodaApi = new SkodaPublicApi({ log: this.log });
    }
    if (this.config.type === "seat") {
      this.type = "Seat";
      this.country = "ES";
      this.clientId = "99a5b77d-bd88-4d53-b4e5-a539c60694a3@apps_vw-dilab_com";
      this.scope = "openid profile nickname birthdate phone mbb cars address nationalIdentifier nationality profession email";
      this.redirect = "seat://oauth-callback";
      this.responseType = "code";
      this.xappversion = "2.16.0";
      this.xappname = "MySeat";
    }
    if (this.config.type === "seatcupra") {
      this.type = "Seat";
      this.clientId = "3c756d46-f1ba-4d78-9f9a-cff0d5292d51@apps_vw-dilab_com";
      this.scope = "openid profile nickname birthdate phone mbb cars address nationalIdentifier nationality profession badge driversLicense";
      this.redirect = "cupra://oauth-callback";
      this.responseType = "code";
      this.xappversion = "2.16.0";
      this.xappname = "MyCupra";
    }
    if (this.config.type === "vwv2") {
      this.log.info("WeConnect App is disabled switch to ID/Volkswagen App");
      this.config.type = "id";
      this.type = "VW";
      this.country = "DE";
      this.clientId = "9496332b-ea03-4091-a224-8c746b885068@apps_vw-dilab_com";
      this.xclientId = "89312f5d-b853-4965-a471-b0859ee468af";
      this.scope = "openid profile mbb cars birthdate nickname address phone";
      this.redirect = "carnet://identity-kit/login";
      this.xrequest = "de.volkswagen.car-net.eu.e-remote";
      this.responseType = "id_token%20token%20code";
      this.xappversion = "5.6.7";
      this.xappname = "We Connect";
    }
    if (this.config.type === "id") {
      this.type = "Id";
      this.country = "DE";
      this.clientId = "a24fba63-34b3-4d43-b181-942111e6bda8@apps_vw-dilab_com";
      this.xclientId = "";
      this.scope = "openid profile badge cars dealers birthdate vin";
      this.redirect = "weconnect://authenticated";
      this.xrequest = "com.volkswagen.weconnect";
      this.responseType = "code id_token token";
      this.xappversion = "3.51.1";
      this.xappname = "Volkswagen";
      this.xbrand = "volkswagen";
      this.userAgent = "Volkswagen/3.51.1-android/14";
    }
    if (this.config.type === "audi") {
      // Normalize the legacy "audi" type onto "audietron"; both share the same
      // handling and the classic myAudi login is disabled below (Auth0 + Play
      // Integrity). EU Data Act (brand=AUDI) / Tibber cover the data.
      this.config.type = "audietron";
    }
    if (this.config.type === "audietron") {
      this.type = "Audi";
      this.country = "DE";
      this.clientId = "f4d0934f-32bf-4ce4-b3c4-699a7049ad26@apps_vw-dilab_com";
      this.scope =
        "address badge birthdate birthplace email gallery mbb name nationalIdentifier nationality nickname phone picture profession profile vin openid";
      this.redirect = "myaudi:///";
      this.responseType = "code";
      this.xappversion = "4.14.1";
      this.xappname = "myAudi";
      this.xclientId = "59edf286-a9ca-4d34-9421-68da00f72dc8";
    }
    if (this.config.type === "audidata") {
      this.type = "Audi";
      this.country = "DE";
      this.clientId = "ec6198b1-b31e-41ec-9a69-95d42d6497ed@apps_vw-dilab_com";
      this.scope = "openid profile address email phone";
      this.redirect = "acpp://de.audi.connectplugandplay/oauth2redirect/identitykit";
      this.responseType = "code";
    }
    if (this.config.type === "go") {
      this.type = "";
      this.country = "";
      this.clientId = "ac42b0fa-3b11-48a0-a941-43a399e7ef84@apps_vw-dilab_com";
      this.xclientId = "";
      this.scope = "openid%20profile%20address%20email%20phone";
      this.redirect = "vwconnect%3A%2F%2Fde.volkswagen.vwconnect%2Foauth2redirect%2Fidentitykit";
      this.xrequest = "";
      this.responseType = "code";
      this.xappversion = "";
      this.xappname = "";
    }
    if (this.config.type === "seatelli") {
      this.type = "";
      this.country = "";
      this.clientId = "d940d794-5945-48a3-84b1-44222c387800@apps_vw-dilab_com";
      this.xclientId = "";
      this.scope = "openid profile";
      this.redirect = "Seat-elli-hub://opid";
      this.xrequest = "";
      this.responseType = "code";
      this.xappversion = "";
      this.xappname = "";
    }
    if (this.config.type === "skodapower") {
      this.type = "";
      this.country = "";
      this.clientId = "b84ba8a1-7925-43c9-9963-022587faaac5@apps_vw-dilab_com";
      this.xclientId = "";
      this.scope = "openid profile";
      this.redirect = "skoda-hub://opid";
      this.xrequest = "";
      this.responseType = "code";
      this.xappversion = "";
      this.xappname = "";
    }
    if (!this.config.interval || this.config.interval < 0.5) {
      this.log.info("Interval of 0 is not allowed reset to 1");
      this.config.interval = 1;
    }
    // The official Skoda Public API is rate-limited to 20 requests/hour per
    // key. Enforce a minimum 5-min poll (12/h) so there is headroom for remote
    // commands and we never trip the quota.
    if (this.config.type === "skodae" && this.config.interval < 5) {
      this.log.info("Skoda Public API is rate-limited (20/h); raising poll interval to 5 minutes");
      this.config.interval = 5;
    }
    // if (this.config.type === "skodae") {
    //   // this.log.info("Parking Postion is temporary disabled for Skoda E");
    //   if (this.config.interval < 10) {
    //     this.log.info("Interval under 10min is temporary not allowed for Skoda E reset to 10min");
    //     this.config.interval = 10;
    //   }
    // }

    this.tripTypes = [];
    if (this.config.tripShortTerm == true) {
      this.tripTypes.push("shortTerm");
    }
    if (this.config.tripLongTerm == true) {
      this.tripTypes.push("longTerm");
    }
    if (this.config.tripCyclic == true) {
      this.tripTypes.push("cyclic");
    }

    // VW Group accounts: the EU Data Act portal at
    // eu-data-act.drivesomethinggreater.com serves continuous 15-min datasets
    // for ALL group brands (VW, Audi, Skoda, Seat, Cupra, Bentley, VW
    // Commercial Vehicles). Each brand uses its own OIDC client_id (verified
    // live from the portal's brand selector — see BRAND_CLIENT_IDS in
    // lib/euDataAct.js), but the rest of the flow is identical: same
    // credentials as the brand's mobile app, same proxy_api endpoints.
    //
    // Map adapter type -> EU Data Act brand key. For types where the user's
    // VW-Group account is the same one that authenticates the brand-specific
    // app, the portal accepts those credentials. Audi/Skoda/Cupra/Seat are
    // OPTIONAL just like the VW path: the legacy brand login below remains
    // the primary source.
    const euDataActBrand = {
      id: "VOLKSWAGEN_PASSENGER_CARS",
      audietron: "AUDI",
      audidata: "AUDI",
      skodae: "SKODA",
      skoda: "SKODA",
      seatcupra: "CUPRA",
      seat: "SEAT",
    }[this.config.type];
    if (euDataActBrand) {
      this.euDataActBrand = euDataActBrand;
      this.runEuDataAct(euDataActBrand).catch((err) => {
        this._setSourceConnected("eu", false);
        const msg = (err && err.message) || String(err);
        this.log.info("EU Data Act portal not available: " + msg);
        this.log.info(
          "EU Data Act is the 15-min portal data source. To enable it, " +
            "log in once at https://eu-data-act.vwgroup-datahub.com/, link " +
            "your vehicle and configure a continuous 15-minute data request.",
        );
        // Kept for _handleLoginFailure: if Škoda refuses the classic login
        // after this, EU Data Act is the only source and must be recovered.
        this.euDataActSetupError = msg;
        if (this.config.type === "skodae" && this.skodaClassicRefused) {
          this._recoverEuDataActSetup("MySkoda", msg);
          return;
        }
        if (this.config.type === "id") {
          // If the classic device-flow BFF source is already active, EU Data
          // Act is only a secondary source: never mark the adapter
          // disconnected or restart it (a restart would discard the in-memory
          // cookie jar and force a fresh credential login). This guard also
          // covers the race where EU fails asynchronously AFTER classic login
          // succeeded — the success path's clearTimeout covers the opposite
          // ordering.
          if (this.vwIdClassic) {
            this.log.info("EU Data Act unavailable, but classic VW ID source is active — ignoring.");
            return;
          }
          this._recoverEuDataActSetup("VW ID", msg);
        }
      });
      // For non-id brands we fall through to this.login() below; for
      // type=id the early return after this block skips it entirely.
    }

    // VW ID (type=id): the classic BFF login is currently DISABLED — there is
    // no usable vehicle-scoped token source right now:
    //   - classic client a24fba63 authorize -> 403 (Auth0 tenant misconfig)
    //   - device client 650d46ca ("Volkswagen OneApp"): VW removed the
    //     device_code grant on 2026-08-18 (token endpoint -> 403
    //     "client is not allowed to use the device_code grant")
    //   - VW ID web-portal client a827267f: scope openid+offline_access only,
    //     server-side token exchange, never touches the vehicle BFF
    // EU Data Act and Tibber run independently of this disabled login.
    //
    // The device-authorization flow (lib/vwLoginFlow, ported from
    // volkswagencarnet PR #340) is preserved commented-out below and can be
    // re-enabled the moment VW/upstream exposes a working vehicle-scoped
    // client (candidate seen in the We Connect 4.3.2 APK: 4edc53db-...).
    if (this.config.type === "id") {
      this.log.info(
        "VW ID: classic BFF login unavailable (VW disabled the device_code grant on 2026-08-18). " +
          "Using the EU Data Act portal and/or Tibber. See README.",
      );
      this.subscribeStates("*");
      return;
      /* --- classic device-flow source (disabled 2026-08-18, see note above) ---
      try {
        this.vwLoginFlow = new VwLoginFlow({ log: this.log });
        const tok = await this.vwLoginFlow.login(this.config.user, this.config.password);
        this.config.atoken = tok.access_token;
        this.config.rtoken = tok.refresh_token;
        // Discover vehicles + build objects BEFORE flipping the flag, so a
        // discovery failure lands in catch instead of leaving a half-enabled
        // classic source with no polling interval.
        await this.getVehicles();
        this.vwIdClassic = true;
        this.log.info(
          "VW ID device-flow login OK — classic BFF data source active (parallel to EU Data Act).",
        );
        // Classic login succeeded, so the adapter is up regardless of whether
        // the EU Data Act portal is reachable. Cancel the EU failure's 30-min
        // restart (it would discard the in-memory cookie jar and force a fresh
        // credential login) and mark the connection healthy.
        this.restartTimeout && clearTimeout(this.restartTimeout);
        this.setState("info.connection", true, true);
        this.updateStatus();
        this.updateInterval = setInterval(() => {
          this.updateStatus();
        }, this.config.interval * 60 * 1000);
        // The device-flow access_token lives ~1h. Re-auth every 55 min; the
        // in-memory cookie jar lets this skip email/password (VW throttles
        // repeated credential logins, not cookie-based re-auth).
        this.vwIdRefreshInterval = setInterval(
          () => {
            this.refreshVwIdToken();
          },
          55 * 60 * 1000,
        );
        this.subscribeStates("*");
        return;
      } catch (err) {
        const msg = (err && err.message) || String(err);
        this.vwIdClassic = false;
        this.log.info(
          "VW ID device-flow login not available (" +
            msg +
            "). Falling back to the EU Data Act portal as the only data source.",
        );
        this.subscribeStates("*");
        return;
      }
      --- end disabled classic device-flow source --- */
    }

    // Cupra / SEAT: the OLA backend (ola.prod.code.seat.cloud.vwgroup.com)
    // started enforcing Firebase App Check with the Play Integrity provider
    // around June 2026. Every request now needs an X-Firebase-AppCheck
    // header generated on a real Android device with the signed APK; we
    // can't produce that from a Node.js adapter. The classic login itself
    // would still complete, but every subsequent /v1/vehicles/{vin}/...
    // call returns 403 'Forbidden device detected, missing-device-token'.
    // Skip the classic login for these brands and let the EU Data Act +
    // Tibber paths (both still working) cover their telemetry. Re-enable
    // by deleting this early return if VW ever reverts the change or we
    // find a token bridge we can host.
    if (this.config.type === "seatcupra" || this.config.type === "seat") {
      this.log.info(
        "Cupra/SEAT OLA backend now requires Firebase App Check (Play Integrity). " +
          "Adapter cannot generate that token from Node.js. Classic login is " +
          "skipped — use the EU Data Act portal (config.type sees brand=CUPRA/SEAT) " +
          "and/or the Tibber Data API for telemetry. See README.",
      );
      this.subscribeStates("*");
      return;
    }

    // Audi (type=audi / audietron): the classic myAudi login is DISABLED.
    // myAudi 5.7.0 moved authentication to Auth0 (login.audi.com), and the
    // token exchange + refresh now run through the CARIAD BFF
    // (emea.bff.cariad.digital/auth/v1/auth0/token) behind Google Play
    // Integrity attestation (X-Assertion header). That token is signed by
    // Google, bound to the app signature, device and a per-request nonce, so
    // it cannot be produced from a Node.js adapter — the same wall that
    // blocks the VW device flow. The old device_code / credential clients are
    // switched off server-side. EU Data Act (brand=AUDI, started above) and
    // the Tibber Data API are the working data sources. See README and the
    // memory note audi-auth0-migration.md.
    if (this.config.type === "audietron") {
      this.log.info(
        "Audi: classic myAudi login is no longer possible (myAudi moved to Auth0 " +
          "with Google Play Integrity attestation, which a Node.js adapter cannot " +
          "generate). Using the EU Data Act portal (brand=AUDI) and/or the Tibber " +
          "Data API instead. See README.",
      );
      this.subscribeStates("*");
      return;
    }

    this._startClassicLogin();
    this.subscribeStates("*");
  }

  _startClassicLogin() {
    this.login()
      .then(() => {
        if (this.stopping) return;
        this.log.info("Login successful");
        this._setSourceConnected("classic", true);
        this.extendObject("refresh", {
          type: "state",
          common: {
            name: "Refresh All States",
            type: "boolean",
            role: "button",
            write: true,
          },
          native: {},
        });
        this.getPersonalData().then(() => {
          this.getVehicles()
            .then(() => {
              if (this.config.type !== "go") {
                this.vinArray.forEach((vin) => {
                  if (this.config.type === "id" || this.config.type === "audietron") {
                    this.getHomeRegion(vin);

                    this.getIdStatus(vin).catch(() => {
                      this.log.error("get id status Failed");
                    });
                  } else if (this.config.type === "seatcupra" || this.config.type === "seat") {
                    this.getSeatCupraStatus(vin);
                  } else if (this.config.type === "audidata") {
                    this.getAudiDataStatus(vin).catch(() => {
                      this.log.error("get audi data status Failed");
                    });
                  } else if (this.config.type === "skodae") {
                    this.getSkodaEStatus(vin);
                  } else {
                    this.getHomeRegion(vin)
                      .catch(() => {
                        this.log.debug("get home region Failed " + vin);
                      })
                      .finally(() => {
                        this.getVehicleData(vin).catch(() => {
                          this.log.error("get vehicle data Failed");
                        });
                        this.getVehicleRights(vin).catch(() => {
                          this.log.error("get vehicle rights Failed");
                        });
                        this.requestStatusUpdate(vin)
                          .finally(() => {
                            this.statesArray.forEach((state) => {
                              if (state.path == "tripdata") {
                                this.tripTypes.forEach((tripType) => {
                                  this.getVehicleStatus(
                                    vin,
                                    state.url,
                                    state.path,
                                    state.element,
                                    state.element2,
                                    state.element3,
                                    state.element4,
                                    tripType,
                                  ).catch(() => {
                                    this.log.debug("error while getting " + state.url);
                                  });
                                });
                              } else {
                                this.getVehicleStatus(
                                  vin,
                                  state.url,
                                  state.path,
                                  state.element,
                                  state.element2,
                                  state.element3,
                                  state.element4,
                                ).catch(() => {
                                  this.log.debug("error while getting " + state.url);
                                });
                              }
                            });
                          })
                          .catch(() => {
                            this.log.error("status update Failed " + vin);
                          });
                      })
                      .catch(() => {
                        this.log.error("Error getting home region");
                      });
                  }
                });
              }
              if (this.config.type !== "skodae" && this.config.type !== "seatcupra" && this.config.type !== "seat") {
                this.updateStatus();
              }
              this.updateInterval && clearInterval(this.updateInterval);
              this.updateInterval = setInterval(() => {
                this.updateStatus();
              }, this.config.interval * 60 * 1000);

              if (this.config.type !== "id" && this.config.type !== "skodae" && this.config.type !== "audietron") {
                if (this.config.forceinterval > 0) {
                  this.fupdateInterval = setInterval(() => {
                    if (this.config.type === "go") {
                      this.getVehicles();
                      return;
                    }
                    this.vinArray.forEach((vin) => {
                      this.requestStatusUpdate(vin).catch(() => {
                        this.log.error("force status update Failed");
                      });
                    });
                  }, this.config.forceinterval * 60 * 1000);
                }
              }

              if (this.config.type === "seatelli" || this.config.type === "skodapower") {
                this.getElliData(this.config.type).catch(() => {
                  this.log.error("get elli Failed");
                });
              }
            })
            .catch(() => {
              this.log.error("Get Vehicles Failed");
            });
        });
      })
      .catch(() => this._handleLoginFailure());
  }

  /**
   * Retry a transient portal setup failure after 30 minutes. Use the existing
   * full restart only if Tibber is not serving data at that point.
   * Credential / account errors (wrong
   * password, account locked, not entitled) do NOT trigger a restart: they do
   * not heal on their own and repeated logins could lock the account.
   */
  _recoverEuDataActSetup(label, msg) {
    if (this.stopping) return;
    this._setSourceConnected("eu", false);
    if (/login failed|password_invalid|email_invalid|account.*(locked|disabled)|not entitled/i.test(msg)) {
      this.log.error(
        `${label}: EU Data Act login refused. Portal polling paused until ` +
          "credentials are corrected. Update user/password in the adapter " +
          "settings, then restart manually.",
      );
      return;
    }
    const retry = this.hasTibber ? "retry" : "restart adapter";
    this.log.warn(`${label}: EU Data Act setup failed (${msg}). Will ${retry} in 30 min.`);
    this.restartTimeout && clearTimeout(this.restartTimeout);
    this.restartTimeout = setTimeout(() => {
      // Check at expiry, not when scheduling: Tibber discovery may still
      // have been pending when the portal went down. Keep its session alive.
      if (this.stopping) return;
      if (this.connectedSources.has("tibber")) {
        this.euDataActSetupError = null;
        this.runEuDataAct(this.euDataActBrand).catch((err) => this._recoverEuDataActSetup(label, err.message || String(err)));
        return;
      }
      this.log.info("Restart adapter to retry EU Data Act");
      this.restart();
    }, 30 * 60 * 1000);
  }

  /**
   * The classic login failed. Normally the adapter restarts in 30 min to try
   * again, unless that cannot help and EU Data Act covers the data.
   */
  _handleLoginFailure() {
    if (this.stopping) return;
    this._setSourceConnected("classic", false);
    // For type=id we treat the classic flow as best-effort: if EU Data
    // Act came up successfully we already have data flowing under
    // <vin>.statuseudata, so a 30-min restart loop would only kill that.
    if (this.config.type === "id" && this.euDataAct && this.euDataAct._loggedIn) {
      this.log.warn(
        "Classic VW login failed, but EU Data Act portal is connected — " +
          "continuing with EU Data Act as the only data source. Live API features " +
          "(remote climatisation, force refresh) won't work until the classic login recovers.",
      );
      return;
    }
    // Škoda refuses the token exchange on purpose, so a restart would only
    // repeat the refusal every 30 min. Report it once and keep EU Data Act.
    if (this.skodaClassicRefused) {
      this.log.warn(
        "MySkoda: Škoda refused the classic login (HTTP 403 at the token exchange), as it does for " +
          "third-party clients since 24 Nov 2026. Classic login disabled until the next adapter restart; " +
          "vehicle data comes from the EU Data Act portal (brand SKODA).",
      );
      // No classic token refresh or re-login after this either.
      clearInterval(this.refreshTokenInterval);
      this.reloginTimeout && this.clearTimeout(this.reloginTimeout);
      if (this.euDataActSetupError) this._recoverEuDataActSetup("MySkoda", this.euDataActSetupError);
      return;
    }
    this.log.error("Login Failed");
    this.log.error(this.hasTibber ? "Retry login in 30min" : "Restart Adapter in 30min");
    clearTimeout(this.classicRetry);
    this.classicRetry = setTimeout(() => {
      // A later refusal disabled the classic login; EU Data Act keeps running.
      if (this.stopping || this.skodaClassicRefused) return;
      if (this.connectedSources.has("tibber")) {
        this._startClassicLogin();
        return;
      }
      this.log.error("Restart adapter");
      this.restart();
    }, 30 * 60 * 1000);
  }

  /**
   * Audi (myAudi) OAuth 2.0 Device Code Flow.
   *
   * Umgeht Play Integrity / x-assertion komplett — der Token wird direkt
   * gegen identity.vwgroup.io ausgestellt und vom BFF (app-api.live-my.audi.com,
   * emea.bff.cariad.digital) ohne Assertion-Header akzeptiert.
   *
   * Endpoint und Flow verifiziert via myAudi 5.4.1 APK
   * (.../smali_classes12/technology/cariad/cat/idk/deviceflow/*).
   *
   * Da der User-Login im Identity-Server über UI-Cookies/CSRF läuft, simulieren
   * wir den Browser-Pfad mit dem vorhandenen 2-stufigen signin-service-Flow
   * (login/identifier -> login/authenticate) plus dem zusätzlichen
   * "device confirmation"-POST (allow). Funktioniert vollständig per axios/request.
   */
  async loginAudiDeviceFlow() {
    const CLIENT_ID = "09b6cbec-cd19-4589-82fd-363dfa8c24da@apps_vw-dilab_com";
    const SCOPE =
      "openid profile email address phone vin badge mbb cars dealers " +
      "birthdate name nickname picture profession nationalIdentifier nationality";
    const DEVICE_AUTH_URL = "https://identity.vwgroup.io/oidc/v1/device_authorization";
    const IDP_TOKEN_URL = "https://identity.vwgroup.io/oidc/v1/token";

    // Audi-CLient-Id für Device-Flow überschreibt audietron-Default damit Tokens
    // im Refresh denselben client_id benutzen.
    this.clientId = CLIENT_ID;

    const userAgent = this.userAgent || "myAudi-Android/5.4.1 (Build 800343956) Android/14";

    this.log.info("Audi: starte Device-Code-Flow (kein x-assertion erforderlich)");

    // Schritt 1: device_authorization initiieren
    const initResp = await axios({
      method: "post",
      url: DEVICE_AUTH_URL,
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        "User-Agent": userAgent,
        Accept: "application/json",
      },
      data: new URLSearchParams({ client_id: CLIENT_ID, scope: SCOPE }).toString(),
    });
    const init = initResp.data;
    if (!init || !init.device_code || !init.user_code) {
      throw new Error("device_authorization Antwort ungültig: " + JSON.stringify(initResp.data));
    }
    this.log.debug(
      "device_code=" + init.device_code + " user_code=" + init.user_code +
      " verification=" + init.verification_uri_complete,
    );

    // Schritt 2: signin-service-Flow durchlaufen (User+Pass aus Adapter-Konfig)
    const cookieJar = request.jar();

    const followChain = async (startUrl) => {
      let url = startUrl;
      for (let i = 0; i < 20; i++) {
        const r = await new Promise((res, rej) =>
          request(
            { url, jar: cookieJar, headers: { "User-Agent": userAgent }, gzip: true, followRedirect: false },
            (e, resp, body) => (e ? rej(e) : res({ resp, body })),
          ),
        );
        if (r.resp.statusCode >= 300 && r.resp.statusCode < 400 && r.resp.headers.location) {
          let next = r.resp.headers.location;
          if (next.startsWith("/")) next = new URL(url).origin + next;
          url = next;
          continue;
        }
        if (r.resp.statusCode >= 400) {
          throw new Error("HTTP " + r.resp.statusCode + " bei " + url.substring(0, 80));
        }
        return { url, body: r.body, status: r.resp.statusCode };
      }
      throw new Error("too many redirects");
    };

    // Verification-URL öffnen -> bekommt das login/identifier Form
    const verif = await followChain(init.verification_uri_complete);
    if (!/emailPasswordForm/i.test(verif.body)) {
      throw new Error("Login-Form auf " + verif.url + " nicht gefunden");
    }
    const idForm = this.extractHidden(verif.body);
    idForm.email = this.config.user;
    if (!this.config.user || !this.config.password) {
      throw new Error("Audi-Credentials (user/password) nicht gesetzt");
    }

    // POST /login/identifier
    const idResp = await new Promise((res, rej) =>
      request(
        {
          method: "POST",
          url: "https://identity.vwgroup.io/signin-service/v1/" + CLIENT_ID + "/login/identifier",
          headers: { "Content-Type": "application/x-www-form-urlencoded", "User-Agent": userAgent },
          form: idForm,
          jar: cookieJar,
          gzip: true,
          followAllRedirects: true,
        },
        (e, resp, body) => (e ? rej(e) : res({ resp, body })),
      ),
    );
    const passwordPage = idResp.body;
    const csrf = passwordPage.split("csrf_token: '")[1] && passwordPage.split("csrf_token: '")[1].split("'")[0];
    const hmac = passwordPage.split('"hmac":"')[1] && passwordPage.split('"hmac":"')[1].split('"')[0];
    const relayState =
      passwordPage.split('"relayState":"')[1] && passwordPage.split('"relayState":"')[1].split('"')[0];
    if (!csrf || !hmac || !relayState) {
      throw new Error("CSRF/HMAC/RelayState konnten nicht aus Password-Page extrahiert werden");
    }

    // POST /login/authenticate
    const authResp = await new Promise((res, rej) =>
      request(
        {
          method: "POST",
          url: "https://identity.vwgroup.io/signin-service/v1/" + CLIENT_ID + "/login/authenticate",
          headers: { "Content-Type": "application/x-www-form-urlencoded", "User-Agent": userAgent },
          form: {
            _csrf: csrf,
            email: this.config.user,
            password: this.config.password,
            hmac,
            relayState,
          },
          jar: cookieJar,
          gzip: true,
          followRedirect: false,
        },
        (e, resp, body) => (e ? rej(e) : res({ resp, body })),
      ),
    );
    if (authResp.resp.statusCode !== 302 || !authResp.resp.headers.location) {
      throw new Error(
        "login/authenticate fehlgeschlagen — Status " +
          authResp.resp.statusCode +
          " — vermutlich falsche Credentials",
      );
    }
    let nextUrl = authResp.resp.headers.location;
    if (nextUrl.startsWith("/")) nextUrl = "https://identity.vwgroup.io" + nextUrl;

    // Folge bis zur Code-Confirmation-Seite (.../device/<client_id>/<user_code>/success?...)
    const confirm = await followChain(nextUrl);
    if (!/device.*success|codeConfirmation/i.test(confirm.url) && !/codeConfirmation|client_identity_name/i.test(confirm.body)) {
      throw new Error("Code-Confirmation-Seite nicht erreicht. Aktuell: " + confirm.url);
    }

    // Form-Daten der Confirmation extrahieren (action + csrf)
    const formActionMatch = confirm.body.match(/<form[^>]+action=["']([^"']+)["']/i);
    if (!formActionMatch) {
      throw new Error("Kein Form-Action auf Confirmation-Seite gefunden");
    }
    let allowAction = formActionMatch[1];
    if (allowAction.startsWith("/")) allowAction = "https://identity.vwgroup.io" + allowAction;
    const csrf2 =
      confirm.body.match(/<input[^>]*name=["']_csrf["'][^>]*value=["']([^"']+)["']/i) || [];
    if (!csrf2[1]) {
      throw new Error("Kein _csrf in Confirmation-Form gefunden");
    }
    const clientIdentityName =
      (confirm.body.match(/name=["']client_identity_name["'][^>]*value=["']([^"']+)["']/i) || [])[1] ||
      "myAudi App";

    // POST allow -> Server registriert die Zustimmung; danach gibt das Polling den Token zurück
    const allowResp = await new Promise((res, rej) =>
      request(
        {
          method: "POST",
          url: allowAction,
          headers: { "Content-Type": "application/x-www-form-urlencoded", "User-Agent": userAgent },
          form: {
            _csrf: csrf2[1],
            client_identity_name: clientIdentityName,
            allow: "",
          },
          jar: cookieJar,
          gzip: true,
          followRedirect: false,
        },
        (e, resp, body) => (e ? rej(e) : res({ resp, body })),
      ),
    );
    if (allowResp.resp.statusCode >= 400) {
      throw new Error("Confirmation POST allow fehlgeschlagen: " + allowResp.resp.statusCode);
    }

    // Schritt 3: Polling am IDP-Token-Endpoint
    const tokenBody = new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:device_code",
      device_code: init.device_code,
      client_id: CLIENT_ID,
    }).toString();

    const intervalMs = (init.interval || 1) * 1000;
    const deadline = Date.now() + (init.expires_in || 300) * 1000;
    let tokens = null;
    while (Date.now() < deadline) {
      let pollResp;
      try {
        pollResp = await axios({
          method: "post",
          url: IDP_TOKEN_URL,
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
            "User-Agent": userAgent,
            Accept: "application/json",
          },
          data: tokenBody,
          validateStatus: () => true,
        });
      } catch (e) {
        throw new Error("Polling-Fehler: " + e.message, { cause: e });
      }
      if (pollResp.status === 200 && pollResp.data && pollResp.data.access_token) {
        tokens = pollResp.data;
        break;
      }
      const err = pollResp.data && pollResp.data.error;
      if (err === "authorization_pending") {
        await new Promise((r) => setTimeout(r, intervalMs));
        continue;
      }
      if (err === "slow_down") {
        await new Promise((r) => setTimeout(r, intervalMs * 2));
        continue;
      }
      throw new Error("Token-Polling fehlgeschlagen: " + JSON.stringify(pollResp.data));
    }
    if (!tokens) {
      throw new Error("Timeout beim Token-Polling");
    }

    this.config.atoken = tokens.access_token;
    this.config.rtoken = tokens.refresh_token;

    if (this.refreshTokenInterval) clearInterval(this.refreshTokenInterval);
    // expires_in ist üblicherweise 3599s; 0.9*60min = 54min als Refresh-Intervall
    this.refreshTokenInterval = setInterval(() => {
      this.refreshAudiDeviceFlowToken().catch((e) => {
        this.log.error("Audi token refresh failed: " + (e && e.message ? e.message : e));
      });
    }, 0.9 * 60 * 60 * 1000);

    this.log.info("Audi Device-Flow Login erfolgreich");
  }

  /**
   * Refresh des Audi-Tokens (Device-Code-Flow). Geht direkt gegen den BFF
   * (emea.bff.cariad.digital/auth/v1/idk/oidc/token) — der BFF akzeptiert
   * Refresh ohne client_secret und ohne x-assertion. Der IDP-Token-Endpoint
   * würde 401 invalid_client / missing client_secret werfen.
   */
  async refreshAudiDeviceFlowToken() {
    const CLIENT_ID = "09b6cbec-cd19-4589-82fd-363dfa8c24da@apps_vw-dilab_com";
    const userAgent = this.userAgent || "myAudi-Android/5.4.1 (Build 800343956) Android/14";

    if (!this.config.rtoken) {
      throw new Error("Kein refresh_token vorhanden");
    }

    const resp = await axios({
      method: "post",
      url: "https://emea.bff.cariad.digital/auth/v1/idk/oidc/token",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        "User-Agent": userAgent,
        Accept: "application/json",
      },
      data: new URLSearchParams({
        client_id: CLIENT_ID,
        grant_type: "refresh_token",
        refresh_token: this.config.rtoken,
      }).toString(),
      validateStatus: () => true,
    });
    if (resp.status !== 200 || !resp.data || !resp.data.access_token) {
      throw new Error("Refresh fehlgeschlagen: " + resp.status + " " + JSON.stringify(resp.data));
    }
    this.config.atoken = resp.data.access_token;
    if (resp.data.refresh_token) {
      this.config.rtoken = resp.data.refresh_token;
    }
    this.log.debug("Audi Device-Flow Token refreshed");
  }

  /**
   * VW ID OIDC Hybrid-Flow Login.
   *
   * Umgeht Play Integrity / x-assertion am BFF: response_type="code id_token token"
   * lässt Auth0 (identity.vwgroup.io) den access_token + id_token direkt im
   * Callback-URL-Fragment liefern. Diese Auth0-signierten JWTs werden vom BFF
   * (emea.bff.cariad.digital) ohne Token-Exchange-Step akzeptiert.
   *
   * Nachteil: Auth0 liefert KEIN refresh_token im Callback (Sicherheitsregel —
   * keine long-lived Tokens in URLs). Wir machen daher alle ~110 Min einen
   * vollständigen Re-Login mit User+Pass — der ganze Flow läuft serverseitig
   * (kein Browser-Klick nötig).
   *
   * Inspiration: volkswagencarnet PR #333 (s1gmund80, 2026-05-30).
   */
  async loginIdHybridFlow() {
    const CLIENT_ID = "a24fba63-34b3-4d43-b181-942111e6bda8@apps_vw-dilab_com";
    const SCOPE = "openid profile badge cars dealers vin offline_access";
    const REDIRECT = "weconnect://authenticated";
    const X_REQUEST = "com.volkswagen.weconnect";
    const userAgent = this.userAgent || "Volkswagen/3.61.0-android/14";

    if (!this.config.user || !this.config.password) {
      throw new Error("VW-ID Credentials (user/password) nicht gesetzt");
    }

    this.log.info("VW ID: starte OIDC Hybrid-Flow (kein x-assertion erforderlich)");

    // Eigene Cookie-Jar — der Hybrid-Flow soll die Adapter-Hauptjar nicht
    // verändern (sonst hängen unschöne Auth0-Cookies in nachfolgenden Calls).
    const cookieJar = request.jar();
    const followChain = async (startUrl) => {
      let url = startUrl;
      for (let i = 0; i < 20; i++) {
        if (url.startsWith(REDIRECT.split(":")[0] + "://")) {
          return { url, body: null };
        }
        const r = await new Promise((res, rej) =>
          request(
            {
              url,
              jar: cookieJar,
              headers: {
                "User-Agent": userAgent,
                Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "de-DE,de;q=0.9",
                "x-requested-with": X_REQUEST,
                "upgrade-insecure-requests": "1",
              },
              gzip: true,
              followRedirect: false,
            },
            (e, resp, body) => (e ? rej(e) : res({ resp, body })),
          ),
        );
        if (r.resp.statusCode >= 300 && r.resp.statusCode < 400 && r.resp.headers.location) {
          let next = r.resp.headers.location;
          if (next.startsWith("/")) {
            const u = new URL(url);
            next = u.protocol + "//" + u.host + next;
          }
          if (next.includes("error=") || next.includes("/error")) {
            throw new Error("auth error redirect: " + next);
          }
          url = next;
          continue;
        }
        if (r.resp.statusCode >= 400) {
          throw new Error("HTTP " + r.resp.statusCode + " bei " + url.substring(0, 80));
        }
        return { url, body: r.body, status: r.resp.statusCode };
      }
      throw new Error("too many redirects");
    };

    // STEP 1: Authorize mit response_type=code id_token token
    const nonce = crypto.randomBytes(16).toString("hex");
    const state = crypto.randomBytes(16).toString("hex");
    const authUrl =
      "https://identity.vwgroup.io/oidc/v1/authorize?" +
      new URLSearchParams({
        client_id: CLIENT_ID,
        scope: SCOPE,
        response_type: "code id_token token",
        redirect_uri: REDIRECT,
        nonce,
        state,
      }).toString();

    const loginPage = await followChain(authUrl);
    if (!loginPage.body) {
      throw new Error("Login-Seite nicht erreicht — vermutlich Redirect zu callback ohne Login");
    }
    const stateMatch = String(loginPage.body).match(
      /<input[^>]*name=["']state["'][^>]*value=["']([^"']*)["']/i,
    );
    if (!stateMatch) {
      // Auth0 schickt manchmal eine SPA-Seite (terms-and-conditions) statt der
      // klassischen <form>. In dem Fall hilft nur dass der User die App öffnet.
      if (/termsAndConditions|terms-and-conditions/i.test(String(loginPage.body))) {
        throw new Error(
          "AGB / Terms-and-Conditions müssen in der Volkswagen App akzeptiert werden",
        );
      }
      throw new Error("State-Token konnte aus Login-Seite nicht extrahiert werden");
    }
    const stateToken = stateMatch[1];

    // STEP 2: POST /u/login mit action=default
    // (Pflicht damit Auth0 die Submission als Login erkennt — vw-carnet PR #333)
    const loginResp = await new Promise((res, rej) =>
      request(
        {
          method: "POST",
          url: "https://identity.vwgroup.io/u/login?state=" + stateToken,
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
            "User-Agent": userAgent,
            "Accept-Language": "de-DE,de;q=0.9",
            "x-requested-with": X_REQUEST,
          },
          form: {
            username: this.config.user,
            password: this.config.password,
            state: stateToken,
            action: "default",
          },
          jar: cookieJar,
          gzip: true,
          followRedirect: false,
        },
        (e, resp, body) => (e ? rej(e) : res({ resp, body })),
      ),
    );
    if (loginResp.resp.statusCode !== 302 || !loginResp.resp.headers.location) {
      throw new Error(
        "Login-POST fehlgeschlagen — Status " +
          loginResp.resp.statusCode +
          " — vermutlich falsche Credentials",
      );
    }
    let nextUrl = loginResp.resp.headers.location;
    if (nextUrl.startsWith("/")) nextUrl = "https://identity.vwgroup.io" + nextUrl;

    // STEP 3: Folge Redirect-Kette bis zum weconnect:// Callback
    const callback = await followChain(nextUrl);
    if (!callback.url.startsWith(REDIRECT.split(":")[0] + "://")) {
      throw new Error("Callback-URL nicht erreicht: " + callback.url.substring(0, 120));
    }

    // STEP 4: Tokens aus URL-Fragment + Query parsen
    const queryIdx = callback.url.indexOf("?");
    const fragIdx = callback.url.indexOf("#");
    let queryStr = "";
    if (queryIdx !== -1) {
      const end = fragIdx !== -1 && fragIdx > queryIdx ? fragIdx : callback.url.length;
      queryStr = callback.url.substring(queryIdx + 1, end);
    }
    const fragStr = fragIdx !== -1 ? callback.url.substring(fragIdx + 1) : "";
    const params = {};
    for (const [k, v] of new URLSearchParams(queryStr).entries()) params[k] = v;
    for (const [k, v] of new URLSearchParams(fragStr).entries()) params[k] = v;

    if (!params.access_token) {
      throw new Error("Kein access_token im Callback — Hybrid-Flow nicht erfolgreich");
    }

    this.config.atoken = params.access_token;
    // Hybrid-Flow liefert keinen refresh_token. Wir merken uns nichts in
    // this.config.rtoken — der periodische Re-Login holt einen frischen Token.
    this.config.rtoken = "";

    // expires_in ist in Sekunden, normalerweise 7200 (2h). Wir refreshen bei 90%
    // damit ein eventueller Login-Fehler noch innerhalb des gültigen Tokens
    // gefangen werden kann.
    const expiresInSec = parseInt(params.expires_in, 10) || 7200;
    const refreshMs = expiresInSec * 0.9 * 1000;

    if (this.refreshTokenInterval) clearInterval(this.refreshTokenInterval);
    this.refreshTokenInterval = setInterval(() => {
      this.loginIdHybridFlow().catch((e) => {
        this.log.error(
          "VW ID hybrid-flow re-login failed: " + (e && e.message ? e.message : e),
        );
        this.log.error("Restart adapter in 10min");
        clearInterval(this.refreshTokenInterval);
        this.restartTimeout && clearTimeout(this.restartTimeout);
        this.restartTimeout = setTimeout(() => this.restart(), 10 * 60 * 1000);
      });
    }, refreshMs);

    this.log.info(
      "VW ID Hybrid-Flow Login erfolgreich (token expires in " + expiresInSec + "s, re-login in " + Math.round(refreshMs / 60000) + "min)",
    );
  }

  login() {
    // eslint-disable-next-line no-async-promise-executor
    return new Promise(async (resolve, reject) => {
      // Audi (myAudi) nutzt jetzt den OAuth 2.0 Device-Code-Flow gegen
      // identity.vwgroup.io direkt — umgeht Play Integrity / x-assertion am
      // BFF. Verifiziert via myAudi 5.4.1 APK (technology.cariad.cat.idk.deviceflow.*)
      // und Live-Tests vom 30.05.2026.
      if (this.config.type === "audietron") {
        try {
          await this.loginAudiDeviceFlow();
          resolve();
        } catch (e) {
          this.log.error("Audi device-flow login failed: " + (e && e.message ? e.message : e));
          reject();
        }
        return;
      }

      // VW ID nutzt den OIDC Hybrid-Flow (response_type=code id_token token).
      // Auth0 liefert access_token + id_token direkt im Callback-Fragment, der
      // BFF akzeptiert diese ohne x-assertion. Inspiriert von volkswagencarnet
      // PR #333 (s1gmund80, 2026-05-30) und live verifiziert 2026-05-31.
      if (this.config.type === "id") {
        try {
          await this.loginIdHybridFlow();
          resolve();
        } catch (e) {
          this.log.error("VW ID hybrid-flow login failed: " + (e && e.message ? e.message : e));
          reject();
        }
        return;
      }

      const nonce = this.getNonce();
      const state = uuidv4();
      this.log.info(`Login in with ${this.config.type}`);
      let [code_verifier, codeChallenge] = this.getCodeChallenge();
      if (this.config.type === "seatelli" || this.config.type === "skodapower") {
        [code_verifier, codeChallenge] = this.getCodeChallengev2();
      }
      const method = "GET";
      const form = {};
      // VW migrated authorize endpoint to the BFF host (Volkswagen 3.61.0 APK,
      // ProductionEnvironment.smali). Other brands not yet verified, keep
      // identity.vwgroup.io for them.
      const authorizeBase =
        this.config.type === "id"
          ? "https://emea.bff.cariad.digital/auth/v1/idk/oidc/authorize"
          : "https://identity.vwgroup.io/oidc/v1/authorize";
      let url =
        authorizeBase + "?client_id=" +
        this.clientId +
        "&scope=" +
        this.scope +
        "&response_type=" +
        this.responseType +
        "&redirect_uri=" +
        this.redirect +
        "&nonce=" +
        nonce +
        "&state=" +
        state;
      if (
        this.config.type === "vw" ||
        this.config.type === "vwv2" ||
        this.config.type === "go" ||
        this.config.type === "seatelli" ||
        this.config.type === "skodae" ||
        this.config.type === "skodapower" ||
        this.config.type === "audidata" ||
        this.config.type === "audietron" ||
        this.config.type === "seatcupra" ||
        this.config.type === "seat"
      ) {
        url += "&code_challenge=" + codeChallenge + "&code_challenge_method=S256";
      }
      if (this.config.type === "audi") {
        url += "&ui_locales=de-DE%20de&prompt=login";
      }
      if (this.config.type === "id" && this.type !== "Wc") {
        // For ID type: Use direct OpenID authorization endpoint (Python-style)
        // This ensures the code is compatible with the OpenID token endpoint
        this.log.debug("Using direct OpenID authorization endpoint (Python-style, no code_challenge)");
        // The standard url above is already correct - it has all the right params
        // Just make sure we're NOT adding code_challenge for ID type
      }
      this.log.debug("Login URL: " + url);
      const loginRequest = request(
        {
          method: method,
          url: url,
          headers: {
            "User-Agent": this.userAgent,
            Accept:
              "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3",
            "Accept-Language": "en-US,en;q=0.9",
            "Accept-Encoding": "gzip, deflate",
            "x-requested-with": this.xrequest,
            "upgrade-insecure-requests": 1,
          },
          jar: this.jar,
          form: form,
          gzip: true,
          followAllRedirects: true,
        },
        (err, resp, body) => {
          if (err || (resp && resp.statusCode >= 400)) {
            if (this.type === "Wc") {
              if (err && err.message && err.message === "Invalid protocol: wecharge:") {
                this.log.debug("Found WeCharge connection");
                this.getTokens(loginRequest, code_verifier, reject, resolve);
              } else {
                this.log.debug("No WeCharge found, cancel login");
                resolve();
              }
              return;
            }
            if (err && err.message && err.message.indexOf("Invalid protocol:") !== -1) {
              this.log.debug("Found Token");
              this.getTokens(loginRequest, code_verifier, reject, resolve);
              return;
            }
            this.log.error("Failed in first login step ");
            err && this.log.error(err);
            resp && this.log.error(resp.statusCode.toString());
            body && this.log.error(JSON.stringify(body));
            err && err.message && this.log.error(err.message);
            loginRequest &&
              loginRequest.uri &&
              loginRequest.uri.query &&
              this.log.debug(loginRequest.uri.query.toString());

            reject();
            return;
          }

          try {
            const stateToken = this.extractStateToken(body);

            // New authentication flow with state token
            if (stateToken) {
              this.log.info("Using new authentication flow with state token");
              const loginForm = {
                username: this.config.user,
                password: this.config.password,
                state: stateToken
              };

              const loginHeaders = {
                "Content-Type": "application/x-www-form-urlencoded",
                "User-Agent": this.userAgent,
                Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3",
                "Accept-Language": "en-US,en;q=0.9",
                "Accept-Encoding": "gzip, deflate",
                "x-requested-with": this.xrequest,
              };

              if (this.config.type === "id" && this.androidPackageName) {
                loginHeaders["x-android-package-name"] = this.androidPackageName;
              }

              request.post(
                {
                  url: "https://identity.vwgroup.io/u/login?state=" + stateToken,
                  headers: loginHeaders,
                  form: loginForm,
                  jar: this.jar,
                  gzip: true,
                  followAllRedirects: false, // Follow redirects manually
                },
                (err, resp, _body) => {
                  if (err || (resp && resp.statusCode >= 400)) {
                    this.log.error("Failed new authentication flow");
                    err && this.log.error(err.message);
                    resp && this.log.error("Status: " + resp.statusCode);
                    reject();
                    return;
                  }

                  try {
                    // Follow redirects manually like Python does
                    if (!resp.headers.location) {
                      this.log.error("No redirect location in response");
                      reject();
                      return;
                    }

                    let redirectUrl = resp.headers.location;
                    if (redirectUrl.startsWith("/")) {
                      redirectUrl = "https://identity.vwgroup.io" + redirectUrl;
                    }

                    this.log.debug("Starting manual redirect following from: " + redirectUrl.substring(0, 100));

                    // Follow redirects manually until we hit weconnect://
                    this.followRedirectsManually(redirectUrl, 0, code_verifier, reject, resolve);
                  } catch (err) {
                    this.log.error("Error processing new auth response");
                    this.log.error(err);
                    reject();
                  }
                }
              );
              return;
            }

            // Legacy authentication flow (for non-ID types)
            let form = {};
            if (body.indexOf("emailPasswordForm") !== -1) {
              this.log.debug("parseEmailForm - Legacy authentication");
              form = this.extractHidden(body);
              form["email"] = this.config.user;
            } else {
              if (this.type === "Wc") {
                resolve();
                return;
              }
              this.log.error("No Login Form found for type: " + this.type);
              this.log.debug(JSON.stringify(body));
              reject();
              return;
            }
            request.post(
              {
                url: "https://identity.vwgroup.io/signin-service/v1/" + this.clientId + "/login/identifier",
                headers: {
                  "Content-Type": "application/x-www-form-urlencoded",
                  "User-Agent": this.userAgent,
                  Accept:
                    "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3",
                  "Accept-Language": "en-US,en;q=0.9",
                  "Accept-Encoding": "gzip, deflate",
                  "x-requested-with": this.xrequest,
                },
                form: form,
                jar: this.jar,
                gzip: true,
                followAllRedirects: true,
              },
              (err, resp, body) => {
                if (err || (resp && resp.statusCode >= 400)) {
                  this.log.error("Failed to get login identifier");
                  err && this.log.error(err);
                  resp && this.log.error(resp.statusCode.toString());
                  body && this.log.error(JSON.stringify(body));
                  reject();
                  return;
                }
                try {
                  if (body.indexOf("emailPasswordForm") !== -1) {
                    this.log.debug("emailPasswordForm2");

                    /*
                                        const stringJson =body.split("window._IDK = ")[1].split(";")[0].replace(/\n/g, "")
                                        const json =stringJson.replace(/(['"])?([a-z0-9A-Z_]+)(['"])?:/g, '"$2": ').replace(/'/g, '"')
                                        const jsonObj = JSON.parse(json);
                                        */
                    form = {
                      _csrf: body.split("csrf_token: '")[1].split("'")[0],
                      email: this.config.user,
                      password: this.config.password,
                      hmac: body.split('"hmac":"')[1].split('"')[0],
                      relayState: body.split('"relayState":"')[1].split('"')[0],
                    };
                  } else {
                    this.log.error("No Login Form found. Please check your E-Mail in the app.");
                    this.log.debug(JSON.stringify(body));
                    reject();
                    return;
                  }
                  request.post(
                    {
                      url: "https://identity.vwgroup.io/signin-service/v1/" + this.clientId + "/login/authenticate",
                      headers: {
                        "Content-Type": "application/x-www-form-urlencoded",
                        "User-Agent": this.userAgent,
                        Accept:
                          "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3",
                        "Accept-Language": "en-US,en;q=0.9",
                        "Accept-Encoding": "gzip, deflate",
                        "x-requested-with": this.xrequest,
                      },
                      form: form,
                      jar: this.jar,
                      gzip: true,
                      followAllRedirects: false,
                    },
                    (err, resp, body) => {
                      if (err || (resp && resp.statusCode >= 400)) {
                        this.log.error("Failed to get login authenticate");
                        err && this.log.error(err);
                        resp && this.log.error(resp.statusCode.toString());
                        body && this.log.error(JSON.stringify(body));
                        reject();
                        return;
                      }

                      try {
                        this.log.debug(JSON.stringify(body));
                        this.log.debug(JSON.stringify(resp.headers));

                        if (
                          resp.headers.location.split("&").length <= 2 ||
                          resp.headers.location.indexOf("/terms-and-conditions?") !== -1
                        ) {
                          this.log.warn(resp.headers.location);
                          this.log.warn(
                            "No valid userid, please check username and password or visit this link or logout and login in your app account:",
                          );
                          this.log.warn("Bitte in die App einloggen und die Nutzungsbedingungen akzeptieren.");
                          this.log.warn("Fallback: Bitte manuell einloggen auf https://skodaid.vwgroup.io/");
                          this.log.warn("https://" + resp.request.host + resp.headers.location);
                          this.log.warn("Try to auto accept new consent");

                          request.get(
                            {
                              url: "https://" + resp.request.host + resp.headers.location,
                              jar: this.jar,
                              headers: {
                                "User-Agent": this.userAgent,
                                Accept:
                                  "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3",
                                "Accept-Language": "en-US,en;q=0.9",
                                "Accept-Encoding": "gzip, deflate",
                                "x-requested-with": this.xrequest,
                              },
                              followAllRedirects: true,
                              gzip: true,
                            },
                            (err, resp, body) => {
                              this.log.debug(body);

                              const form = this.extractHidden(body);
                              //check for empty form object
                              if (Object.keys(form).length === 0 && form.constructor === Object) {
                                // Check for marketing consent callback URL first
                                const cbMatch = body.match(/"callback":"(https:[^"]+)"/);
                                if (cbMatch) {
                                  const callbackUrl = cbMatch[1].replace(/\\u0026/g, "&").replace(/&amp;/g, "&");
                                  this.log.info("Found marketing consent callback, following it...");
                                  request.get(
                                    {
                                      url: callbackUrl,
                                      jar: this.jar,
                                      headers: {
                                        "User-Agent": this.userAgent,
                                        Accept:
                                          "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3",
                                        "Accept-Language": "en-US,en;q=0.9",
                                        "Accept-Encoding": "gzip, deflate",
                                        "x-requested-with": this.xrequest,
                                      },
                                      followAllRedirects: true,
                                      gzip: true,
                                    },
                                    (err, resp, _body) => {
                                      if (err && err.message.indexOf("Invalid protocol:") === 0) {
                                        this.log.info("Marketing consent skipped. Restart adapter in 10sec");
                                        setTimeout(() => {
                                          this.restart();
                                        }, 10 * 1000);
                                        return;
                                      }
                                      if (err || (resp && resp.statusCode >= 400)) {
                                        this.log.warn("Failed to skip marketing consent. Please login manually at https://skodaid.vwgroup.io/");
                                        err && this.log.error(err);
                                        resp && this.log.error(resp.statusCode.toString());
                                      }
                                      this.log.info("Marketing consent handled. Restart adapter in 10sec");
                                      setTimeout(() => {
                                        this.restart();
                                      }, 10 * 1000);
                                    },
                                  );
                                  return;
                                }

                                try {
                                  const stringJson = body.split("window._IDK = ")[1].split("</")[0];

                                  let json = stringJson.replace(/([{,]\s*)(\w+)\s*:/g, '$1"$2":'); // Add quotes around property names
                                  json = json.replace(/'/g, '"');
                                  json = json.replace(/,\s*}/g, "}"); // Remove trailing commas

                                  const parsedJson = JSON.parse(json);

                                  form._csrf = parsedJson.csrf_token;
                                  form.hmac = parsedJson.templateModel.hmac;
                                  form.relayState = parsedJson.templateModel.relayState;
                                  form.legalDocuments = parsedJson.templateModel.legalDocuments;
                                  form.countryOfResidence = "DE";
                                  form.countryOfJurisdiction = "DE";
                                } catch (error) {
                                  this.log.error(
                                    "Error in consent form. Please login at https://skodaid.vwgroup.io/ and accept the consent manually",
                                  );
                                  this.log.error(error);
                                  reject();
                                  return;
                                }
                              }
                              const url = "https://" + resp.request.host + resp.req.path.split("?")[0];
                              this.log.debug(JSON.stringify(form));
                              request.post(
                                {
                                  url: url,
                                  jar: this.jar,
                                  headers: {
                                    "Content-Type": "application/x-www-form-urlencoded",
                                    "User-Agent": this.userAgent,
                                    Accept:
                                      "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3",
                                    "Accept-Language": "en-US,en;q=0.9",
                                    "Accept-Encoding": "gzip, deflate",
                                    "x-requested-with": this.xrequest,
                                  },
                                  form: qs
                                    .stringify(form)
                                    .replace(/true/g, "yes")
                                    .replace(/false/g, "no")
                                    .replace(/%5D%5B/g, "%5D.")
                                    .replace(/%5D=/g, "="),
                                  followAllRedirects: true,
                                  gzip: true,
                                },
                                (err, resp, body) => {
                                  if (err && err.message.indexOf("Invalid protocol:") === 0) {
                                    this.log.info("Auto accept succesful. Restart adapter in 10sec");
                                    setTimeout(() => {
                                      this.restart();
                                    }, 10 * 1000);
                                    return;
                                  }
                                  if (
                                    (err && err.message.indexOf("Invalid protocol:") !== -1) ||
                                    (resp && resp.statusCode >= 400)
                                  ) {
                                    this.log.warn("Failed to auto accept");
                                    err && this.log.error(err);
                                    resp && this.log.error(resp.statusCode.toString());
                                    body && this.log.error(JSON.stringify(body));
                                    reject();
                                    return;
                                  }
                                  this.log.info("Auto accept succesful. Restart adapter in 10sec");
                                  setTimeout(() => {
                                    this.restart();
                                  }, 10 * 1000);
                                },
                              );
                            },
                          );

                          reject();
                          return;
                        }
                        this.config.userid = resp.headers.location.split("&")[2].split("=")[1];
                        if (!this.stringIsAValidUrl(resp.headers.location)) {
                          if (resp.headers.location.indexOf("&error=") !== -1) {
                            const location = resp.headers.location;
                            this.log.error(
                              "Error: " + location.substring(location.indexOf("error="), location.length - 1),
                            );
                          } else {
                            this.log.error("No valid login url, please download the log and visit:");
                            this.log.error("http://" + resp.request.host + resp.headers.location);
                          }
                          reject();
                          return;
                        }

                        let getRequest = request.get(
                          {
                            url: resp.headers.location || "",
                            headers: {
                              "User-Agent": this.userAgent,
                              Accept:
                                "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3",
                              "Accept-Language": "en-US,en;q=0.9",
                              "Accept-Encoding": "gzip, deflate",
                              "x-requested-with": this.xrequest,
                            },
                            jar: this.jar,
                            gzip: true,
                            followAllRedirects: true,
                          },
                          (err, resp, body) => {
                            if (err) {
                              this.log.debug(err);
                              this.getTokens(getRequest, code_verifier, reject, resolve);
                            } else {
                              this.log.debug(body);
                              this.log.warn(
                                "No Token received visiting url and accept the permissions or login in the App and accept manually",
                              );
                              this.log.info(getRequest.uri.href);
                              const form = this.extractHidden(body);

                              getRequest = request.post(
                                {
                                  url: getRequest.uri.href,
                                  headers: {
                                    "Content-Type": "application/x-www-form-urlencoded",
                                    "User-Agent": this.userAgent,
                                    Accept:
                                      "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3",
                                    "Accept-Language": "en-US,en;q=0.9",
                                    "Accept-Encoding": "gzip, deflate",
                                    "x-requested-with": this.xrequest,
                                    referer: getRequest.uri.href,
                                  },
                                  form: form,
                                  jar: this.jar,
                                  gzip: true,
                                  followAllRedirects: true,
                                },
                                (err, resp, body) => {
                                  if (err) {
                                    this.getTokens(getRequest, code_verifier, reject, resolve);
                                  } else {
                                    this.log.error(
                                      "No Token received. Please try to logout and login in the latest MySkoda or MySeat App",
                                    );
                                    try {
                                      this.log.debug(JSON.stringify(body));
                                    } catch (err) {
                                      this.log.error(err);
                                      reject();
                                    }
                                  }
                                },
                              );
                            }
                          },
                        );
                      } catch (err2) {
                        this.log.error(
                          "Login was not successful, please check your login credentials and selected type",
                        );
                        err && this.log.error(err);
                        this.log.error(err2);
                        this.log.error(err2.stack);
                        reject();
                      }
                    },
                  );
                } catch (err) {
                  this.log.error(err);
                  reject();
                }
              },
            );
          } catch (err) {
            this.log.error(err);
            reject();
          }
        },
      );
    });
  }
  async cleanObjects(vin) {
    let remoteState = await this.getObjectAsync(vin + ".general.systemId");
    if (remoteState) {
      this.log.info("clean old states" + vin);
      await this.delObjectAsync(vin, { recursive: true });
    }
    remoteState = await this.getObjectAsync(vin + ".general.capabilities");
    if (remoteState) {
      this.log.info("clean old states" + vin);
      await this.delObjectAsync(vin, { recursive: true });
    }
    if (this.config.type === "seatcupra" || this.config.type === "seat") {
      remoteState = await this.getObjectAsync(vin + ".remote.targetTemperatureInCelsius");
      if (!remoteState) {
        this.log.info("clean old states" + vin);
        await this.delObjectAsync(vin, { recursive: true });
      }
    }
  }
  updateStatus() {
    if (this.config.type === "go") {
      this.getVehicles();
      return;
    } else if (this.config.type === "skodae") {
      this.vinArray.forEach((vin) => {
        this.getSkodaEStatus(vin);
      });
      // The wallbox endpoints need the classic token.
      if (this.pairedWallbox && !this.skodaClassicRefused) {
        this.getWcData(this.config.historyLimit);
      }
    } else if (this.config.type === "audidata") {
      this.vinArray.forEach((vin) => {
        this.getAudiDataStatus(vin).catch(() => {
          this.log.error("get audi data status Failed");
        });
      });
    } else if (this.config.type === "id") {
      // Classic BFF polling only runs when the device-flow login succeeded
      // (see onReady). Otherwise EU Data Act (its own 1-min timer) is the only
      // source and there is nothing to do here.
      if (this.vwIdClassic) {
        this.vinArray.forEach((vin) => {
          this.getIdStatus(vin).catch(() => {
            this.log.debug("get id status failed, refreshing VW ID device-flow token");
            this.refreshVwIdToken();
          });
        });
      }
      return;
    } else if (this.config.type === "audietron") {
      this.vinArray.forEach((vin) => {
        this.getIdStatus(vin).catch(() => {
          this.log.error("get id status Failed");
          this.refreshTokenv2().catch(() => {});
        });
      });
      return;
    } else if (this.config.type === "seatcupra" || this.config.type === "seat") {
      this.vinArray.forEach((vin) => {
        this.getSeatCupraStatus(vin);
      });
      return;
    } else if (this.config.type === "seatelli" || this.config.type === "skodapower") {
      this.getElliData(this.config.type).catch(() => {
        this.log.error("get elli Failed");
      });

      return;
    } else {
      this.vinArray.forEach((vin) => {
        this.statesArray.forEach((state) => {
          if (state.path == "tripdata") {
            this.tripTypes.forEach((tripType) => {
              this.getVehicleStatus(
                vin,
                state.url,
                state.path,
                state.element,
                state.element2,
                null,
                null,
                tripType,
              ).catch(() => {
                this.log.debug("error while getting " + state.url);
              });
            });
          } else {
            this.getVehicleStatus(vin, state.url, state.path, state.element, state.element2).catch(() => {
              this.log.debug("error while getting " + state.url);
            });
          }
        });
      });
    }
  }
  receiveLoginUrl() {
    return new Promise((resolve, reject) => {
      request(
        {
          method: "GET",
          url:
            "https://emea.bff.cariad.digital/user-login/v1/authorize?nonce=" +
            this.randomString(16) +
            "&redirect_uri=weconnect://authenticated",
          headers: {
            "user-agent": this.userAgent,
            accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "accept-language": "de-de",
          },
          jar: this.jar,
          gzip: true,
          followAllRedirects: false,
        },
        (err, resp, body) => {
          if (err || (resp && resp.statusCode >= 400)) {
            this.log.error("Failed in receive login url ");
            err && this.log.error(err);
            resp && this.log.error(resp.statusCode.toString());
            body && this.log.error(JSON.stringify(body));
            reject();
            return;
          }
          resolve(resp.request.href);
        },
      );
    });
  }
  replaceVarInUrl(url, vin, tripType) {
    const curHomeRegion = this.homeRegion[vin] || "https://msg.volkswagen.de";
    return url
      .replace("/$vin", "/" + vin + "")
      .replace("$homeregion/", curHomeRegion + "/")
      .replace("/$type/", "/" + this.type + "/")
      .replace("/$country/", "/" + this.country + "/")
      .replace("/$tripType", "/" + tripType);
  }


  getQmauth() {
    const timestamp = parseInt(Date.now() / 100000);
    this.log.debug(timestamp.toString());
    //credits to https://github.com/arjenvrh/audi_connect_ha/blob/master/custom_components/audiconnect/audi_services.py
    const xqmauth_secret = Buffer.from([
      26,
      256 - 74,
      256 - 103,
      37,
      256 - 84,
      23,
      256 - 102,
      256 - 86,
      78,
      256 - 125,
      256 - 85,
      256 - 26,
      113,
      256 - 87,
      71,
      109,
      23,
      100,
      24,
      256 - 72,
      91,
      256 - 41,
      6,
      256 - 15,
      67,
      108,
      256 - 95,
      91,
      256 - 26,
      71,
      256 - 104,
      256 - 100,
    ]);
    const xqmauth_val = crypto.createHmac("sha256", xqmauth_secret).update(timestamp.toString()).digest("hex");
    this.log.debug(timestamp.toString());
    return "v1:01da27b0:" + xqmauth_val;
  }
  async getTokensv2(getRequest, code_verifier, reject, resolve) {
    const url = getRequest.uri.query;
    this.log.debug(url);
    const queries = qs.parse(url);
    const body = {
      client_id: this.clientId,
      grant_type: "authorization_code",
      code: queries.code,
      redirect_uri: "myaudi:///",
      response_type: "token id_token",
      code_verifier: code_verifier,
    };
    const qmAuth = this.getQmauth();
    this.log.debug(qmAuth);
    this.log.debug(JSON.stringify(body));
    const assertionTokenV2 = await this.getAssertion("audi");

    request(
      {
        method: "POST",
        url: "https://emea.bff.cariad.digital/auth/v1/idk/oidc/token",
        headers: {
          accept: "application/json",
          "content-type": "application/x-www-form-urlencoded; charset=utf-8",
          "accept-charset": "utf-8",
          "x-qmauth": qmAuth,
          "accept-language": "de-de",
          "user-agent": this.userAgent,
          "x-platform": "android",
          "x-android-package-name": "de.myaudi.mobile.assistant",
          "x-assertion": assertionTokenV2,
        },
        jar: this.jar,
        gzip: true,
        followAllRedirects: true,
        body: qs.stringify(body),
      },
      (err, resp) => {
        if (err || (resp && resp.statusCode >= 400)) {
          this.log.error("Failed get tokensv2. Please check your if your local time is correct");
          err && this.log.error(err);
          resp && this.log.error(resp.statusCode.toString());
          resp && resp.body && this.log.error(JSON.stringify(resp.body));
          reject();
          return;
        }
        const idktokens = JSON.parse(resp.body);
        this.config.atoken = idktokens.access_token;
        this.config.rtoken = idktokens.refresh_token;
        request(
          {
            method: "POST",
            url: "https://emea.bff.cariad.digital/login/v1/audi/token",
            headers: {
              accept: "application/json",
              "content-type": "application/json; charset=utf-8",
              "accept-charset": "utf-8",
              "x-app-version": "4.13.0",
              "x-app-name": "myAudi",
              "accept-language": "de-de",
              "user-agent": this.userAgent,
            },
            jar: this.jar,
            gzip: true,
            followAllRedirects: false,
            body: JSON.stringify({
              token: this.config.atoken,
              grant_type: "id_token",
              stage: "live",
              config: "myaudi",
            }),
          },
          (err, resp) => {
            if (err || (resp && resp.statusCode >= 400)) {
              this.log.error("failed get audi token");
              err && this.log.error(err);
              resp && this.log.error(resp.statusCode.toString());
              body && this.log.error(JSON.stringify(body));
              reject();
              return;
            }
            if (this.config.type === "audi") {
              // eslint-disable-next-line
              this.getVWToken({}, jwtid_token, reject, resolve);
              return;
            }
            this.aaztoken = JSON.parse(resp.body);
            this.refreshTokenInterval && clearInterval(this.refreshTokenInterval);
            this.refreshTokenInterval = setInterval(() => {
              this.refreshTokenv2().catch(() => {});
            }, 0.9 * 60 * 60 * 1000); // 0.9hours
            this.getVWToken({}, idktokens.id_token, reject, resolve);
          },
        );
      },
    );
  }
  getTokens(getRequest, code_verifier, reject, resolve) {
    if (this.config.type === "audietron") {
      this.getTokensv2(getRequest, code_verifier, reject, resolve);
      return;
    }

    const hash = getRequest.uri.hash || getRequest.uri.query;
    const hashArray = hash.split("&");
    // eslint-disable-next-line no-unused-vars
    let state;
    let jwtauth_code;
    let jwtaccess_token;
    let jwtid_token;
    let jwtstate;
    hashArray.forEach((hash) => {
      const harray = hash.split("=");
      if (harray[0] === "#state" || harray[0] === "state") {
        state = harray[1];
      }
      if (harray[0] === "code") {
        jwtauth_code = harray[1];
      }
      if (harray[0] === "access_token") {
        jwtaccess_token = harray[1];
      }
      if (harray[0] === "id_token") {
        jwtid_token = harray[1];
      }
      if (harray[0] === "#state") {
        jwtstate = harray[1];
      }
    });
    // const state = hashArray[0].substring(hashArray[0].indexOf("=") + 1);
    // const jwtauth_code = hashArray[1].substring(hashArray[1].indexOf("=") + 1);
    // const jwtaccess_token = hashArray[2].substring(hashArray[2].indexOf("=") + 1);
    // const jwtid_token = hashArray[5].substring(hashArray[5].indexOf("=") + 1);

    let method = "POST";
    let body = "auth_code=" + jwtauth_code + "&id_token=" + jwtid_token;
    let url = "https://tokenrefreshservice.apps.emea.vwapps.io/exchangeAuthCode";
    let headers = {
      // "user-agent": this.userAgent,
      "X-App-version": this.xappversion,
      "content-type": "application/x-www-form-urlencoded",
      "x-app-name": this.xappname,
      accept: "application/json",
    };
    if (this.config.type === "vw" || this.config.type === "vwv2") {
      body += "&code_verifier=" + code_verifier;
    } else {
      const brand = this.config.type === "skodae" ? "skoda" : this.config.type;
      body += "&brand=" + brand;
    }
    if (this.config.type === "skodae") {
      // Parse query parameters instead of hash (VW/Skoda changed the login flow)
      const parsedParameters = qs.parse(getRequest.uri.query || hash);
      // this.config.atoken = parsedParameters.access_token;
      let systemId = "TECHNICAL";
      if (this.clientId === "7f045eee-7003-4379-9968-9355ed2adb06@apps_vw-dilab_com") {
        systemId = "CONNECT";
      }
      method = "POST";
      url =
        "https://mysmob.api.connect.skoda-auto.cz/api/v1/authentication/exchange-authorization-code?tokenType=" +
        systemId;
      body = JSON.stringify({
        code: parsedParameters.code,
        redirectUri: "myskoda://redirect/login/",
        verifier: code_verifier,
      });
      headers = {
        accept: "*/*",
        // authorization: "Bearer " + parsedParameters.id_token,
        "content-type": "application/json",
        "user-agent": this.skodaUserAgent,
        "accept-language": "de-de",
      };
    }
    if (this.config.type === "go") {
      url = "https://dmp.apps.emea.vwapps.io/mobility-platform/token";
      body =
        "code=" +
        jwtauth_code +
        "&client_id=" +
        this.clientId +
        "&redirect_uri=vwconnect://de.volkswagen.vwconnect/oauth2redirect/identitykit&grant_type=authorization_code&code_verifier=" +
        code_verifier;
    }
    if (this.config.type === "seatcupra" || this.config.type === "seat") {
      url = "https://ola.prod.code.seat.cloud.vwgroup.com/authorization/api/v1/token";
      body =
        "code=" +
        jwtauth_code +
        "&client_id=" +
        this.clientId +
        "&redirect_uri=" +
        this.redirect +
        "&grant_type=authorization_code&code_verifier=" +
        code_verifier;
      const basicAuth = Buffer.from(this.clientId + ":").toString("base64");
      headers = {
        accept: "*/*",
        "content-type": "application/x-www-form-urlencoded; charset=utf-8",
        authorization: "Basic " + basicAuth,
        "user-agent": "OLACupra/2.16.0 (Android 14; Pixel 8; Google) Mobile",
        "accept-language": "de-de",
      };
    }
    if (this.config.type === "audidata") {
      url = "https://audi-global-dmp.apps.emea.vwapps.io/mobility-platform/token";
      body =
        "code=" +
        jwtauth_code +
        "&client_id=" +
        this.clientId +
        "&redirect_uri=acpp://de.audi.connectplugandplay/oauth2redirect/identitykit&grant_type=authorization_code&code_verifier=" +
        code_verifier;
    }
    if (this.config.type === "id") {
      url = "https://emea.bff.cariad.digital/user-login/login/v1";
      body = JSON.stringify({
        state: jwtstate,
        id_token: jwtid_token,
        redirect_uri: "weconnect://authenticated",
        region: "emea",
        access_token: jwtaccess_token,
        authorizationCode: jwtauth_code,
      });
      // @ts-ignore
      headers = {
        accept: "*/*",
        "content-type": "application/json",
        "x-newrelic-id": "VgAEWV9QDRAEXFlRAAYPUA==",
        "user-agent": this.userAgent,
        "accept-language": "de-de",
        "x-android-package-name": this.androidPackageName,
      };
      if (this.type === "Wc") {
        method = "GET";
        url =
          "https://prod.emea.cbs.charging.cariad.digital/user-identity/v1/identity/login?redirect_uri=wecharge://authenticated&code=" +
          jwtauth_code;
        headers["x-api-key"] = "yabajourasW9N8sm+9F/oP==";
      }
    }
    if (this.config.type === "audi") {
      this.getVWToken({}, jwtid_token, reject, resolve);
      return;
    }
    if (this.config.type === "seatelli" || this.config.type === "skodapower") {
      url = "https://api.elli.eco/identity/v1/loginOrSignupWithIdKit";
      let brand = "seat";
      let redirect = "Seat-elli-hub://opid";
      if (this.config.type === "skodapower") {
        brand = "skoda";
        redirect = "skoda-hub://opid";
      }
      body = JSON.stringify({
        brand: brand,
        grant_type: "authorization_code",
        code: jwtauth_code,
        redirect_uri: redirect,
        code_verifier: code_verifier,
      });
      // @ts-ignore
      headers = {
        "Content-Type": "application/json",
        Accept: "application/json",
        "User-Agent": this.userAgent,
        "Accept-Language": "de-DE",
      };
    }
    request(
      {
        method: method,
        url: url,
        headers: headers,
        body: body,
        jar: this.jar,
        gzip: true,
        followAllRedirects: false,
      },
      (err, resp, body) => {
        if (!err && resp && resp.statusCode === 403 && this.config.type === "skodae") {
          // Škoda refuses the MySkoda token exchange for third-party clients
          // (since 2026-11-24). _handleLoginFailure reports it once and stops
          // the classic login instead of printing the generic hints.
          this.skodaClassicRefused = true;
          reject();
          return;
        }
        if (err || (resp && resp.statusCode >= 400)) {
          this.log.error("Failed to get token");
          this.log.error("Please try an alternative type like Seat Cupra#2 or Etron");
          err && this.log.error(err);
          resp && this.log.error(resp.statusCode.toString());
          body && this.log.error(JSON.stringify(body));
          reject();
          return;
        }
        try {
          const tokens = JSON.parse(body);

          this.getVWToken(tokens, jwtid_token, reject, resolve);
        } catch (err) {
          this.log.error(err);
          reject();
        }
      },
    );
  }

  async getVWToken(tokens, jwtid_token, reject, resolve) {
    if (this.config.type !== "audi" && this.config.type !== "audietron") {
      if (Object.keys(tokens).length > 0) {
        this.config.atoken = tokens.access_token || tokens.accessToken;
        this.config.rtoken = tokens.refresh_token || tokens.refreshToken;
      }
      if (this.config.type === "id" || this.config.type === "skodae") {
        this.log.info(`History limit: ${this.config.historyLimit}, set to -1 to disable wallcharging login`);
        if (this.config.historyLimit == -1) {
          this.log.info("History limit is set to -1, no wall charging login");
        } else {
          //check paired wallbox
          await axios({
            method: "get",
            maxBodyLength: Infinity,
            url: "https://prod.emea.mobile.charging.cariad.digital/headless/charging_stations/check_paired",
            headers: {
              "X-Api-Version": "1",
              traceparent: "00-96318317ce184ee8b7e9528586f4ffec-2b2afd705c4a4a58-01",
              Authorization: "Bearer " + this.config.atoken,
              Host: "prod.emea.mobile.charging.cariad.digital",
              Connection: "Keep-Alive",
              "User-Agent": "okhttp/4.12.0",
              "X-Debug-Log": "true",
              "Content-Type": "application/json",
              "Accept-Language": "de-DE",
              "X-Brand": this.xbrand,
              "X-Platform": "android",
              "X-Device-Timezone": "Europe/Berlin",
              "X-Sdk-Version": "4.5.4-(2025.18.0)",
              "X-Use-BffError-V2": "true",
              "X-Device-Manufacturer": "google",
              "X-Device-Name": "Pixel 4a",
              "X-Device-OS-Name": "13",
              "X-Device-OS-Version": "33",
            },
          })
            .then((response) => {
              if (response.data && response.data.hasPairedChargingStation) {
                this.log.info("Wallbox is paired");
                this.pairedWallbox = true;
                this.getWcData(this.config.historyLimit);
              } else {
                this.log.info("Wallbox is not paired");
              }
            })
            .catch((error) => {
              this.log.info('No wallbox found code: "' + error.response.status + '"');
              this.log.debug(error);
            });
        }
      }
      if (this.config.type === "id") {
        // Don't overwrite if already set from BFF token exchange
        if (!this.config.atoken) {
          this.config.atoken = tokens.access_token || tokens.accessToken;
        }
        if (!this.config.rtoken) {
          this.config.rtoken = tokens.refresh_token || tokens.refreshToken;
        }

        //configure for wallcharging login

        this.refreshTokenInterval = setInterval(() => {
          this.refreshIDToken().catch(() => {});
        }, 0.89 * 60 * 60 * 1000); // 0.89 hours
        this.log.info("ID login successfull");

        resolve();
        return;
      }

      if (this.clientId != "7f045eee-7003-4379-9968-9355ed2adb06@apps_vw-dilab_com") {
        this.secondAccessToken = tokens.accessToken;
        this.secondRefreshToken = tokens.refreshToken;
      }

      if (this.config.type === "seatelli" || this.config.type === "skodapower") {
        this.config.atoken = tokens.token;
      }
      if (this.config.type === "skodae") {
        if (this.refreshTokenInterval) {
          clearInterval(this.refreshTokenInterval);
        }
        this.refreshTokenInterval = setInterval(() => {
          this.refreshSkodaEToken().catch(() => {});
        }, 0.9 * 60 * 60 * 1000); // 0.9hours
        resolve();
        return;
      }
      if (this.config.type === "seatcupra" || this.config.type === "seat") {
        if (this.refreshTokenInterval) {
          clearInterval(this.refreshTokenInterval);
        }
        this.refreshTokenInterval = setInterval(async () => {
          await this.refreshSeatCupraToken().catch(() => {});
        }, 0.935 * 60 * 60 * 1000); // 0.9hours
        resolve();
        return;
      }
      if (this.refreshTokenInterval) {
        clearInterval(this.refreshTokenInterval);
      }
      this.refreshTokenInterval = setInterval(() => {
        this.refreshToken().catch(() => {
          this.log.error("Refresh Token was not successful");
        });
        if (this.secondAccessToken) {
          this.refreshToken(null, true).catch(() => {
            this.log.error("Refresh Second Token was not successful");
          });
        }
      }, 0.9 * 60 * 60 * 1000); // 0.9hours
    }
    if (
      this.config.type === "go" ||
      this.config.type === "id" ||
      this.config.type === "skodae" ||
      this.config.type === "seatcupra" ||
      this.config.type === "seat" ||
      this.config.type === "seatelli" ||
      this.config.type === "skodapower" ||
      this.config.type === "audidata"
    ) {
      resolve();
      return;
    }
    request.post(
      {
        url: "https://mbboauth-1d.prd.ece.vwg-connect.com/mbbcoauth/mobile/oauth2/v1/token",
        headers: {
          "User-Agent": this.userAgent,
          "X-App-Version": this.xappversion,
          "X-App-Name": this.xappname,
          "X-Client-Id": this.xclientId,
          Host: "mbboauth-1d.prd.ece.vwg-connect.com",
        },
        form: {
          grant_type: "id_token",
          token: jwtid_token || tokens.id_token,
          scope: "sc2:fal",
        },
        jar: this.jar,
        gzip: true,
        followAllRedirects: true,
      },
      (err, resp, body) => {
        if (err || (resp && resp.statusCode >= 400)) {
          this.log.error("Failed to get VWToken");
          err && this.log.error(err);
          resp && this.log.error(resp.statusCode.toString());
          body && this.log.error(JSON.stringify(body));
          resolve();
          return;
        }
        try {
          const tokens = JSON.parse(body);
          this.config.vwatoken = tokens.access_token;
          this.config.vwrtoken = tokens.refresh_token;
          if (this.vwrefreshTokenInterval) {
            clearInterval(this.vwrefreshTokenInterval);
          }
          this.vwrefreshTokenInterval = setInterval(() => {
            this.refreshToken(true).catch(() => {
              this.log.error("Refresh Token was not successful");
            });
          }, 0.9 * 60 * 60 * 1000); //0.9hours
          resolve();
        } catch (err) {
          this.log.error(err);
          reject();
        }
      },
    );
  }

  refreshToken(isVw, useSecondToken) {
    // Škoda refused the classic login: there is no token to refresh, and the
    // restart on failure would only repeat the refusal.
    if (this.skodaClassicRefused) return Promise.reject(new Error("MySkoda classic login refused"));
    let url = "https://tokenrefreshservice.apps.emea.vwapps.io/refreshTokens";
    let rtoken = this.config.rtoken;
    if (useSecondToken) {
      rtoken = this.secondRefreshToken;
    }
    let body = "refresh_token=" + rtoken;
    let form = "";
    let brand = this.config.type === "skodae" ? "skoda" : this.config.type;
    if (this.config.type === "vwv2") {
      brand = "vw";
    }

    if (this.config.type === "seatelli") {
      brand = "seat";
    }
    body = "brand=" + brand + "&" + body;
    let headers = {
      "user-agent": this.userAgent,
      "content-type": "application/x-www-form-urlencoded",
      "X-App-version": this.xappversion,
      "X-App-name": this.xappname,
      "X-Client-Id": this.xclientId,
      accept: "application/json",
    };
    if (isVw) {
      url = "https://mbboauth-1d.prd.ece.vwg-connect.com/mbbcoauth/mobile/oauth2/v1/token";
      rtoken = this.config.vwrtoken;
      body = "grant_type=refresh_token&scope=sc2%3Afal&token=" + rtoken; //+ "&vin=" + vin;
    } else if (this.config.type === "go") {
      url = "https://dmp.apps.emea.vwapps.io/mobility-platform/token";
      body = "";
      // @ts-ignore
      form = {
        scope: "openid+profile+address+email+phone",
        client_id: this.clientId,
        grant_type: "refresh_token",
        refresh_token: rtoken,
      };
    } else if (this.config.type === "audidata") {
      url = "https://audi-global-dmp.apps.emea.vwapps.io/mobility-platform/token";
      body = "";
      // @ts-ignore
      form = {
        scope: "openid+profile+address+email+phone",
        client_id: this.clientId,
        grant_type: "refresh_token",
        refresh_token: rtoken,
      };
    } else if (this.config.type === "seatelli" || this.config.type === "skodapower") {
      url = "https://api.elli.eco/identity/v1/loginOrSignupWithIdkit";
      body = this.config.type === "seatelli" ? "seat" : "skoda";
      body = JSON.stringify({
        brand: brand,
        grant_type: "refresh_token",
        refresh_token: rtoken,
      });
      // @ts-ignore
      headers = {
        "Content-Type": "application/json",
        Accept: "application/json",
        "user-agent": this.userAgent,
        "Accept-Language": "de-DE",
      };
    }
    return new Promise((resolve, reject) => {
      this.log.debug("refreshToken ");
      this.log.debug(isVw ? "vw" : "");
      this.log.debug(`${url} ${body} ${JSON.stringify(form)}`);
      request.post(
        {
          url: url,
          headers: headers,
          body: body,
          form: form,
          gzip: true,
          followAllRedirects: true,
        },
        (err, resp, body) => {
          if (this.skodaClassicRefused) {
            reject(new Error("MySkoda classic login refused"));
            return;
          }
          if (err || (resp && resp.statusCode >= 400)) {
            this.log.error("Failing to refresh token. ");
            this.log.error(isVw ? "VwToken" : "");
            err && this.log.error(err);
            body && this.log.error(body);
            resp && this.log.error(resp.statusCode.toString());
            this.log.error("Restart adapter in 10min");
            setTimeout(() => {
              // A refusal in the meantime disabled the classic login.
              if (this.skodaClassicRefused) return;
              this.restart();
            }, 10 * 60 * 1000);

            reject();
            return;
          }
          try {
            this.log.debug(url);
            this.log.debug("Token refreshed");
            this.log.debug(JSON.stringify(body));
            const tokens = JSON.parse(body);
            if (tokens.error) {
              this.log.error(JSON.stringify(body));
              clearTimeout(this.refreshTokenTimeout);
              this.refreshTokenTimeout = setTimeout(() => {
                this.refreshTokenTimeout = null;
                this.refreshToken(isVw).catch(() => {
                  this.log.error("refresh token failed");
                });
              }, 5 * 60 * 1000);
              reject();
              return;
            }
            if (isVw) {
              this.config.vwatoken = tokens.access_token;
              if (tokens.refresh_token) {
                this.config.vwrtoken = tokens.refresh_token;
              }
            } else {
              if (useSecondToken) {
                this.secondAccessToken = tokens.access_token;
                this.secondRefreshToken = tokens.refresh_token;
                resolve();
                return;
              }
              this.config.atoken = tokens.access_token;
              if (tokens.refresh_token) {
                this.config.rtoken = tokens.refresh_token;
              }
              if (tokens.accessToken) {
                this.config.atoken = tokens.accessToken;
                this.config.rtoken = tokens.refreshToken;
              }
              if (tokens.token) {
                this.config.atoken = tokens.token;
              }
            }
            resolve();
          } catch (err) {
            this.log.error("Failing to parse refresh token. The instance will do restart and try a relogin.");
            this.log.error(err);
            this.log.error(JSON.stringify(body));
            this.log.error(resp.statusCode.toString());
            this.log.error(err.stack);
            this.restart();
          }
        },
      );
    });
  }

  async getPersonalData() {
    if (
      this.config.type === "audi" ||
      this.config.type === "go" ||
      this.config.type === "audidata" ||
      this.config.type === "audietron" ||
      this.config.type === "id" ||
      this.config.type === "seatelli" ||
      this.config.type === "skodapower"
    ) {
      return;
    }
    if (this.config.type === "skodae") {
      await axios({
        method: "get",
        url: "https://mysmob.api.connect.skoda-auto.cz/api/v1/users",
        headers: {
          "User-Agent": this.skodaUserAgent,
          Authorization: "Bearer " + this.config.atoken,
        },
      })
        .then((response) => {
          this.log.debug("get user data " + JSON.stringify(response.data));
          this.skodaUser = response.data.id;
        })
        .catch((error) => {
          this.log.error("get user data Failed");
          this.log.error(error);
        });
      return;
    }
    if (this.config.type === "seatcupra" || this.config.type === "seat") {
      this.seatcupraUser = await axios({
        method: "get",
        url: "https://identity-userinfo.vwgroup.io/oidc/userinfo",
        headers: {
          accept: "*/*",
          authorization: "Bearer " + this.config.atoken,
          "accept-language": "de-DE,de;q=0.9",
          "user-agent": this.userAgent,
        },
      })
        .then((res) => {
          return res.data.sub;
        })
        .catch((error) => {
          this.log.error(error);
          error.response && this.log.error(JSON.stringify(error.response.data));
        });

      return;
    }

    this.log.debug("getData");
    await axios({
      method: "post",
      url:
        "https://profileintegrityservice.apps.emea.vwapps.io/iaa/pic/v1/users/" + this.config.userid + "/check-profile",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Authorization: this.config.atoken,
      },
      data: { scopeId: "commonMandatoryFields" },
    })
      .then((res) => {
        this.log.info(JSON.stringify(res.data));
        this.config.identifier = res.data.mbbUserId;
      })
      .catch((error) => {
        this.log.debug(error);
        error.response && this.log.debug(JSON.stringify(error.response.data));
      });
  }
  getHomeRegion(vin) {
    return new Promise((resolve, reject) => {
      this.log.debug("getHomeRegion");
      request.get(
        {
          url: "https://mal-1a.prd.ece.vwg-connect.com/api/cs/vds/v1/vehicles/" + vin + "/homeRegion",
          headers: {
            "user-agent": this.userAgent,
            "X-App-version": this.xappversion,
            "X-App-name": this.xappname,
            authorization: "Bearer " + this.config.vwatoken,
            accept: "application/json",
          },
          followAllRedirects: true,
          gzip: true,
          json: true,
        },
        (err, resp, body) => {
          if (err || (resp && resp.statusCode >= 400)) {
            this.log.debug(vin + ": set default homeregion");
            this.homeRegion[vin] = "https://fal-3a.prd.eu.dp.vwg-connect.com";
            this.homeRegionSetter[vin] = "https://mal-3a.prd.eu.dp.vwg-connect.com/";
            resolve();
            return;
          }
          try {
            if (body.error) {
              this.log.error(JSON.stringify(body.error));
              reject();
            }
            this.log.debug(vin + ": " + JSON.stringify(body));
            this.homeRegion[vin] = "https://msg.volkswagen.de";
            if (body.homeRegion && body.homeRegion.baseUri && body.homeRegion.baseUri.content) {
              if (body.homeRegion.baseUri.content !== "https://mal-1a.prd.ece.vwg-connect.com/api") {
                this.homeRegion[vin] = body.homeRegion.baseUri.content.split("/api")[0].replace("mal-", "fal-");
                this.homeRegionSetter[vin] = body.homeRegion.baseUri.content.split("/api")[0];
                this.log.debug("Set URL to: " + this.homeRegion[vin]);
              }
            }
            resolve();
          } catch (err) {
            this.log.error(err);
            reject();
          }
        },
      );
    });
  }

  getVehicles() {
    return new Promise((resolve, reject) => {
      if (this.config.type === "seatelli" || this.config.type === "skodapower") {
        resolve();
        return;
      }
      let method = "get";
      let body = {};
      let url =
        "https://mal-3a.prd.eu.dp.vwg-connect.com/api/usermanagement/users/v2/users/" +
        this.config.identifier +
        "/vehicles";
      let headers = {
        "User-Agent": this.userAgent,
        "X-App-Version": this.xappversion,
        "X-App-Name": this.xappname,
        Authorization: "Bearer " + this.config.vwatoken,
        Accept: "application/json",
      };
      if (this.config.type === "go") {
        url = "https://dmp.apps.emea.vwapps.io/mobility-platform/vehicles";
        // @ts-ignore
        headers = {
          "user-agent": "okhttp/3.9.1",
          authorization: "Bearer " + this.config.atoken,
          "accept-language": "de-DE",
          "dmp-api-version": "v2.0",
          "dmp-client-info": "Android/7.0/VW Connect/App/2.9.4",
          accept: "application/json;charset=UTF-8",
        };
      }
      if (this.config.type === "audidata") {
        url = "https://audi-global-dmp.apps.emea.vwapps.io/mobility-platform/vehicles";
        // @ts-ignore
        headers = {
          "user-agent": "okhttp/3.9.1",
          authorization: "Bearer " + this.config.atoken,
          "accept-language": "de-DE",
          "dmp-api-version": "v2.0",
          "dmp-client-info": this.userAgent,
          accept: "application/json;charset=UTF-8",
        };
      }
      if (this.config.type === "audietron") {
        method = "post";
        url = "https://app-api.live-my.audi.com/vgql/v1/graphql";
        // @ts-ignore
        headers = {
          "user-agent": this.userAgent,
          authorization: "Bearer " + (this.aaztoken ? this.aaztoken.access_token : this.config.atoken),
          "accept-language": "de-DE",
          "dmp-api-version": "v2.0",
          "dmp-client-info": this.userAgent,
          accept: "application/json;charset=UTF-8",
        };
        body = {
          query:
            "query vehicleList {\n  userVehicles {\n    vin\n    mappingVin\n    csid\n    commissionNumber\n    type\n    devicePlatform\n    mbbConnect\n    userRole {\n      role\n    }\n    vehicle {\n      classification {\n        driveTrain\n      }\n    }\n    nickname\n  }\n}",
        };
      }
      if (this.config.type === "id") {
        url = "https://emea.bff.cariad.digital/vehicle/v1/vehicles";
        // @ts-ignore
        headers = {
          accept: "*/*",
          "content-type": "application/json",
          "content-version": "1",
          "x-newrelic-id": "VgAEWV9QDRAEXFlRAAYPUA==",
          "user-agent": this.userAgent,
          "accept-language": "de-de",
          authorization: "Bearer " + this.config.atoken,
        };
      }
      if (this.config.type === "skodae" || this.config.type === "skoda") {
        url =
          "https://mysmob.api.connect.skoda-auto.cz/api/v2/garage?connectivityGenerations=MOD1&connectivityGenerations=MOD2&connectivityGenerations=MOD3&connectivityGenerations=MOD4";
        // @ts-ignore
        headers = {
          accept: "application/json",
          "content-type": "application/json;charset=utf-8",
          "user-agent": this.skodaUserAgent,
          "accept-language": "de-de",
          authorization: "Bearer " + this.config.atoken,
        };
      }
      if (this.config.type === "seatcupra" || this.config.type === "seat") {
        url = "https://ola.prod.code.seat.cloud.vwgroup.com/v2/users/" + this.seatcupraUser + "/garage/vehicles";
        // @ts-ignore
        headers = {
          accept: "application/json",
          "content-type": "application/json;charset=utf-8",
          "user-agent": "OLACupra/2.16.0 (Android 14; Pixel 8; Google) Mobile",
          "accept-language": "de-de",
          authorization: "Bearer " + this.config.atoken,
          "app-brand": this.config.type === "seat" ? "seat" : "cupra",
          "app-market": "android",
          "app-version": "2.16.0",
          "User-ID": this.seatcupraUser,
          origin: "app",
        };
      }

      request(
        {
          method: method,
          url: url,
          headers: headers,
          followAllRedirects: true,
          gzip: true,
          json: true,
          ...(Object.keys(body).length && { body }),
        },
        async (err, resp, body) => {
          if (err || (resp && resp.statusCode >= 400)) {
            if (resp && resp.statusCode === 429) {
              this.log.error(
                "Too many requests. Please turn on your car to send new requests. Maybe force update/update erzwingen is too often.",
              );
            }
            err && this.log.error(err);
            body && this.log.error(JSON.stringify(body));
            resp && this.log.error(resp.statusCode.toString());
            reject();
            return;
          }
          try {
            if (body.errorCode) {
              this.log.error(JSON.stringify(body));
              reject();
              return;
            }
            this.log.debug(JSON.stringify(body));
            if (this.config.type === "id") {
              this.log.info("Found " + body.data.length + " vehicles");
              for (const element of body.data) {
                const vin = element.vin;
                await this.cleanObjects(vin);
                this.log.info(`Create vehicle ${vin}`);
                if (!vin) {
                  this.log.info("No vin found for:" + JSON.stringify(element));
                  return;
                }
                this.vinArray.push(vin);
                this.extendObject(element.vin, {
                  type: "device",
                  common: {
                    name: element.nickname,
                    role: "indicator",
                    type: "mixed",
                    write: false,
                    read: true,
                  },
                  native: {},
                });
                this.extractKeys(this, vin + ".general", element);

                this.extendObject(vin + ".remote", {
                  type: "channel",
                  common: {
                    name: "Remote Control",
                  },
                  native: {},
                });
                this.extendObject(vin + ".remote.charging", {
                  type: "state",
                  common: {
                    name: "Start/Stop Battery Charge",
                    type: "boolean",
                    role: "button",
                    def: false,
                    write: true,
                  },
                  native: {},
                });

                this.extendObject(vin + ".remote.climatisation", {
                  type: "state",
                  common: {
                    name: "Start/Stop Climatisation Target Temp => status.climatisationSettings",
                    type: "boolean",
                    role: "button",
                    def: false,
                    write: true,
                  },
                  native: {},
                });
                this.extendObject(vin + ".remote.access", {
                  type: "state",
                  common: {
                    name: "Lock = True  or Unlock = False Car",
                    type: "boolean",
                    role: "button",
                    def: false,
                    write: true,
                  },
                  native: {},
                });
                this.extendObject(vin + ".remote.auxiliaryheating", {
                  type: "state",
                  common: {
                    name: "Standheizung Aux Heating",
                    type: "boolean",
                    role: "button",
                    def: false,
                    write: true,
                  },
                  native: {},
                });
                this.extendObject(vin + ".remote.windowheating", {
                  type: "state",
                  common: {
                    name: "Scheibenheizung Window Heating",
                    type: "boolean",
                    role: "button",
                    def: false,
                    write: true,
                  },
                  native: {},
                });
                this.extendObject(vin + ".remote.refresh", {
                  type: "state",
                  common: {
                    name: "Refresh Data",
                    type: "boolean",
                    role: "button",
                    def: false,
                    write: true,
                  },
                  native: {},
                });
                this.extendObject(vin + ".remote.vehiclewakeuptrigger", {
                  type: "state",
                  common: {
                    name: "Wake up car and refresh data only every 15min allowed",
                    type: "boolean",
                    role: "button",
                    def: false,
                    write: true,
                  },
                  native: {},
                });
                this.extendObject(vin + ".remote.honkandflash", {
                  type: "state",
                  common: {
                    name: "Hupen und Licht Honk and Flash",
                    type: "boolean",
                    role: "button",
                    def: false,
                    write: true,
                  },
                  native: {},
                });
                this.extendObject(vin + ".remote.flash", {
                  type: "state",
                  common: {
                    name: "Licht Flash",
                    type: "boolean",
                    role: "button",
                    def: false,
                    write: true,
                  },
                  native: {},
                });
                this.extendObject(vin + ".remote.lock", {
                  type: "state",
                  common: {
                    name: "Lock ",
                    type: "boolean",
                    role: "switch",
                    write: true,
                  },
                  native: {},
                });

                this.extendObject(vin + ".remote.lockv2", {
                  type: "state",
                  common: {
                    name: "Lock v2",
                    type: "boolean",
                    role: "switch",
                    write: true,
                  },
                  native: {},
                });
              }
              resolve();
              return;
            }
            if (this.config.type === "go") {
              body.forEach((element) => {
                const vin = element.vehicle.vin;
                this.extendObject(element.vehicle.vin, {
                  type: "device",
                  common: {
                    name: element.licencePlate,
                    role: "indicator",
                    type: "mixed",
                    write: false,

                    read: true,
                  },
                  native: {},
                });
                const adapter = this;

                traverse(element).forEach(function (value) {
                  if (this.path.length > 0 && this.isLeaf) {
                    const modPath = this.path;
                    this.path.forEach((pathElement, pathIndex) => {
                      if (!isNaN(parseInt(pathElement))) {
                        let stringPathIndex = parseInt(pathElement) + 1 + "";
                        while (stringPathIndex.length < 2) stringPathIndex = "0" + stringPathIndex;
                        const key = this.path[pathIndex - 1] + stringPathIndex;
                        const parentIndex = modPath.indexOf(pathElement) - 1;
                        modPath[parentIndex] = key;
                        modPath.splice(parentIndex + 1, 1);
                      }
                    });
                    let name = this.key;
                    if (typeof this.key === "number") {
                      name = this.key.toString();
                    }
                    adapter
                      .setObjectNotExistsAsync(vin + ".status." + modPath.join("."), {
                        type: "state",
                        common: {
                          name: name,
                          role: "indicator",
                          type: typeof value,
                          write: false,
                          read: true,
                        },
                        native: {},
                      })
                      .then(() => {
                        if (typeof value === "object") {
                          value = JSON.stringify(value);
                        }
                        adapter.setState(vin + ".status." + modPath.join("."), value || this.node, true);
                      })
                      .catch((error) => {
                        adapter.log.error(error);
                      });
                  }
                });
              });
              resolve();
              return;
            }
            if (this.config.type === "audidata") {
              body.forEach(async (element) => {
                const vin = element.vehicle.vin;
                this.vinArray.push(vin);
                await this.extendObjectAsync(vin, {
                  type: "device",
                  common: {
                    name: vin,
                    role: "indicator",
                    type: "string",
                    write: false,
                    read: true,
                  },
                  native: {},
                });
              });
              resolve();
              return;
            }
            if (this.config.type === "seatcupra" || this.config.type === "seat") {
              this.log.info("Found " + body.vehicles.length + " vehicles");

              for (const element of body.vehicles) {
                const vin = element.vin;
                await this.cleanObjects(vin);
                if (!vin) {
                  this.log.info("No vin found for:" + JSON.stringify(element));
                  return;
                }
                this.vinArray.push(vin);

                await this.extractKeys(this, vin + ".general", element);
                await this.extendObject(element.vin, {
                  type: "device",
                  common: {
                    name: element.vehicleNickname,
                    role: "indicator",
                    type: "mixed",
                    write: false,
                    read: true,
                  },
                  native: {},
                });
                this.extendObject(vin + ".remote", {
                  type: "channel",
                  common: {
                    name: "Remote controls",
                    write: true,
                  },
                  native: {},
                });
                this.extendObject(vin + ".remote.charging", {
                  type: "state",
                  common: {
                    name: "Start/Stop Battery Charge",
                    type: "boolean",
                    role: "button",
                    write: true,
                  },
                  native: {},
                });

                this.extendObject(vin + ".remote.climatisation", {
                  type: "state",
                  common: {
                    name: "Start/Stop Climatisation",
                    type: "boolean",
                    role: "button",
                    write: true,
                  },
                  native: {},
                });
                this.extendObject(vin + ".remote.access", {
                  type: "state",
                  common: {
                    name: "Lock = True  or Unlock = False Car",
                    type: "boolean",
                    role: "button",
                    def: false,
                    write: true,
                  },
                  native: {},
                });
                this.extendObject(vin + ".remote.windowheating", {
                  type: "state",
                  common: {
                    name: "Scheibenheizung Window Heating",
                    type: "boolean",
                    role: "button",
                    def: false,
                    write: true,
                  },
                  native: {},
                });
                this.extendObject(vin + ".remote.ventilation", {
                  type: "state",
                  common: {
                    name: "Start/Stop Ventilation",
                    type: "boolean",
                    role: "button",
                    def: false,
                    write: true,
                  },
                  native: {},
                });
                this.extendObject(vin + ".remote.targetTemperatureInCelsius", {
                  type: "state",
                  common: {
                    name: "Air-conditioning Temp in Celsius",
                    type: "number",
                    role: "value.temperature",
                    write: true,
                  },
                  native: {},
                });
                this.extendObject(vin + ".renders.isDefault", {
                  type: "state",
                  common: {
                    name: "is Default",
                    type: "boolean",
                    role: "indicator",
                    write: false,
                  },
                  native: {},
                });
                this.extendObject(vin + ".renders.front", {
                  type: "state",
                  common: {
                    name: "Front view",
                    type: "string",
                    role: "text.url",
                    write: false,
                  },
                  native: {},
                });
                this.extendObject(vin + ".renders.rear", {
                  type: "state",
                  common: {
                    name: "Rear view",
                    type: "string",
                    role: "text.url",
                    write: false,
                  },
                  native: {},
                });
                this.extendObject(vin + ".renders.side", {
                  type: "state",
                  common: {
                    name: "Side view",
                    type: "string",
                    role: "text.url",
                    write: false,
                  },
                  native: {},
                });
                this.extendObject(vin + ".renders.top", {
                  type: "state",
                  common: {
                    name: "Top view",
                    type: "string",
                    role: "text.url",
                    write: false,
                  },
                  native: {},
                });
              }
              resolve();
              return;
            }
            if (this.config.type === "skodae" || this.config.type === "skoda") {
              this.log.info(`Found ${body.vehicles.length} vehicles`);

              for (const element of body.vehicles) {
                const vin = element.vin;
                await this.cleanObjects(vin);

                const name = element.title + " " + element.licensePlate;
                this.vinArray.push(vin);
                await this.extendObject(element.vin, {
                  type: "device",
                  common: {
                    name: name,
                    role: "indicator",
                    type: "string",
                    write: false,
                    read: true,
                  },
                  native: {},
                });

                this.extractKeys(this, element.vin + ".general", element).catch((error) => {
                  this.log.error("Failed to extract");
                  this.log.error(error);
                });
                await this.extendObject(vin + ".mqtt", {
                  type: "channel",
                  common: {
                    name: "Live Events and Operation",
                    role: "indicator",
                    type: "mixed",
                    write: false,
                    read: true,
                  },
                  native: {},
                });
                await this.extendObject(vin + ".mqtt.events", {
                  type: "channel",
                  common: {
                    name: "Live Events",
                    role: "indicator",
                    type: "mixed",
                    write: false,
                    read: true,
                  },
                  native: {},
                });
                await this.extendObject(vin + ".remote", {
                  type: "channel",
                  common: {
                    name: "Remote controls",
                    write: true,
                  },
                  native: {},
                });
                this.extendObject(vin + ".remote.refresh", {
                  type: "state",
                  common: {
                    name: "Refresh Data from Server",
                    type: "boolean",
                    role: "button",
                    write: true,
                  },
                  native: {},
                });
                this.extendObject(vin + ".remote.charging", {
                  type: "state",
                  common: {
                    name: "Start/Stop Battery Charge",
                    type: "boolean",
                    role: "button",
                    write: true,
                  },
                  native: {},
                });

                this.extendObject(vin + ".remote.auxiliaryheating", {
                  type: "state",
                  common: {
                    name: "Standheizung Stop = 0, Start = Duration in seconds",
                    type: "number",
                    role: "level.timer",

                    write: true,
                    def: 2400,
                  },
                  native: {},
                });
                this.extendObject(vin + ".remote.windowheating", {
                  type: "state",
                  common: {
                    name: "Scheibenheizung Window Heating",
                    type: "boolean",
                    role: "button",
                    def: false,
                    write: true,
                  },
                  native: {},
                });
                this.extendObject(vin + ".remote.air-conditioning", {
                  type: "state",
                  common: {
                    name: "Start/Stop Air-conditioning",
                    type: "boolean",
                    role: "button",
                    write: true,
                  },
                  native: {},
                });
                this.extendObject(vin + ".remote.ventilation", {
                  type: "state",
                  common: {
                    name: "Start/Stop ventilation",
                    type: "boolean",
                    role: "button",
                    write: true,
                  },
                  native: {},
                });

                this.extendObject(vin + ".remote.targetTemperatureInCelsius", {
                  type: "state",
                  common: {
                    name: "Air-conditioning Temp in Celsius",
                    type: "number",
                    role: "value.temperature",
                    write: true,
                  },
                  native: {},
                });
                this.extendObject(vin + ".remote.maxChargeCurrent", {
                  type: "state",
                  common: {
                    name: "Set maxChargeCurrent",
                    type: "number",
                    role: "number",
                    write: true,
                  },
                  native: {},
                });

                this.extendObject(vin + ".remote.access", {
                  type: "state",
                  common: {
                    name: "Lock = True  or Unlock = False Car",
                    type: "boolean",
                    role: "button",
                    def: false,
                    write: true,
                  },
                  native: {},
                });
              }
              // MQTT disabled: Skoda broker returns "Not authorized" since 2026-05-06 (server-side issue)
              // this.connectMqtt();
              resolve();
              return;
            }

            if (this.config.type === "audietron") {
              if (body.errors) {
                this.log.error(JSON.stringify(body.errors));
                reject();
                return;
              }
              this.log.info(`Found ${body.data.userVehicles.length} vehicles`);
              body.data.userVehicles.forEach(async (element) => {
                const vin = element.vin;
                this.vinArray.push(vin);
                await this.extendObjectAsync(element.vin, {
                  type: "device",
                  common: {
                    name: element.nickname,
                    role: "indicator",
                    type: "string",
                    write: false,
                    read: true,
                  },
                  native: {},
                });

                this.extractKeys(this, element.vin + ".general", element).catch((error) => {
                  this.log.error("Failed to extract");
                  this.log.error(error);
                });

                this.extendObject(element.vin, {
                  type: "device",
                  common: {
                    name: element.nickname,
                    role: "indicator",
                    type: "mixed",
                    write: false,
                    read: true,
                  },
                  native: {},
                });
                this.extractKeys(this, vin + ".general", element);

                this.extendObject(vin + ".remote", {
                  type: "channel",
                  common: {
                    name: "Remote controls",
                    write: true,
                  },
                  native: {},
                });
                this.extendObject(vin + ".remote.charging", {
                  type: "state",
                  common: {
                    name: "Start/Stop Battery Charge",
                    type: "boolean",
                    role: "button",
                    write: true,
                  },
                  native: {},
                });
                this.extendObject(vin + ".remote.refresh", {
                  type: "state",
                  common: {
                    name: "Refresh",
                    type: "boolean",
                    role: "button",
                    write: true,
                  },
                  native: {},
                });
                this.extendObject(vin + ".remote.forceRefresh", {
                  type: "state",
                  common: {
                    name: "Force Refresh (wake up vehicle)",
                    type: "boolean",
                    role: "button",
                    write: true,
                  },
                  native: {},
                });
                this.extendObject(vin + ".remote.access", {
                  type: "state",
                  common: {
                    name: "Lock = True or Unlock = False Car (needs S-PIN)",
                    type: "boolean",
                    role: "button",
                    def: false,
                    write: true,
                  },
                  native: {},
                });

                this.extendObject(vin + ".remote.climatisation", {
                  type: "state",
                  common: {
                    name: "Start/Stop Climatisation",
                    type: "boolean",
                    role: "button",
                    write: true,
                  },
                  native: {},
                });
                this.extendObject(vin + ".remote.climatisationv2", {
                  type: "state",
                  common: {
                    name: "Start/Stop Climatisation v2",
                    type: "boolean",
                    role: "switch",
                    write: true,
                  },
                  native: {},
                });
                this.extendObject(vin + ".remote.climatisationv3", {
                  type: "state",
                  common: {
                    name: "Start/Stop Climatisation",
                    type: "boolean",
                    role: "button",
                    write: true,
                  },
                  native: {},
                });
                this.extendObject(vin + ".remote.maxChargeCurrent", {
                  type: "state",
                  common: {
                    name: "Set maxChargeCurrent",
                    type: "number",
                    role: "number",
                    write: true,
                  },
                  native: {},
                });
                this.extendObject(vin + ".remote.chargeMinLimit", {
                  type: "state",
                  common: {
                    name: "Set chargeMinLimit",
                    type: "number",
                    role: "number",
                    write: true,
                  },
                  native: {},
                });
                this.extendObject(vin + ".remote.windowheating", {
                  type: "state",
                  common: {
                    name: "Start Windowheating",
                    type: "boolean",
                    role: "switch",
                    write: true,
                  },
                  native: {},
                });
              });
              resolve();
              return;
            }
            if (!body.userVehicles) {
              this.log.info("No Vehicles found");
              resolve();
              return;
            }
            const vehicles = body.userVehicles.vehicle;
            this.log.info(`Found ${vehicles.length} vehicles`);
            vehicles.forEach((vehicleObject) => {
              let vehicle = vehicleObject;
              if (vehicleObject.content) {
                vehicle = vehicleObject.content;
              }
              this.vinArray.push(vehicle);

              this.extendObject(vehicle, {
                type: "device",
                common: {
                  name: vehicle.title,
                  role: "indicator",
                  type: "mixed",
                  write: false,
                  read: true,
                },
                native: {},
              });
              this.extendObject(vehicle + ".remote", {
                type: "state",
                common: {
                  name: "Remote controls",
                  write: true,
                },
                native: {},
              });
              this.extendObject(vehicle + ".remote.forceRefresh", {
                type: "state",
                common: {
                  name: "force Refresh",
                  type: "boolean",
                  role: "button",
                  write: true,
                },
                native: {},
              });
              this.extendObject(vehicle + ".remote.batterycharge", {
                type: "state",
                common: {
                  name: "Start Battery Charge",
                  type: "boolean",
                  role: "switch",
                  write: true,
                },
                native: {},
              });
              this.extendObject(vehicle + ".remote.maxChargeCurrent", {
                type: "state",
                common: {
                  name: "Set maxChargeCurrent",
                  type: "number",
                  role: "number",
                  write: true,
                },
                native: {},
              });
              this.extendObject(vehicle + ".remote.chargeMinLimit", {
                type: "state",
                common: {
                  name: "Set chargeMinLimit",
                  type: "number",
                  role: "number",
                  write: true,
                },
                native: {},
              });
              this.extendObject(vehicle + ".remote.climatisation", {
                type: "state",
                common: {
                  name: "Start/Stop Climatisation",
                  type: "boolean",
                  role: "switch",
                  write: true,
                },
                native: {},
              });
              this.extendObject(vehicle + ".remote.climatisationv2", {
                type: "state",
                common: {
                  name: "Start/Stop Climatisation v2",
                  type: "boolean",
                  role: "switch",
                  write: true,
                },
                native: {},
              });
              this.extendObject(vehicle + ".remote.climatisationv3", {
                type: "state",
                common: {
                  name: "Start/Stop Climatisation v3",
                  type: "boolean",
                  role: "switch",
                  write: true,
                },
                native: {},
              });
              this.extendObject(vehicle + ".remote.climatisationTemperature", {
                type: "state",
                common: {
                  name: "Temperature in °C",
                  type: "number",
                  role: "number",
                  write: true,
                },
                native: {},
              });
              this.extendObject(vehicle + ".remote.windowheating", {
                type: "state",
                common: {
                  name: "Start Windowheating",
                  type: "boolean",
                  role: "switch",
                  write: true,
                },
                native: {},
              });
              this.extendObject(vehicle + ".remote.honk", {
                type: "state",
                common: {
                  name: "Start Honk",
                  type: "boolean",
                  role: "button",
                  write: true,
                },
                native: {},
              });
              this.extendObject(vehicle + ".remote.flash", {
                type: "state",
                common: {
                  name: "Start Flash",
                  type: "boolean",
                  role: "button",
                  write: true,
                },
                native: {},
              });
              this.extendObject(vehicle + ".remote.standheizung", {
                type: "state",
                common: {
                  name: "Standheizung aktiviert",
                  type: "boolean",
                  role: "switch",
                  write: true,
                },
                native: {},
              });
              this.extendObject(vehicle + ".remote.lock", {
                type: "state",
                common: {
                  name: "Verriegeln (true) / Entriegeln (false)",
                  type: "boolean",
                  role: "switch",
                  write: true,
                },
                native: {},
              });
              this.hasRemoteLock = true;
              this.extendObject(vehicle + ".remote.ventilationv2", {
                type: "state",
                common: {
                  name: "Ventilation aktiviert/deaktivieren",
                  type: "boolean",
                  role: "switch",
                  write: true,
                },
                native: {},
              });
              this.extendObject(vehicle + ".remote.ventilationv3", {
                type: "state",
                common: {
                  name: "Ventilation/Standheizung Audi aktiviert/deaktivieren",
                  type: "boolean",
                  role: "switch",
                  write: true,
                },
                native: {},
              });
              this.extendObject(vehicle + ".remote.standheizungv2", {
                type: "state",
                common: {
                  name: "Standheizung aktiviert/deaktivieren",
                  type: "boolean",
                  role: "switch",
                  write: true,
                },
                native: {},
              });
              this.extendObject(vehicle + ".remote.standheizungv3", {
                type: "state",
                common: {
                  name: "Start/Stop Standheizung",
                  type: "boolean",
                  role: "button",
                  write: true,
                },
                native: {},
              });
              this.extendObject(vehicle + ".remote.lockv2", {
                type: "state",
                common: {
                  name: "Verriegeln (true) / Entriegeln (false)",
                  type: "boolean",
                  role: "switch",
                  write: true,
                },
                native: {},
              });
              this.extendObject(vehicle + ".remote.ventilation", {
                type: "state",
                common: {
                  name: "Start Ventilation",
                  type: "boolean",
                  role: "switch",
                  write: true,
                },
                native: {},
              });
              this.extendObject(vehicle + ".remote.ventilationDuration", {
                type: "state",
                common: {
                  name: "Dauer Lüftung in min",
                  role: "number",
                  write: true,
                },
                native: {},
              });
            });
            resolve();
          } catch (err) {
            this.log.error(err);
            this.log.error(err.stack);
            this.log.error("Not able to find vehicle, did you choose the correct type in the settings?");
            reject();
          }
        },
      );
    });
  }
  generateRandomToken(length) {
    const bytes = crypto.randomBytes(Math.ceil((length * 3) / 4));
    let token = bytes.toString("base64");
    // Convert to URL-safe base64 format
    token = token.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    return token.substring(0, length);
  }
  async connectMqtt() {
    this.reconnectCount = 0;
    if (this.mqttClient) {
      this.mqttClient.end();
      await this.sleep(1000);
    }

    this.log.debug("Connecting to MQTT with FCM authentication");

    try {
      const fcmToken = await this.getFcmToken();
      if (!fcmToken) {
        this.log.error("MQTT: Could not obtain FCM token, skipping MQTT connection");
        return;
      }
      this.fcmToken = fcmToken;
      if (!this.fcmTokenRegistered) {
        const registered = await this.registerFcmTokenWithSkoda(fcmToken);
        if (registered) {
          this.fcmTokenRegistered = true;
        }
      }
    } catch (error) {
      this.log.error("MQTT: FCM registration failed: " + error.message);
      return;
    }

    const totp = this.computeTotp(this.fcmToken);
    this.mqttClient = mqtt.connect("mqtts://mqtt.messagehub.de:8883", {
      protocolVersion: 5,
      username: this.skodaUser,
      password: Buffer.from(this.config.atoken, "utf-8"),
      clientId: `${uuid.v4()}#${uuid.v4()}`,
      clean: true,
      keepalive: 60,
      connectTimeout: 15000,
      reconnectPeriod: 60000,
      rejectUnauthorized: false,
      properties: {
        userProperties: {
          auth_method: "totp_v1",
          auth_credentials: totp,
        },
      },
    });
    this.mqttClient.on("connect", () => {
      this.reconnectCount = 0;
      this.log.info("Connected to MQTT");
      for (const vin of this.vinArray) {
        this.mqttClient.subscribe(`${this.skodaUser}/${vin}/#`, (err) => {
          err && this.log.error("MQTT subscribe error: " + err);
        });
      }
    });
    this.mqttClient.on("message", (topic, message) => {
      this.log.debug("Received message on topic: " + topic + " with message: " + message.toString());
      const vin = topic.split("/")[1];

      try {
        const options = {
          forceIndex: true,
        };

        const data = JSON.parse(message.toString());

        const formattedData = data;
        if (data.operation) {
          options.channelName = "Last Operation";
          this.json2iob.parse(vin + ".mqtt.operation", formattedData, options);
        } else if (data.data) {
          options.channelName = formattedData.name;
          this.json2iob.parse(vin + ".mqtt.events." + formattedData.name, formattedData, options);
        } else {
          options.channelName = "Last Other Message";
          this.json2iob.parse(vin + ".mqtt.other", formattedData, options);
        }
      } catch (error) {
        this.log.debug("Error parsing message: " + error);
      }
    });
    this.mqttClient.on("error", (error) => {
      this.log.error("MQTT Error: " + error);
      if (error && error.message && error.message.includes("Not authorized")) {
        this.log.info("MQTT: Not authorized - stopping reconnect. Will retry on next token refresh.");
        this.mqttClient.end();
      }
    });
    this.mqttClient.on("close", () => {
      this.log.info("MQTT Connection closed");
    });
    this.mqttClient.on("reconnect", () => {
      this.reconnectCount++;
      if (this.reconnectCount > 10) {
        this.log.error("MQTT: Reconnect count exceeded. Stop MQTT");
        this.mqttClient.end();
        return;
      }
      this.mqttClient.options.password = Buffer.from(this.config.atoken, "utf-8");
      if (this.fcmToken) {
        const newTotp = this.computeTotp(this.fcmToken);
        this.mqttClient.options.properties = {
          userProperties: {
            auth_method: "totp_v1",
            auth_credentials: newTotp,
          },
        };
      }
      this.log.info("MQTT Reconnecting with refreshed token");
    });
    this.mqttClient.on("offline", () => {
      this.log.error("MQTT Offline");
    });
  }

  // ===== FCM Token Registration for MQTT Authentication =====

  async getFcmToken() {
    let credentials = await this.loadFcmCredentials();

    if (credentials && credentials.fcm && credentials.fcm.registration && credentials.fcm.registration.token) {
      if (credentials.version !== 3) {
        this.log.info("MQTT: FCM credentials outdated (missing Android headers), re-registering...");
      } else {
        this.log.debug("MQTT: Found existing FCM credentials, validating with checkin...");
        try {
          await this.gcmCheckin(credentials);
          this.log.debug("MQTT: Existing FCM credentials still valid");
          return credentials.fcm.registration.token;
        } catch (e) {
          this.log.warn("MQTT: Existing FCM credentials invalid, re-registering: " + e.message);
        }
      }
    }

    this.log.info("MQTT: Starting full FCM registration...");

    const checkinData = await this.gcmCheckin(null);
    await this.sleep(2000);
    const gcmData = await this.gcmRegister(checkinData);
    const installation = await this.fcmInstall();
    const keys = this.generateFcmKeys();
    const registration = await this.fcmRegister(gcmData, installation, keys);

    credentials = { version: 3, gcm: gcmData, fcm: { installation, registration }, keys };
    await this.saveFcmCredentials(credentials);
    this.log.info("MQTT: FCM registration successful");

    return registration.token;
  }

  async gcmCheckin(existingCredentials) {
    const { AndroidCheckinRequest, AndroidCheckinResponse, AndroidCheckinProto, ChromeBuildProto, DeviceType } =
      checkin_proto;

    const chrome = ChromeBuildProto.create({
      platform: ChromeBuildProto.Platform.PLATFORM_LINUX,
      chromeVersion: "94.0.4606.51",
      channel: ChromeBuildProto.Channel.CHANNEL_STABLE,
    });

    const checkin = AndroidCheckinProto.create({
      type: DeviceType.DEVICE_CHROME_BROWSER,
      chromeBuild: chrome,
    });

    const payload = { checkin, version: 3, userSerialNumber: 0 };
    if (existingCredentials && existingCredentials.gcm) {
      payload.id = Long.fromString(String(existingCredentials.gcm.androidId));
      payload.securityToken = Long.fromString(String(existingCredentials.gcm.securityToken));
    }

    const message = AndroidCheckinRequest.create(payload);
    const buffer = AndroidCheckinRequest.encode(message).finish();

    const res = await fetch("https://android.clients.google.com/checkin", {
      method: "POST",
      headers: {
        "Content-Type": "application/x-protobuf",
        "X-Android-Package": "cz.skodaauto.myskoda",
        "X-Android-Cert": "E567A2E2E6C5E889CDB37EF07EBEC1576C196325",
      },
      body: buffer,
    });
    if (!res.ok) throw new Error(`GCM checkin failed: ${res.status}`);

    const responseBuffer = new Uint8Array(await res.arrayBuffer());
    const response = AndroidCheckinResponse.decode(responseBuffer);
    const obj = AndroidCheckinResponse.toObject(response, { longs: String });
    return { androidId: obj.androidId, securityToken: obj.securityToken };
  }

  async gcmRegister(checkinData) {
    const appId = `wp:receiver.push.com#${crypto.randomUUID()}`;
    const body = new URLSearchParams({
      app: "org.chromium.linux",
      "X-subtype": appId,
      device: checkinData.androidId,
      sender: "BDOU99-h67HcA6JeFXHbSNMu7e2yNNu3RzoMj8TM4W88jITfq7ZmPvIM1Iv-4_l2LxQcYwhqby2xGpWwzjfAnG4",
    }).toString();

    for (let attempt = 1; attempt <= 5; attempt++) {
      const res = await fetch("https://android.clients.google.com/c2dm/register3", {
        method: "POST",
        headers: {
          Authorization: `AidLogin ${checkinData.androidId}:${checkinData.securityToken}`,
          "Content-Type": "application/x-www-form-urlencoded",
          "X-Android-Package": "cz.skodaauto.myskoda",
          "X-Android-Cert": "E567A2E2E6C5E889CDB37EF07EBEC1576C196325",
        },
        body,
      });
      const text = await res.text();
      if (!text.includes("Error")) {
        const token = text.split("=")[1];
        return { ...checkinData, token, appId };
      }
      this.log.warn(`MQTT: GCM register attempt ${attempt}/5 failed: ${text}`);
      if (attempt < 5) await this.sleep(attempt * 2000);
    }
    throw new Error("GCM register failed after 5 retries");
  }

  async fcmInstall() {
    const fid = crypto.randomBytes(17);
    fid[0] = 0b01110000 + (fid[0] % 0b00010000);
    const fid64 = fid.toString("base64");
    const heartbeat = Buffer.from(JSON.stringify({ heartbeats: [], version: 2 })).toString("base64");

    const res = await fetch(
      `https://firebaseinstallations.googleapis.com/v1/projects/678067506455/installations`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-firebase-client": heartbeat,
          "x-goog-api-key": "AIzaSyBlJdDfVR6ltRhKpA87F3SmCe2hHqhyEd8",
          "X-Android-Package": "cz.skodaauto.myskoda",
          "X-Android-Cert": "E567A2E2E6C5E889CDB37EF07EBEC1576C196325",
        },
        body: JSON.stringify({
          appId: "1:678067506455:android:4afca86c91d6d4c235bb52",
          authVersion: "FIS_v2",
          fid: fid64,
          sdkVersion: "w:0.6.6",
        }),
      },
    );
    if (!res.ok) throw new Error(`FCM install failed: ${res.status} ${await res.text()}`);
    const data = await res.json();
    return { token: data.authToken.token, refreshToken: data.refreshToken, fid: data.fid };
  }

  async fcmRegister(gcmData, installation, keys) {
    const res = await fetch(`https://fcmregistrations.googleapis.com/v1/projects/678067506455/registrations`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-goog-api-key": "AIzaSyBlJdDfVR6ltRhKpA87F3SmCe2hHqhyEd8",
        "x-goog-firebase-installations-auth": installation.token,
        "X-Android-Package": "cz.skodaauto.myskoda",
        "X-Android-Cert": "E567A2E2E6C5E889CDB37EF07EBEC1576C196325",
      },
      body: JSON.stringify({
        web: {
          applicationPubKey: null,
          auth: keys.authSecret,
          endpoint: `https://fcm.googleapis.com/fcm/send/${gcmData.token}`,
          p256dh: keys.publicKey,
        },
      }),
    });
    if (!res.ok) throw new Error(`FCM register failed: ${res.status} ${await res.text()}`);
    return await res.json();
  }

  generateFcmKeys() {
    const ecdh = crypto.createECDH("prime256v1");
    ecdh.generateKeys();
    const authSecret = crypto.randomBytes(16);
    const addPadding = (b64) => b64 + "=".repeat((4 - (b64.length % 4)) % 4);
    return {
      publicKey: addPadding(ecdh.getPublicKey("base64url")),
      privateKey: addPadding(ecdh.getPrivateKey("base64url")),
      authSecret: addPadding(authSecret.toString("base64url")),
    };
  }

  async registerFcmTokenWithSkoda(fcmToken) {
    try {
      const res = await fetch(
        `https://mysmob.api.connect.skoda-auto.cz/api/v1/notifications-subscriptions/${fcmToken}`,
        {
          method: "PUT",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${this.config.atoken}`,
            "User-Agent":
              "Mozilla/5.0 (Linux; Android 10) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/74.0.3729.185 Mobile Safari/537.36",
            Accept:
              "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3",
            "Accept-Language": "en-US,en;q=0.9",
            "Accept-Encoding": "gzip, deflate",
            "x-requested-with": "cz.skodaauto.connect",
          },
          body: JSON.stringify({ devicePlatform: "ANDROID", appVersion: "8.11.0", language: "en" }),
          redirect: "follow",
        },
      );
      if (res.ok) {
        this.log.debug("MQTT: FCM token registered with Skoda (" + res.status + ")");
        return true;
      } else {
        const body = await res.text();
        this.log.warn("MQTT: FCM token registration returned " + res.status + ": " + body.substring(0, 200));
        return false;
      }
    } catch (e) {
      this.log.warn("MQTT: Could not register FCM token with Skoda: " + e.message);
      return false;
    }
  }

  computeTotp(fcmToken) {
    const key = crypto.createHash("sha256").update(fcmToken, "utf-8").digest();
    const counter = Math.floor(Date.now() / 1000 / 30);
    const counterBuf = Buffer.alloc(8);
    counterBuf.writeBigInt64BE(BigInt(counter));
    const hmac = crypto.createHmac("sha256", key).update(counterBuf).digest();
    const offset = hmac[hmac.length - 1] & 0x0f;
    const code =
      ((hmac[offset] & 0x7f) << 24) |
      ((hmac[offset + 1] & 0xff) << 16) |
      ((hmac[offset + 2] & 0xff) << 8) |
      (hmac[offset + 3] & 0xff);
    return (code % 1000000).toString().padStart(6, "0");
  }

  async loadFcmCredentials() {
    try {
      const state = await this.getStateAsync("info.fcmCredentials");
      if (state && state.val) {
        return JSON.parse(state.val);
      }
    } catch {
      this.log.debug("MQTT: No stored FCM credentials found");
    }
    return null;
  }

  async saveFcmCredentials(credentials) {
    await this.extendObjectAsync("info.fcmCredentials", {
      type: "state",
      common: { name: "FCM Credentials for MQTT", type: "string", role: "json", write: false, read: true },
      native: {},
    });
    await this.setStateAsync("info.fcmCredentials", JSON.stringify(credentials), true);
  }


  getIdStatus(vin) {
    //eslint-disable-next-line
    return new Promise(async (resolve, reject) => {
      await axios({
        method: "get",
        url:
          "https://emea.bff.cariad.digital/vehicle/v1/vehicles/" +
          vin +
          "/selectivestatus?jobs=access,activeVentilation,auxiliaryHeating,batteryChargingCare,batterySupport,charging,chargingProfiles,chargingTimers,climatisation,climatisationTimers,departureProfiles,departureTimers,fuelStatus,honkAndFlash,hybridCarAuxiliaryHeating,lvBattery,measurements,oilLevel,readiness,vehicleHealthInspection,vehicleHealthWarnings,vehicleLights",
        headers: {
          "content-type": "application/json",
          accept: "*/*",
          authorization: "Bearer " + this.config.atoken,
          "accept-language": "de-DE,de;q=0.9",
          "user-agent": this.userAgent,
          "content-version": "1",
        },
      })
        .then(async (res) => {
          const timestamp = Date.now();
          this.log.debug(JSON.stringify(res.data));
          const data = {};
          for (const key in res.data) {
            if (key === "userCapabilities") {
              data[key] = res.data[key];
            } else {
              for (const subkey in res.data[key]) {
                if (data[subkey]) {
                  data[key + "_" + subkey] = res.data[key][subkey].value || {};
                } else {
                  data[subkey] = res.data[key][subkey].value || {};
                }
              }
            }
          }
          if (data.odometerStatus && data.odometerStatus.error) {
            this.log.warn("Odometer Error: " + data.odometerStatus.error);
            this.log.info(
              "Please activate die Standortdaten freigeben und die automatische Terminvereinbarung in der VW App to receive odometer data",
            );
          }
          // this.extractKeys(this, vin + ".status", data);
          await this.json2iob.parse(vin + ".status", data, {
            forceIndex: true,
            makeStateWritableWithEnding: ["settings"],
          });
          this.setOtherStatesInChannelNull(vin + ".status.accessStatus", timestamp - 1000);

          if (this.config.rawJson) {
            await this.extendObjectAsync(vin + ".status" + "rawJson", {
              type: "state",
              common: {
                name: vin + ".status" + "rawJson",
                role: "state",
                type: "json",
                write: false,
                read: true,
              },
              native: {},
            });
            this.setState(vin + ".status" + "rawJson", JSON.stringify(data), true);
          }
          resolve();
        })
        .catch((error) => {
          if (error.response && error.response.status >= 500) {
            this.log.info("Server not available. Please try again later:" + JSON.stringify(error.response.data));
            return;
          }
          this.log.error("Fetching status failed");
          this.log.error(error);
          error && error.response && this.log.error(JSON.stringify(error.response.data));
          reject();
        });
      await axios({
        method: "get",
        url: "https://emea.bff.cariad.digital/vehicle/v1/vehicles/" + vin + "/parkingposition",
        headers: {
          "content-type": "application/json",
          accept: "*/*",
          authorization: "Bearer " + this.config.atoken,
          "accept-language": "de-DE,de;q=0.9",
          "user-agent": this.userAgent,
          "content-version": "1",
        },
      })
        .then((res) => {
          if (res.status == 200) {
            this.setIsCarMoving(vin, false);
          } else if (res.status == 204) {
            this.setIsCarMoving(vin, true);
          }
          this.log.debug(JSON.stringify(res.data));
          this.extractKeys(this, vin + ".parkingposition", res.data.data);
        })
        .catch((error) => {
          this.log.debug(error);
          this.log.debug("No parkingposition found");
          //   error.response && this.log.error(JSON.stringify(error.response.data));
        });
      if (this.config.vwatoken) {
        await axios({
          method: "get",
          url: "https://mal-3a.prd.eu.dp.vwg-connect.com/api/bs/climatisation/v1/vehicles/" + vin + "/climater",
          headers: {
            "content-type": "application/json",
            Accept: "application/json",
            authorization: "Bearer " + this.config.vwatoken,
            "accept-language": "de-DE,de;q=0.9",
            "user-agent": this.userAgent,
            "content-version": "1",
            "X-Client-Id": this.xclientId,
            "X-App-Version": this.xappversion,
            "X-App-Name": this.xappname,
          },
        })
          .then((res) => {
            this.json2iob.parse(vin, res.data);
          })
          .catch((error) => {
            this.log.debug(error);
            this.log.debug("No climater found");
            //   error.response && this.log.error(JSON.stringify(error.response.data));
          });
      }
      const currentDate = new Date().toISOString();
      const minusXDays = new Date(new Date().setDate(new Date().getDate() - this.config.lastTripDays)).toISOString();
      if (Date.now() - this.lastTripCheck > 1000 * 60 * 15) {
        this.lastTripCheck = Date.now();
        if (this.config.tripShortTerm == true && !this.blockTrip[vin]) {
          await axios({
            method: "get",
            url:
              "https://emea.bff.cariad.digital/vehicle/v1/trips/" +
              vin +
              "/shortterm?from=" +
              minusXDays +
              "&to=" +
              currentDate,
            headers: {
              "content-type": "application/json",
              accept: "*/*",
              authorization: "Bearer " + this.config.atoken,
              "accept-language": "de-DE,de;q=0.9",
              "user-agent": this.userAgent,
              "content-version": "1",
            },
          })
            .then(async (res) => {
              this.log.debug(JSON.stringify(res.data));
              if (res.data && Array.isArray(res.data.data)) {
                //sort by id
                res.data.data.sort((a, b) => {
                  return b.id - a.id;
                });
                if (this.config.numberOfTrips > 0) {
                  res.data.data = res.data.data.slice(0, this.config.numberOfTrips);
                }
                this.json2iob.parse(vin + ".shortterm", res.data.data, {
                  forceIndex: true,
                  channelName: "shortterm trips",
                });
              }
            })
            .catch((error) => {
              if (error.response && error.response.status >= 500) {
                this.log.info("Server not available. Please try again later:");
              }
              this.log.error(error);
              this.log.error("No shortterm trips found please disable in your settings");
              error && error.response && this.log.error(JSON.stringify(error.response.data));
            });
        }
        if (this.config.tripLongTerm == true && !this.blockTrip[vin]) {
          await axios({
            method: "get",
            url:
              "https://emea.bff.cariad.digital/vehicle/v1/trips/" +
              vin +
              "/longterm?from=" +
              minusXDays +
              "&to=" +
              currentDate,
            headers: {
              "content-type": "application/json",
              accept: "*/*",
              authorization: "Bearer " + this.config.atoken,
              "accept-language": "de-DE,de;q=0.9",
              "user-agent": this.userAgent,
              "content-version": "1",
            },
          })
            .then(async (res) => {
              this.log.debug(JSON.stringify(res.data));
              if (res.data && Array.isArray(res.data.data)) {
                //sort by id
                res.data.data.sort((a, b) => {
                  return b.id - a.id;
                });
                if (this.config.numberOfTrips > 0) {
                  res.data.data = res.data.data.slice(0, this.config.numberOfTrips);
                }
                this.json2iob.parse(vin + ".longterm", res.data.data, {
                  forceIndex: true,
                  channelName: "logterm trips",
                });
              }
            })
            .catch((error) => {
              if (error.response && error.response.status >= 500) {
                this.log.info("Server not available. Please try again later:");
              }
              this.log.error(error);
              this.log.error("No longterm trips found please disable in your settings");
              error && error.response && this.log.error(JSON.stringify(error.response.data));
            });
        }

        if (this.config.tripCyclic == true && !this.blockTrip[vin]) {
          await axios({
            method: "get",
            url:
              "https://emea.bff.cariad.digital/vehicle/v1/trips/" +
              vin +
              "/cyclic?from=" +
              minusXDays +
              "&to=" +
              currentDate,
            headers: {
              "content-type": "application/json",
              accept: "*/*",
              authorization: "Bearer " + this.config.atoken,
              "accept-language": "de-DE,de;q=0.9",
              "user-agent": this.userAgent,
              "content-version": "1",
            },
          })
            .then(async (res) => {
              this.log.debug(JSON.stringify(res.data));
              if (res.data && Array.isArray(res.data.data)) {
                //sort by id
                res.data.data.sort((a, b) => {
                  return b.id - a.id;
                });
                if (this.config.numberOfTrips > 0) {
                  res.data.data = res.data.data.slice(0, this.config.numberOfTrips);
                }
                this.json2iob.parse(vin + ".cyclic", res.data.data, {
                  forceIndex: true,
                  channelName: "cyclic trips",
                });
              }
            })
            .catch((error) => {
              if (error.response && error.response.status >= 500) {
                this.log.info("Server not available. Please try again later");
              }
              this.log.error(error);
              this.log.error("No shortterm trips found please disable in your settings");
              error && error.response && this.log.error(JSON.stringify(error.response.data));
            });
        }

        if (!this.blockTrip[vin] && this.config.lastTrips) {
          await axios({
            method: "get",
            url: "https://emea.bff.cariad.digital/vehicle/v1/trips/" + vin + "/shortterm/last",
            headers: {
              "content-type": "application/json",
              accept: "*/*",
              authorization: "Bearer " + this.config.atoken,
              "accept-language": "de-DE,de;q=0.9",
              "user-agent": this.userAgent,
              "content-version": "1",
            },
          })
            .then(async (res) => {
              this.log.debug(JSON.stringify(res.data));
              if (res.data && res.data.data) {
                this.json2iob.parse(vin + ".shorttermlast", res.data.data, {
                  forceIndex: false,
                  channelName: "last shortterm trip",
                });
              }
            })
            .catch((error) => {
              if (error.response && error.response.status >= 500) {
                this.log.info("Server not available. Please try again later:");
              }
              if (error.response && error.response.status === 404) {
                this.log.info(
                  "No last shorterm trips found. Please check if your car supports shortterm trips. Block fetching for:" +
                    vin,
                );
                this.blockTrip[vin] = true;
                return;
              }

              this.log.error(error);
              this.log.error("No last shortterm trips found. Block trip fetching for " + vin);
              this.blockTrip[vin] = true;
              error && error.response && this.log.error(JSON.stringify(error.response.data));
            });
        }
        if (!this.blockTrip[vin] && this.config.lastTrips) {
          await axios({
            method: "get",
            url: "https://emea.bff.cariad.digital/vehicle/v1/trips/" + vin + "/longterm/last",
            headers: {
              "content-type": "application/json",
              accept: "*/*",
              authorization: "Bearer " + this.config.atoken,
              "accept-language": "de-DE,de;q=0.9",
              "user-agent": this.userAgent,
              "content-version": "1",
            },
          })
            .then(async (res) => {
              this.log.debug(JSON.stringify(res.data));
              if (res.data && res.data.data) {
                this.json2iob.parse(vin + ".longtermlast", res.data.data, {
                  forceIndex: false,
                  channelName: "last longterm trip",
                });
              }
            })
            .catch((error) => {
              if (error.response && error.response.status >= 500) {
                this.log.info("Server not available. Please try again later:");
              }
              if (error.response && error.response.status === 404) {
                this.log.info(
                  "No last longterm trips found. Please check if your car supports longterm trips. Block fetching for " +
                    vin,
                );
                this.blockTrip[vin] = true;
                return;
              }
              this.log.error(error);
              this.log.error("No last longterm trips found. Block fetching for " + vin);
              this.blockTrip[vin] = true;
              error && error.response && this.log.error(JSON.stringify(error.response.data));
            });
        }
        if (!this.blockTrip[vin] && this.config.lastTrips) {
          await axios({
            method: "get",
            url: "https://emea.bff.cariad.digital/vehicle/v1/trips/" + vin + "/cyclic/last",
            headers: {
              "content-type": "application/json",
              accept: "*/*",
              authorization: "Bearer " + this.config.atoken,
              "accept-language": "de-DE,de;q=0.9",
              "user-agent": this.userAgent,
              "content-version": "1",
            },
          })
            .then(async (res) => {
              this.log.debug(JSON.stringify(res.data));
              if (res.data && res.data.data) {
                this.json2iob.parse(vin + ".cycliclast", res.data.data, {
                  forceIndex: false,
                  channelName: "last cyclic trip",
                });
              }
            })
            .catch((error) => {
              if (error.response && error.response.status >= 500) {
                this.log.info("Server not available. Please try again later:");
              }
              if (error.response && error.response.status === 404) {
                this.log.info(
                  "No last cyclic trips found. Please check if your car supports cyclic trips. Block fetching for " +
                    vin,
                );
                this.blockTrip[vin] = true;
                return;
              }
              this.log.error(error);
              this.log.error("No last cyclic trips found. block fetching for " + vin);
              this.blockTrip[vin] = true;
              error && error.response && this.log.error(JSON.stringify(error.response.data));
            });
        }
      } else {
        this.log.debug("Skip last trip check because of last check was less than 15min ago");
      }
    });
  }
  /**
   * Renew the VW-ID device-flow access token. Re-runs the device-flow login,
   * which reuses the in-memory cookie jar (VwLoginFlow instance) so it skips
   * the email/password prompt while the ~24h session cookie is valid. The
   * OIDC refresh_token grant is not usable for this public client (VW requires
   * a client_secret, verified: it returns 401), so cookie-reuse login is the
   * refresh mechanism.
   *
   * @returns {Promise<void>}
   */
  async refreshVwIdToken() {
    if (!this.vwLoginFlow) return;
    // Single-flight: many getIdStatus failures in one poll tick (one per VIN)
    // plus the 55-min timer must not spawn concurrent logins — they share one
    // cookie jar and would interleave CSRF/session state. Collapse to one.
    if (this.vwIdRefreshing) return this.vwIdRefreshing;
    // Rate-limit failure-triggered refreshes so a persistently failing poll
    // can't re-auth every minute. The 55-min timer is far above this, so it is
    // never blocked in practice.
    if (this.vwIdLastRefresh && Date.now() - this.vwIdLastRefresh < 30 * 1000) {
      return;
    }
    this.vwIdRefreshing = (async () => {
      try {
        const tok = await this.vwLoginFlow.login(this.config.user, this.config.password);
        this.config.atoken = tok.access_token;
        this.config.rtoken = tok.refresh_token;
        this.vwIdLastRefresh = Date.now();
        this.log.debug("VW ID device-flow token refreshed");
      } catch (err) {
        this.log.info("VW ID device-flow token refresh failed: " + ((err && err.message) || err));
      } finally {
        this.vwIdRefreshing = null;
      }
    })();
    return this.vwIdRefreshing;
  }
  /**
   * Wake up a PPE/ID-platform vehicle (e.g. Audi Q6 e-tron) so the next
   * selectivestatus poll returns fresh data instead of the cloud cache.
   *
   * Endpoint verified against myAudi 5.4.1 (VehicleWakeUpRequest, an
   * ActionRequest): POST on the CARIAD BFF, same host/auth/version as
   * getIdStatus, no body, success is 204 No Content.
   *   POST https://emea.bff.cariad.digital/vehicle/v1/vehicles/{vin}/vehiclewakeup
   *
   * @param {string} vin vehicle identification number
   * @returns {Promise<void>}
   */
  wakeUpVehicle(vin) {
    return axios({
      method: "post",
      url: "https://emea.bff.cariad.digital/vehicle/v1/vehicles/" + vin + "/vehiclewakeup",
      headers: {
        "content-type": "application/json",
        accept: "*/*",
        authorization: "Bearer " + this.config.atoken,
        "accept-language": "de-DE,de;q=0.9",
        "user-agent": this.userAgent,
        "content-version": "1",
      },
    })
      .then((res) => {
        this.log.debug("Vehicle wakeup requested for " + vin + ": " + res.status);
      })
      .catch((error) => {
        if (error.response && error.response.status === 429) {
          this.log.warn(
            "Too many wakeup requests for " + vin + ". Please wait before forcing another refresh.",
          );
        } else {
          this.log.info("Vehicle wakeup failed for " + vin);
          error.response && this.log.debug(JSON.stringify(error.response.data));
        }
        // Reject so callers do not poll a car that never woke up.
        throw error;
      });
  }
  async getSeatCupraStatus(vin) {
    const endpoints = [
      {
        url: `https://ola.prod.code.seat.cloud.vwgroup.com/v3/vehicles/${vin}/warninglights`,
        path: "warninglights",
        options: { forceIndex: true },
      },
      {
        url: `https://ola.prod.code.seat.cloud.vwgroup.com/v5/users/${this.seatcupraUser}/vehicles/${vin}/mycar`,
        path: "status",
      },
      { url: `https://ola.prod.code.seat.cloud.vwgroup.com/v1/vehicles/${vin}/charging/status`, path: "charging" },
      {
        url: `https://ola.prod.code.seat.cloud.vwgroup.com/v1/vehicles/${vin}/climatisation/status`,
        path: "climatisation",
      },

      { url: `https://ola.prod.code.seat.cloud.vwgroup.com/v2/vehicles/${vin}/status`, path: "statusv2" },
      {
        url: `https://ola.prod.code.seat.cloud.vwgroup.com/v1/vehicles/${vin}/parkingposition`,
        path: "parkingposition",
      },
      { url: `https://ola.prod.code.seat.cloud.vwgroup.com/v1/vehicles/${vin}/mileage`, path: "mileage" },
      { url: `https://ola.prod.code.seat.cloud.vwgroup.com/v1/vehicles/${vin}/maintenance`, path: "maintenance" },
      { url: `https://ola.prod.code.seat.cloud.vwgroup.com/v1/vehicles/${vin}/ranges`, path: "ranges" },
      {
        url: `https://ola.prod.code.seat.cloud.vwgroup.com/v2/vehicles/${vin}/climatisation/settings`,
        path: "climatisation.settings",
      },

      { url: `https://ola.prod.code.seat.cloud.vwgroup.com/v1/vehicles/${vin}/measurements/engines`, path: "range" },
      { url: `https://ola.prod.code.seat.cloud.vwgroup.com/v2/vehicles/${vin}/renders`, path: "renders" },
      //https://ola.prod.code.seat.cloud.vwgroup.com/v1/vehicles/VSSZZZKM/driving-data/SHORT/last

      //https://ola.prod.code.seat.cloud.vwgroup.com/v2/vehicles/VSSZZZKM/driving-data/WEEK?from=2024-01-01&to=2024-01-07&distanceUnit=km&speedUnit=kmph
    ];

    //check trip data every 60min
    if (Date.now() - this.lastTripCheck > 1000 * 60 * 60) {
      this.lastTripCheck = Date.now();
      const tripDays = this.config.lastTripDays || 30;
      const tripTo = new Date().toISOString();
      const tripFrom = new Date(Date.now() - tripDays * 24 * 60 * 60 * 1000).toISOString();
      const tripParams = `from=${tripFrom}&to=${tripTo}&distanceUnit=km&speedUnit=kmph`;
      if (this.config.tripShortTerm == true) {
        endpoints.push({
          url: `https://ola.prod.code.seat.cloud.vwgroup.com/v2/vehicles/${vin}/driving-data/WEEK?${tripParams}`,
          path: "tripShort",
        });
      }
      if (this.config.tripLongTerm == true) {
        endpoints.push({
          url: `https://ola.prod.code.seat.cloud.vwgroup.com/v2/vehicles/${vin}/driving-data/MONTH?${tripParams}`,
          path: "tripLong",
        });
      }
      if (this.config.tripCyclic == true) {
        endpoints.push({
          url: `https://ola.prod.code.seat.cloud.vwgroup.com/v2/vehicles/${vin}/driving-data/CUSTOM?${tripParams}`,
          path: "tripCyclic",
        });
      }
    } else {
      this.log.debug("Skip trip check because of last check was less than 60min ago");
    }
    const headers = {
      accept: "*/*",
      "user-agent": "OLACupra/2.16.0 (Android 14; Pixel 8; Google) Mobile",
      "accept-language": "de-de",
      authorization: "Bearer " + this.config.atoken,
      "app-brand": this.config.type === "seat" ? "seat" : "cupra",
      "app-market": "android",
      "app-version": "2.16.0",
      "User-ID": this.seatcupraUser,
      VIN: vin,
      origin: "app",
    };

    for (const endpoint of endpoints) {
      if (this.ignoredPaths[vin] && this.ignoredPaths[vin].includes(endpoint.path)) {
        this.log.debug("Ignored path: " + endpoint.path);
        continue;
      }

      await axios
        .get(endpoint.url, { headers })
        .then(async (response) => {
          this.log.debug("Received data for " + endpoint.path);
          this.log.debug(JSON.stringify(response.data));
          if (endpoint.path === "mileage") {
            if (response.data && response.data.mileageKm && response.data.mileageKm === 0) {
              return;
            }
          }
          const options = endpoint.options || {};
          if (endpoint.path === "tripLong" || endpoint.path === "tripCyclic") {
            //reverse data array by tripId
            if (!Array.isArray(response.data.data)) {
              return;
            }
            response.data.data.sort((a, b) => {
              return b.tripId - a.tripId;
            });
            options.forceIndex = true;
            if (this.config.numberOfTrips > 0) {
              response.data.data = response.data.data.slice(0, this.config.numberOfTrips);
            }
          }
          this.json2iob.parse(vin + "." + endpoint.path, response.data, options);
          if (this.config.rawJson) {
            await this.extendObjectAsync(vin + "." + endpoint.path + "rawJson", {
              type: "state",
              common: {
                name: vin + "." + endpoint.path + "rawJson",
                role: "state",
                type: "json",
                write: false,
                read: true,
              },
              native: {},
            });
            this.setState(vin + "." + endpoint.path + "rawJson", JSON.stringify(response.data), true);
          }
        })
        .catch((error) => {
          if (error.response && (error.response.status === 400 || error.response.status === 404)) {
            this.log.info("Vehicle is not supporting: " + endpoint.path);
            if (!this.ignoredPaths[vin]) {
              this.ignoredPaths[vin] = [];
            }
            this.ignoredPaths[vin].push(endpoint.path);
            return;
          }
          this.log.error(error);
          error.response && this.log.error(JSON.stringify(error.response.data));
        });
    }
  }
  setSeatCupraStatus(vin, action, state) {
    //eslint-disable-next-line
    return new Promise(async (resolve, reject) => {
      let body = {};
      let secureToken;
      let url = "https://ola.prod.code.seat.cloud.vwgroup.com/vehicles/" + vin + "/" + action + "/requests/" + state;
      if (action === "climatisation" && state === "start") {
        url = "https://ola.prod.code.seat.cloud.vwgroup.com/v2/vehicles/" + vin + "/climatisation/start";
        const pre = this.name + "." + this.instance;
        const climateStates = await this.getStatesAsync(pre + "." + vin + ".status.climatisationSettings.*");

        const allIds = Object.keys(climateStates);
        allIds.forEach((keyName) => {
          const key = keyName.split(".").splice(-1)[0];
          if (key.indexOf("Timestamp") === -1) {
            body[key] = climateStates[keyName].val;
          }
        });
        if (body.targetTemperature_C) {
          body.targetTemperature = body.targetTemperature_C;
          body.targetTemperatureUnit = "celsius";
        }
        // body = JSON.stringify(body);
      }
      if (action === "access") {
        //verify pin first
        secureToken = await this.verifySeatPin();
        if (!secureToken) {
          reject();
          return;
        }
        body = {};
        url = "https://ola.prod.code.seat.cloud.vwgroup.com/v1/vehicles/" + vin + "/access/" + state;
      }

      if (action === "targetTemperatureInCelsius") {
        body = {
          targetTemperatureUnit: "celsius",
          climatisationWithoutExternalPower: true,
          targetTemperature: state,
        };

        url = `https://ola.prod.code.seat.cloud.vwgroup.com/v2/vehicles/${vin}/climatisation/settings`;
      }
      if (action === "auxiliaryheating") {
        url = `https://ola.prod.code.seat.cloud.vwgroup.com/v1/vehicles/${vin}/auxiliary-heating/${state}`;
      }
      if (action === "ventilation") {
        url = `https://ola.prod.code.seat.cloud.vwgroup.com/v1/vehicles/${vin}/ventilation/${state}`;
      }
      axios({
        method: "post",
        url: url,
        headers: {
          accept: "*/*",
          "user-agent": "OLACupra/2.16.0 (Android 14; Pixel 8; Google) Mobile",
          "accept-language": "de-de",
          authorization: "Bearer " + this.config.atoken,
          "content-type": "application/json",
          "User-ID": this.seatcupraUser,
          SecToken: secureToken,
          "app-brand": this.config.type === "seat" ? "seat" : "cupra",
          "app-market": "android",
          "app-version": "2.16.0",
          VIN: vin,
          origin: "app",
        },
        data: body,
      })
        .then((response) => {
          this.log.info(JSON.stringify(response.data));
          resolve();
        })
        .catch((error) => {
          this.log.error("Error setting status");
          this.log.error(error);
          error.response && this.log.error(error.response.status.toString());
          error.response && this.log.error(JSON.stringify(error.response.data));
          reject();
        });
    });
  }
  async verifySeatPin() {
    if (!this.config.pin) {
      this.log.error("No pin set, please set pin in configuration");
      return;
    }
    return await axios({
      method: "post",
      url: "https://ola.prod.code.seat.cloud.vwgroup.com/v2/users/" + this.seatcupraUser + "/spin/verify",
      headers: {
        "content-type": "application/json",
        accept: "*/*",
        authorization: "Bearer " + this.config.atoken,
        "accept-language": "de-DE,de;q=0.9",
        "user-agent": "OLACupra/2.16.0 (Android 14; Pixel 8; Google) Mobile",
        "content-version": "1",
        "User-ID": this.seatcupraUser,
        brand: this.config.type === "seat" ? "seat" : "cupra",
      },
      data: {
        spin: this.config.pin,
      },
    })
      .then((res) => {
        this.log.debug(JSON.stringify(res.data));
        return res.data.securityToken;
      })
      .catch((error) => {
        this.log.error("Error verifying pin");
        this.log.error(error);
        error.response && this.log.error(JSON.stringify(error.response.data));
      });
  }
  getAudiDataStatus(vin) {
    return new Promise((resolve, reject) => {
      const statusArray = [
        {
          path: "driverlog",
          url:
            "https://audi-global-dmp.apps.emea.vwapps.io/mobility-platform/vehicle/" +
            vin +
            "/driverlogs?page=0&limit=100&returnPollData=true",
        },
        {
          path: "lastParkingPosition",
          url:
            "https://audi-global-dmp.apps.emea.vwapps.io/mobility-platform/vehicle/" + vin + "/last-parking-position",
        },
        {
          path: "status",
          url: "https://audi-global-dmp.apps.emea.vwapps.io/mobility-platform/vehicles",
        },
      ];
      statusArray.forEach((element) => {
        const url = element.url;
        this.log.debug(url);
        request.get(
          {
            url: url,

            headers: {
              accept: "application/json;charset=UTF-8",
              "dmp-api-version": "v2.0",
              "accept-language": "de-DE",
              "dmp-client-info": "Android/8.0.0/Audi Connect/App/2.5.0",
              "content-type": "application/json;charset=UTF-8",
              "user-agent": this.userAgent,
              "If-None-Match": this.etags[url] || "",
              authorization: "Bearer " + this.config.atoken,
            },
            followAllRedirects: true,
            gzip: true,
            json: true,
          },
          (err, resp, body) => {
            if (err || (resp && resp.statusCode >= 400)) {
              err && this.log.debug(err);
              resp && this.log.debug(resp.statusCode.toString());
              body && this.log.debug(JSON.stringify(body));
              reject();
              return;
            }
            if (resp) {
              this.etags[url] = resp.headers.etag;
              if (resp.statusCode === 304) {
                this.log.debug("304 No values updated");
                resolve();
                return;
              }
            }
            let preferedName = null;
            if (element.path === "status") {
              body = body[0];
            }
            if (element.path === "driverlog") {
              preferedName = "driverLogId";
            }
            this.log.debug(JSON.stringify(body));

            try {
              this.extractKeys(this, vin + "." + element.path, body, preferedName);

              resolve();
            } catch (err) {
              this.log.error(err);
              reject();
            }
          },
        );
      });
    });
  }
  /**
   * skodae status dispatcher: prefer the official Public API (writes to
   * <vin>.statusApi.*), fall back to the legacy mysmob poller (<vin>.status.*)
   * when no X-API-Key is available. The X-API-Key is minted lazily on the
   * mysmob BFF from the classic login token and persisted in info.skodaApiKeys.
   *
   * @param {string} vin
   * @returns {Promise<void>}
   */
  async getSkodaEStatus(vin) {
    const V = (vin || "").toUpperCase();
    const key = await this.ensureSkodaApiKey(vin);
    if (key && this.skodaApi && !this.skodaApi.overRateLimit(vin)) {
      const r = await this.skodaApi.getStatus(vin, key);
      if (r.ok && r.data) {
        await this.json2iob.parse(vin + ".statusApi", r.data, {
          forceIndex: true,
          channelName: "Official Skoda Public API",
        });
        return;
      }
      if (r.expired) {
        // Key lapsed: drop it, allow a re-mint next cycle, then fall back now.
        this.log.info("Skoda API key for " + vin + " expired, will re-mint");
        delete this.skodaApiKeys[V];
        this.skodaKeyMintTried[V] = false;
        await this.saveSkodaApiKeys();
      } else if (r.rateLimited) {
        this.log.debug("Skoda public API rate-limited for " + vin + ", skipping this cycle");
        return; // don't hammer the legacy path either
      }
      // any other error: fall through to the legacy poller below
    }
    // The legacy poller needs the classic token Škoda refuses.
    if (this.skodaClassicRefused) return;
    return this.getSkodaEStatusLegacy(vin);
  }

  /**
   * Ensure a Public API key exists for the VIN: load persisted keys once, then
   * mint one via the mysmob BFF using the classic login token if missing. One
   * mint attempt per VIN per session. Returns the key or null.
   *
   * @param {string} vin
   * @returns {Promise<string|null>}
   */
  async ensureSkodaApiKey(vin) {
    if (!this.skodaApi) return null;
    const V = (vin || "").toUpperCase();
    if (!this.skodaApiKeysLoaded) {
      await this.loadSkodaApiKeys();
    }
    // Manual key from config as an override / fallback.
    if (!this.skodaApiKeys[V] && this.config.apiKey) {
      return this.config.apiKey;
    }
    if (this.skodaApiKeys[V] && this.skodaApiKeys[V].key) {
      return this.skodaApiKeys[V].key;
    }
    if (this.skodaKeyMintTried[V] || !this.config.atoken || this.skodaClassicRefused) {
      return this.config.apiKey || null;
    }
    this.skodaKeyMintTried[V] = true;
    try {
      const inv = await this.skodaApi.listKeys(this.config.atoken);
      const entry = (inv && inv.vehicleKeys && inv.vehicleKeys.find((e) => (e.vin || "").toUpperCase() === V)) || null;
      if (entry && entry.keysRemaining === 0) {
        this.log.warn(
          "Skoda API key quota exhausted for " + vin + " (max reached). Delete a key in the MyŠkoda app or set a manual apiKey.",
        );
        return this.config.apiKey || null;
      }
    } catch (error) {
      this.log.debug("Skoda API key list failed: " + ((error.response && error.response.status) || error.message));
    }
    const minted = await this.skodaApi.mintKey(this.config.atoken, vin);
    if (minted && minted.key) {
      this.skodaApiKeys[V] = { key: minted.key, id: minted.id, validUntil: minted.validUntil };
      await this.saveSkodaApiKeys();
      this.log.info("Minted Skoda Public API key for " + vin);
      return minted.key;
    }
    return this.config.apiKey || null;
  }

  /**
   * Load persisted Public API keys from the info.skodaApiKeys state (once).
   *
   * @returns {Promise<void>}
   */
  loadSkodaApiKeys() {
    // Parallel VIN polls and a command share one read; marking the cache loaded
    // before the read finished let a caller see it empty and mint a needless key.
    if (!this.skodaApiKeysLoading) {
      this.skodaApiKeysLoading = this._readSkodaApiKeys().then(() => {
        this.skodaApiKeysLoaded = true;
      });
    }
    return this.skodaApiKeysLoading;
  }

  async _readSkodaApiKeys() {
    try {
      await this.extendObjectAsync("info.skodaApiKeys", {
        type: "state",
        common: { name: "Skoda Public API keys (JSON)", type: "string", role: "json", read: true, write: false },
        native: {},
      });
      const state = await this.getStateAsync("info.skodaApiKeys");
      if (state && state.val) {
        this.skodaApiKeys = JSON.parse(state.val);
      }
    } catch (error) {
      this.log.debug("loadSkodaApiKeys failed: " + error.message);
      this.skodaApiKeys = this.skodaApiKeys || {};
    }
  }

  /**
   * Persist the current Public API keys to the info.skodaApiKeys state.
   *
   * @returns {Promise<void>}
   */
  async saveSkodaApiKeys() {
    try {
      await this.setStateAsync("info.skodaApiKeys", JSON.stringify(this.skodaApiKeys), true);
    } catch (error) {
      this.log.debug("saveSkodaApiKeys failed: " + error.message);
    }
  }

  async getSkodaEStatusLegacy(vin) {
    const statusArray = [
      { path: "vehicle-status", version: "v2", postfix: "" },
      { path: "vehicle-status", version: "v2", postfix: "/driving-range" },
      { path: "charging", version: "v1", postfix: "" },
      { path: "air-conditioning", version: "v2", postfix: "" },
      { path: "air-conditioning", version: "v2", postfix: "/active-ventilation", name: "ventilation" },
      { path: "air-conditioning", version: "v2", postfix: "/auxiliary-heating", name: "auxiliary-heating" },
      { path: "vehicle-maintenance/vehicles", version: "v3", postfix: "" },
      { path: "vehicle-maintenance/vehicles", version: "v3", postfix: "/report" },
      { path: "maps/positions/vehicles", version: "v3", postfix: "/parking", name: "position" },
      { path: "vehicle-information", version: "v1", postfix: "" },
      { path: "air-conditioning", version: "v1", postfix: "/settings" },
      { path: "charging", version: "v1", postfix: "/settings" },
      { path: "vehicle-health-report/warning-lights", version: "v1", postfix: "", name: "health", cacheHours: 6 },
      { path: "connection-status", version: "v2", postfix: "/readiness", name: "connectionStatus" },
      // fueling endpoints removed: the Skoda API (verified against MySkoda 8.15.0
      // FuelingApi) keys these on sessionId/locationId, not VIN. The generic URL
      // builder forces the VIN into the path, so every call returned
      // 400 "Request data validation failed" and spammed the log. The list
      // (api/v2/fueling/sessions) and /latest variants take no VIN either.
      {
        path: "trip-statistics",
        version: "v1",
        postfix: "",
        params: {
          offset: "0",
          offsetType: "WEEK",
          timezone: "Europe/Berlin",
        },
        name: "tripsWeek",
      },
      {
        path: "trip-statistics",
        version: "v1",
        postfix: "",
        params: {
          offset: "0",
          offsetType: "YEAR",
          timezone: "Europe/Berlin",
        },
        name: "tripsYear",
      },
    ];

    if (!this.statusCache) {
      this.statusCache = {};
    }
    for (const status of statusArray) {
      if (this.ignoredPaths[vin] && this.ignoredPaths[vin].includes(status.path + status.postfix)) {
        this.log.debug("Path ignored: " + status.path + status.postfix);
        continue;
      }
      if (status.cacheHours) {
        const cacheKey = vin + status.path + status.postfix;
        const lastFetch = this.statusCache[cacheKey];
        if (lastFetch && Date.now() - lastFetch < status.cacheHours * 3600000) {
          this.log.debug("Cached skip: " + status.path + status.postfix);
          continue;
        }
        this.statusCache[cacheKey] = Date.now();
      }
      const url =
        "https://mysmob.api.connect.skoda-auto.cz/api/" +
        status.version +
        "/" +
        status.path +
        "/" +
        vin +
        status.postfix;
      const headers = {
        "x-demo-mode": "false",
        accept: "application/json",
        "user-agent": this.skodaUserAgent,
        "accept-language": "de-de",
        authorization: "Bearer " + this.config.atoken,
      };

      await axios({
        method: "get",
        url: url,
        headers: headers,
        params: status.params,
      })
        .then(async (res) => {
          this.log.debug(JSON.stringify(res.data));

          let path;
          if (status.name) {
            path = vin + ".status." + status.name;
          } else {
            path = vin + ".status." + status.path.replace("/", "");
            if (status.postfix) {
              path += "." + status.postfix.replace("/", "");
            }
          }

          this.log.debug(path);
          this.log.debug(res.status);
          if (status.name === "position") {
            //{"errors":["VEHICLE_IN_MOTION"]}
            if (
              res.data &&
              res.data.errors &&
              res.data.errors.includes &&
              res.data.errors.includes("VEHICLE_IN_MOTION")
            ) {
              this.setIsCarMoving(vin, true, ".status");
            } else {
              this.setIsCarMoving(vin, false, ".status");
            }
          }
          //not empty error array

          if (res.data && res.data.errors && res.data.errors.length > 0) {
            this.log.debug(JSON.stringify(res.data.errors));
          }
          this.json2iob.parse(path, res.data);
          if (this.config.rawJson) {
            await this.extendObjectAsync(path + "rawJson", {
              type: "state",
              common: {
                name: status.path + "rawJson",
                role: "state",
                type: "json",
                write: false,
                read: true,
              },
              native: {},
            });
            this.setState(path + "rawJson", JSON.stringify(res.data), true);
          }
        })
        .catch((error) => {
          this.log.debug(status.path + " " + status.postfix);
          this.log.debug(error);
          error.response && this.log.debug(JSON.stringify(error.response.data));

          if (error.response) {
            if (error.response.status === 304) {
              this.log.debug("304 No values updated");
              return;
            }
            if (error.response.status === 403) {
              if (this.firstStart) {
                this.log.debug(JSON.stringify(error.response.data));

                return;
              }
            }
            if (error.response.status === 412) {
              this.log.debug(JSON.stringify(error.response.data));
              return;
            }
            if (
              isUnsupportedSkodaEndpoint(status, error.response.status, error.response.data)
            ) {
              this.log.debug("Vehicle is not supporting " + status.path + " " + status.postfix);
              if (!this.ignoredPaths[vin]) {
                this.ignoredPaths[vin] = [];
              }
              this.ignoredPaths[vin].push(status.path + status.postfix);
              return;
            }
            if (error.response.status === 404 || error.response.status === 403) {
              this.log.debug("Vehicle is not supporting " + status.path + " " + status.postfix);
              if (!this.ignoredPaths[vin]) {
                this.ignoredPaths[vin] = [];
              }
              this.ignoredPaths[vin].push(status.path + status.postfix);
              return;
            }
            if (error.response.status >= 500) {
              this.log.info(
                "Server not available. For endpoint " +
                  status.path +
                  status.postfix +
                  " Please try again later:" +
                  JSON.stringify(error.response.data),
              );
              if (error.response && JSON.stringify(error.response.data).includes("state must not be null")) {
                this.log.debug("Vehicle is not supporting " + status.path + " " + status.postfix);
                if (!this.ignoredPaths[vin]) {
                  this.ignoredPaths[vin] = [];
                }
                this.ignoredPaths[vin].push(status.path + status.postfix);
                return;
              }
              if (
                error.response &&
                JSON.stringify(error.response.data).includes("Internal server error") &&
                status.path === "air-conditioning"
              ) {
                this.log.debug("Vehicle is not supporting " + status.path + " " + status.postfix);
                if (!this.ignoredPaths[vin]) {
                  this.ignoredPaths[vin] = [];
                }
                this.ignoredPaths[vin].push(status.path + status.postfix);
                return;
              }
              return;
            }
            this.log.error(JSON.stringify(error.response.data));
          }

          this.log.error(error);
          this.log.error(url);
        });
    }
    this.firstStart = false;
  }

  /**
   * Map a skodae remote action to the official Public API command, if it is
   * one the public API supports (charging, air-conditioning, active
   * ventilation, auxiliary heating start/stop). Returns true/false when handled
   * (ok/failed), or null when the action is NOT a public-API command so the
   * caller falls back to the legacy mysmob path (lock/unlock, window heating,
   * target-temperature setting, charge-limit, …).
   *
   * @param {string} vin
   * @param {string} key X-API-Key
   * @param {string} action
   * @param {*} value "start"/"stop"/boolean/number
   * @returns {Promise<boolean|null>}
   */
  async _skodaPublicCommand(vin, key, action, value) {
    const on = value === "start" || value === true || (typeof value === "number" && value > 0);
    let path;
    let body;
    if (action === "charging") {
      path = on ? "charging/start" : "charging/stop";
    } else if (action === "ventilation") {
      path = on ? "active-ventilation/start" : "active-ventilation/stop";
    } else if (action === "air-conditioning") {
      path = on ? "air-conditioning/start" : "air-conditioning/stop";
      if (on) {
        const t = await this.getStateAsync(vin + ".remote.targetTemperatureInCelsius");
        if (t && t.val) body = { targetTemperature: { value: t.val, unit: "CELSIUS" } };
      }
    } else if (action === "auxiliaryheating") {
      if (on) {
        path = "auxiliary-heating/start";
        body = { spin: this.config.pin };
        const t = await this.getStateAsync(vin + ".remote.targetTemperatureInCelsius");
        if (t && t.val) body.targetTemperature = { value: t.val, unit: "CELSIUS" };
      } else {
        path = "auxiliary-heating/stop";
      }
    } else {
      return null; // not supported by the public API -> legacy fallback
    }
    const r = await this.skodaApi.command(vin, key, path, body);
    if (r.ok) {
      this.log.debug("Skoda public API command ok: " + path + " for " + vin);
    } else {
      this.log.info("Skoda public API command " + path + " failed for " + vin + " (HTTP " + r.status + ")");
    }
    return r.ok;
  }

  setSkodaESettings(vin, action, value) {
    //eslint-disable-next-line
    return new Promise(async (resolve, reject) => {
      // Prefer the official Public API for the commands it covers; fall back to
      // the legacy mysmob endpoints for the rest.
      const V = (vin || "").toUpperCase();
      if (this.skodaApi && !this.skodaApiKeysLoaded) await this.loadSkodaApiKeys();
      const apiKey = (this.skodaApiKeys[V] && this.skodaApiKeys[V].key) || this.config.apiKey;
      if (apiKey && this.skodaApi) {
        const handled = await this._skodaPublicCommand(vin, apiKey, action, value);
        if (handled !== null) {
          if (handled) {
            resolve();
          } else {
            reject();
          }
          return;
        }
      }
      if (this.skodaClassicRefused) {
        // Without a classic token the legacy endpoint answers 401 and the
        // token refresh would restart the adapter.
        this.log.warn(`MySkoda: ${action} is only available with the classic login.`);
        reject();
        return;
      }
      let body = {};
      let url = "https://mysmob.api.connect.skoda-auto.cz/api/v2/" + action + "/" + vin + "/" + value;
      if (action === "air-conditioning" && value === "start") {
        body = {
          targetTemperature: {
            temperatureValue: 23.0,
            unitInCar: "CELSIUS",
          },
          heaterSource: "ELECTRIC",
          airConditioningWithoutExternalPower: true,
        };
        const targetTemperatureState = await this.getStateAsync(
          vin + ".status.air-conditioning.targetTemperature.temperatureValue",
        );

        if (targetTemperatureState) {
          body.targetTemperature.temperatureValue = targetTemperatureState.val;
        }
        const remoteTarget = await this.getStateAsync(vin + ".remote.targetTemperatureInCelsius");
        if (remoteTarget) {
          body.targetTemperature.temperatureValue = remoteTarget.val;
        }
      }
      if (action === "auxiliaryheating") {
        const duration = value;
        if (duration === 0) {
          value = "stop";
        } else {
          value = "start";
        }

        url = "https://mysmob.api.connect.skoda-auto.cz/api/v2/air-conditioning/" + vin + "/auxiliary-heating/" + value;
        if (value === "start") {
          body = {
            spin: this.config.pin,
            durationInSeconds: duration,
            startMode: "HEATING",
            heaterSource: "AUTOMATIC",
            targetTemperature: {
              temperatureValue: 23.0,
              unitInCar: "CELSIUS",
            },
          };
          const targetTemperatureState = await this.getStateAsync(
            vin + ".status.auxiliary-heating.targetTemperature.temperatureValue",
          );

          if (targetTemperatureState) {
            body.targetTemperature.temperatureValue = targetTemperatureState.val;
          }
          const remoteTarget = await this.getStateAsync(vin + ".remote.targetTemperatureInCelsius");
          if (remoteTarget) {
            body.targetTemperature.temperatureValue = remoteTarget.val;
          }
        }
      }
      if (action === "windowheating") {
        url =
          "https://mysmob.api.connect.skoda-auto.cz/api/v2/air-conditioning/" + vin + "/" + value + "-window-heating";
      }

      if (action === "access") {
        //verify pin first
        await this.verifySkodaPin();
        body = {
          currentSpin: this.config.pin,
        };
        url = "https://mysmob.api.connect.skoda-auto.cz/api/v1/vehicle-access/" + vin + "/" + value;
      }

      if (action === "maxChargeCurrent") {
        body = {
          targetSOCInPercent: value,
        };
        url = "https://mysmob.api.connect.skoda-auto.cz/api/v1/charging/" + vin + "/set-charge-limit";
      }
      if (action === "targetTemperatureInCelsius") {
        body = {
          temperatureValue: value,
          unitInCar: "CELSIUS",
        };

        url =
          "https://mysmob.api.connect.skoda-auto.cz/api/v2/air-conditioning/" + vin + "/settings/target-temperature";
      }
      if (action === "ventilation") {
        url =
          "https://mysmob.api.connect.skoda-auto.cz/api/v2/air-conditioning/" + vin + "/active-ventilation/" + value;
      }

      let method = "POST";
      if (action === "maxChargeCurrent") {
        method = "PUT";
      }

      this.log.debug(url);
      this.log.debug(JSON.stringify(body));
      request(
        {
          method: method,
          url: url,
          headers: {
            "x-demo-mode": "false",
            accept: "application/json",
            "content-type": "application/json;charset=utf-8",
            "user-agent": this.skodaUserAgent,
            "accept-language": "de-de",
            authorization: "Bearer " + this.config.atoken,
          },
          body: body,
          followAllRedirects: true,
          json: true,
          gzip: true,
        },
        (err, resp, body) => {
          if (err || (resp && resp.statusCode >= 400)) {
            if (resp && resp.statusCode === 401) {
              err && this.log.error(err);
              resp && this.log.error(resp.statusCode.toString());
              body && this.log.error(JSON.stringify(body));
              this.refreshToken().catch(() => {});
              this.log.error("Refresh Token");
              reject();
              return;
            }
            err && this.log.error(err);
            resp && this.log.error(resp.statusCode.toString());
            body && this.log.error(JSON.stringify(body));
            reject();
            return;
          }
          try {
            this.log.debug(JSON.stringify(body));
            resolve();
          } catch (err) {
            this.log.error(err);
            reject();
          }
        },
      );
    });
  }
  async verifySkodaPin() {
    await axios({
      method: "post",
      url: "https://mysmob.api.connect.skoda-auto.cz/api/v1/spin/verify",
      headers: {
        "x-demo-mode": "false",
        accept: "application/json",
        "user-agent": this.skodaUserAgent,
        "accept-language": "de-de",
        authorization: "Bearer " + this.config.atoken,
      },
      data: { currentSpin: this.config.pin },
    })
      .then(async (res) => {
        this.log.debug(JSON.stringify(res.data));
      })
      .catch((error) => {
        this.log.error(error);
        error.response && this.log.error(JSON.stringify(error.response.data));
      });
  }

  async getElliData(type) {
    if (this.config.historyLimit == -1) {
      this.log.debug("Elli disabled in config");
      return;
    }
    this.log.debug("Get Elli Data with history limit: " + this.config.historyLimit);
    let name = "Seat Elli Data";
    let path = "seatelli";
    if (type === "skodapower") {
      name = "Skoda Powerpass Data";
      path = "skodapower";
    }
    const header = {
      "Content-Type": "application/json",
      Accept: "application/json",
      "User-Agent": this.userAgent,
      "Accept-Language": "de-DE",
      Authorization: "Bearer " + this.config.atoken,
    };
    await this.extendObjectAsync(path, {
      type: "device",
      common: {
        name: name,
        write: false,
      },
      native: {},
    });
    const endpoints = [
      "identity/v1/userinfo",
      "customer/v1/cars",
      "customer/v1/subscriptions",
      "customer/v1/rfidcards",
      "chargeathome/v1/chargingsessions",
      "customer/v1/orders",
      "customer/v1/charging/sessions",
      "customer/v1/invoices",
      "customer/v1/orders",
      "customer/v1/subscriber",
    ];
    endpoints.forEach((element) => {
      const elementArray = element.split("/");
      this.genericRequest(
        "https://api.elli.eco/" + element,
        header,
        path + "." + elementArray[elementArray.length - 1],
        [404, 409],
      ).catch((hideError, err) => {
        if (hideError) {
          return;
        }
        this.log.error(err);
      });
    });
    this.genericRequest(
      "https://api.elli.eco/customer/v1/charging/records?limit=" + this.config.historyLimit + "&offset=0",
      header,
      path + ".records",
      [404],
    ).catch((hideError, err) => {
      if (hideError) {
        return;
      }
      this.log.error(err);
    });

    this.genericRequest("https://api.elli.eco/chargeathome/v1/stations", header, path + ".stations", [404], "stations")
      .then((body) => {
        body.forEach((station) => {
          this.genericRequest(
            "https://api.elli.eco/chargeathome/v1/stations/" + station.id,
            header,
            path + ".stations." + station.name,
            [404],
          ).catch((hideError) => {
            if (hideError) {
              this.log.debug("Failed to get sessions");
              return;
            }
            this.log.error("Failed to get sessions");
          });
          this.genericRequest(
            "https://api.elli.eco/chargeathome/v1/chargingrecords?station_id=" +
              station.id +
              "&limit=" +
              this.config.historyLimit +
              "&offset=0",
            header,
            path + ".stations." + station.name + ".chargingrecords",
            [404],
          ).catch((hideError) => {
            if (hideError) {
              this.log.debug("Failed to get sessions");
              return;
            }
            this.log.error("Failed to get sessions");
          });
          this.genericRequest(
            "https://api.elli.eco/chargeathome/v1/chargingrecords/total-charged?station_id=" +
              station.id +
              "&limit=" +
              this.config.historyLimit +
              "&offset=0",
            header,
            path + ".stations." + station.name + ".chargingrecords.total-charged",
            [404],
          ).catch((hideError) => {
            if (hideError) {
              this.log.debug("Failed to get total-charged");
              return;
            }
            this.log.error("Failed to get total-charged");
          });
        });
      })
      .catch((hideError, err) => {
        if (hideError) {
          this.log.debug("Failed to get stations");
          this.log.debug(err);
          return;
        }
        this.log.error("Failed to get stations");
        this.log.error(err);
      });
  }

  async getWcData(limit) {
    if (this.config.historyLimit == -1) {
      this.log.debug("WC disabled in config");
      return;
    }
    if (this.pairedWallbox) {
      this.log.debug("Get WC Data with history limit: " + this.config.historyLimit);
      //check if latest fetching is minimum 15 minutes ago
      if (this.lastWcFetch && this.lastWcFetch + 15 * 60 * 1000 > Date.now()) {
        this.log.debug("We Charge data already fetched in last 15 minutes");
        return;
      }

      this.lastWcFetch = Date.now();
      if (limit == -1) {
        this.log.debug("We Charge disabled in config");
        return;
      }
      const wechargeState = await this.getObjectAsync("wecharge");
      if (wechargeState) {
        if (wechargeState.type !== "channel") {
          await this.delObjectAsync("wecharge", { recursive: true });
        }
      }
      await this.extendObject("wecharge", {
        type: "channel",
        common: {
          name: "WeCharge Data",
          write: false,
        },
        native: {},
      });

      // Common headers for all requests
      const commonHeaders = {
        "X-Api-Version": "1",
        traceparent: "00-1d499197dd7f48bda994a890fa11fe15-xxxxxxxxxxxxxxxx-01",
        Authorization: "Bearer " + this.config.atoken,
        Connection: "Keep-Alive",
        "Accept-Encoding": "gzip",
        "User-Agent": "okhttp/4.12.0",
        "X-Cookie": "4olkEx88/5FdWgb95AnxwEwm6Rwp1YOxD6NkObBr",
        "X-Debug-Log": "true",
        "Content-Type": "application/json",
        "Accept-Language": "de-DE",
        "X-Brand": this.xbrand,
        "X-Platform": "android",
        "X-Device-Timezone": "Europe/Berlin",
        "X-Sdk-Version": "4.5.4-(2025.18.0)",
        "X-Use-BffError-V2": "true",
        "X-Device-Manufacturer": "google",
        "X-Device-Name": "Pixel 4a",
        "X-Device-OS-Name": "13",
        "X-Device-OS-Version": "33",
      };

      const requests = [
        {
          method: "GET",
          url: "https://prod.emea.mobile.charging.cariad.digital/headless/subscription",
          headers: {
            ...commonHeaders,
            Host: "prod.emea.mobile.charging.cariad.digital",
          },
          path: "wecharge.subscription",
        },
        {
          method: "GET",
          url: "https://prod.emea.mobile.charging.cariad.digital/headless/marketConfiguration?fallbackCountry=DE",
          headers: commonHeaders,
          path: "wecharge.configuration",
        },
        {
          method: "GET",
          url: "https://prod.emea.mobile.charging.cariad.digital/charging_history/public",
          headers: { ...commonHeaders, "X-Api-Version": "2" },
          path: "wecharge.history.public",
        },
        {
          method: "POST",
          url: "https://prod.emea.mobile.charging.cariad.digital/charging_history/home",
          headers: commonHeaders,
          data: {
            filteredBy: {},
            retrieveFilters: true,
          },
          path: "wecharge.history.home",
        },
        {
          method: "GET",
          url: "https://prod.emea.mobile.charging.cariad.digital/charging_stations",
          headers: { ...commonHeaders, "X-Api-Version": "3" },
          path: "wecharge.stations",
        },
      ];

      for (const request of requests) {
        await axios(request)
          .then(async (response) => {
            let options = { forceIndex: true };
            if (response.data.items) {
              //remove all items with type 'section'
              response.data.items = response.data.items.filter((item) => item.type !== "section");
              //remove all items with type 'header'
              response.data.items = response.data.items.filter((item) => item.type !== "header");

              //put type 'month' in seperate array
              response.data.months = response.data.items.filter((item) => item.type === "month");
              //remove all items with type 'month'
              response.data.items = response.data.items.filter((item) => item.type !== "month");
              response.data.years = response.data.items.filter((item) => item.type === "year");
              //remove all items with type 'year'
              response.data.items = response.data.items.filter((item) => item.type !== "year");
            }
            if (request.path === "wecharge.stations") {
              options = { preferedArrayName: "id", preferedArrayDesc: "name" };
            }
            await this.json2iob.parse(request.path, response.data, options);
            if (request.path === "wecharge.stations") {
              for (const stations of response.data.result) {
                this.extendObject("wecharge.stations." + stations.id + ".startCharging", {
                  type: "state",
                  common: {
                    name: "Start Charging",
                    type: "boolean",
                    role: "button",
                    read: false,
                    write: true,
                  },
                  native: {},
                });
              }
            }
          })
          .catch((error) => {
            this.log.error(`Failed to get data for ${request.path}`);
            this.log.error(error);
            error.response && this.log.error(JSON.stringify(error.response.data));
          });
      }
    }
  }
  genericRequest(url, header, path, codesToIgnoreArray, selector1, selector2) {
    //eslint-disable-next-line
    return new Promise(async (resolve, reject) => {
      header["If-None-Match"] = this.etags[url] || "";
      request.get(
        {
          url: url,
          headers: header,
          followAllRedirects: true,
          gzip: true,
          json: true,
        },
        (err, resp, body) => {
          if (err || (resp && resp.statusCode >= 400)) {
            if (resp && resp.statusCode && codesToIgnoreArray.includes(resp.statusCode)) {
              err && this.log.debug(err);
              resp && this.log.debug(resp.statusCode.toString());
              body && this.log.debug(JSON.stringify(body));
              reject(true, err);
              return;
            }

            err && this.log.error(err);
            resp && this.log.error(resp.statusCode.toString());
            body && this.log.error(JSON.stringify(body));
            reject(false, err);
            return;
          }
          this.log.debug(url);
          this.log.debug(JSON.stringify(body));
          this.etags[url] = resp.headers.etag;
          if (resp.statusCode === 304) {
            this.log.debug("304 No values updated");
            resolve();
            return;
          }
          try {
            if (selector1) {
              body = body[selector1];
              if (selector2) {
                body = body[selector2];
              }
            }
            if (this.config.rawJson) {
              this.extendObjectAsync(path + "rawJson", {
                type: "state",
                common: {
                  name: path + "rawJson",
                  role: "state",
                  type: "json",
                  write: false,
                  read: true,
                },
                native: {},
              })
                .then(() => {
                  this.setState(path + "rawJson", JSON.stringify(body), true);
                })
                .catch((error) => {
                  this.log.error(error);
                });
            }
            const preferedArrayName = null;
            let forceIndex = null;
            if (
              path.indexOf("chargingsessions") !== -1 ||
              path.indexOf("chargingrecords") !== -1 ||
              path.indexOf("records") !== -1 ||
              path.indexOf("sessions") !== -1
            ) {
              forceIndex = true;
            }

            this.extractKeys(this, path, body, preferedArrayName, forceIndex);
            resolve(body);
          } catch (err) {
            this.log.error(err);
            reject();
          }
        },
      );
    });
  }
  setIdRemote(vin, action, value, bodyContent) {
    //eslint-disable-next-line
    return new Promise(async (resolve, reject) => {
      const pre = this.name + "." + this.instance;
      let body = bodyContent || { spin: this.config.pin };
      if (action === "climatisation" && value === "start") {
        const climateStates = await this.getStatesAsync(pre + "." + vin + ".status.climatisationSettings.*");
        body = {};
        const allIds = Object.keys(climateStates);
        allIds.forEach((keyName) => {
          const key = keyName.split(".").splice(-1)[0];
          if (key.indexOf("Timestamp") === -1) {
            body[key] = climateStates[keyName].val;
          }
        });
        if (body.targetTemperature_C) {
          body.targetTemperature = body.targetTemperature_C;
          body.targetTemperatureUnit = "celsius";
        }
        // body = JSON.stringify(body);
      }
      if (action === "honkandflash" || action === "flash") {
        const latState = await this.getStateAsync(vin + ".parkingposition.lat");
        const longState = await this.getStateAsync(vin + ".parkingposition.lon");
        if (!latState || !longState) {
          this.log.error("No parking position found");
          reject();
          return;
        }
        body = {
          duration_s: 15,
          mode: action,
          userPosition: {
            latitude: latState.val,
            longitude: longState.val,
          },
        };
        action = "honkandflash";
      }
      let method = "POST";
      if (value === "settings") {
        method = "PUT";
      }
      let url = "https://emea.bff.cariad.digital/vehicle/v1/vehicles/" + vin + "/" + action;
      if (value) {
        url += "/" + value;
      }
      this.log.debug(url);
      this.log.debug(JSON.stringify(body));
      request(
        {
          method: method,
          url: url,

          headers: {
            "content-type": "application/json",
            accept: "*/*",
            "accept-language": "de-de",
            "user-agent": this.userAgent,
            "content-version": "1",
            "x-newrelic-id": "VgAEWV9QDRAEXFlRAAYPUA==",
            authorization: "Bearer " + this.config.atoken,
          },
          body: body,
          followAllRedirects: true,
          json: true,
          gzip: true,
        },
        (err, resp, body) => {
          if (err || (resp && resp.statusCode >= 400)) {
            if (resp && resp.statusCode === 401) {
              err && this.log.error(err);
              resp && this.log.error(resp.statusCode.toString());
              body && this.log.error(JSON.stringify(body));
              if (this.config.type === "audietron") {
                this.refreshTokenv2().catch(() => {});
              } else if (this.config.type === "id" && this.vwIdClassic) {
                // VW ID uses the device-flow token now, not the retired
                // hybrid flow. Re-auth via cookie reuse.
                this.refreshVwIdToken();
              } else {
                this.refreshIDToken().catch(() => {});
              }
              this.log.error("Refresh Token");
              reject();
              return;
            }
            err && this.log.error(err);
            resp && this.log.error(resp.statusCode.toString());
            body && this.log.error(JSON.stringify(body));
            reject();
            return;
          }
          try {
            this.log.info(JSON.stringify(body));
            resolve();
          } catch (err) {
            this.log.error(err);
            reject();
          }
        },
      );
    });
  }
  async refreshTokenv2() {
    const assertionAudi = await this.getAssertion("audi");
    return new Promise((resolve, reject) => {
      this.log.debug("Token Refresh started");
      const body = {
        client_id: this.clientId,
        grant_type: "refresh_token",
        refresh_token: this.config.rtoken,
        response_type: "token id_token",
      };
      const headers = {
        accept: "application/json",
        "content-type": "application/x-www-form-urlencoded; charset=utf-8",
        "accept-charset": "utf-8",
        "x-qmauth": this.getQmauth(),
        "accept-language": "de-de",
        "user-agent": "myAudi-Android/4.13.0 (Build 800236847.2111261819) Android/11",
        "x-platform": "android",
        "x-android-package-name": "de.myaudi.mobile.assistant",
      };
      headers["x-assertion"] = assertionAudi;
      request(
        {
          method: "POST",
          url: "https://emea.bff.cariad.digital/auth/v1/idk/oidc/token",
          headers: headers,
          followAllRedirects: true,
          gzip: true,
          json: true,
          body: qs.stringify(body),
        },
        (err, resp, body) => {
          if (err || (resp && resp.statusCode >= 400)) {
            err && this.log.error(err);
            resp && this.log.error(resp.statusCode.toString());
            body && this.log.error(JSON.stringify(body));
            this.log.error("Failed refresh token. restart adapter in 10min");
            setTimeout(() => {
              this.log.error("restart adapter");
              this.restart();
            }, 10 * 60 * 1000);
            reject();
            return;
          }
          try {
            this.log.debug("Token Refresh successful");
            this.config.atoken = body.access_token;
            this.config.rtoken = body.refresh_token;

            resolve();
          } catch (err) {
            this.log.error(err);
            reject();
          }
        },
      );
    });
  }

  async refreshIDToken() {
    this.log.debug("Token Refresh started");

    // VW ID nutzt jetzt den OIDC Hybrid-Flow — der liefert KEINEN refresh_token.
    // Wenn refreshIDToken (z.B. aus 401-Handler) gerufen wird, machen wir
    // einfach einen vollständigen Re-Login mit gespeicherten Credentials.
    if (this.config.type === "id") {
      this.log.info("VW ID hybrid-flow: re-login statt refresh_token grant");
      return this.loginIdHybridFlow();
    }

    try {
      const refreshHeaders = {
        "Accept-Encoding": "gzip, deflate, br",
        "Connection": "keep-alive",
        "Content-Type": "application/x-www-form-urlencoded",
        "User-Agent": this.userAgent,
        "Accept-Language": "de-de",
        "x-platform": "android",
      };
      refreshHeaders["x-assertion"] = await this.getAssertion(this.config.type === "audietron" ? "audi" : "vw");

      if (this.config.type === "id" && this.androidPackageName) {
        refreshHeaders["x-android-package-name"] = this.androidPackageName;
      }

      const refreshBody = {
        grant_type: "refresh_token",
        refresh_token: this.config.rtoken,
        client_id: this.clientId,
      };

      // Use BFF token endpoint for refresh (same as Python)
      const response = await axios({
        method: "post",
        url: "https://emea.bff.cariad.digital/auth/v1/idk/oidc/token",
        headers: refreshHeaders,
        data: new URLSearchParams(refreshBody).toString(),
      });

      this.log.debug("Token Refresh successful");
      const tokens = response.data;

      // Store refreshed tokens (handle both camelCase and snake_case)
      this.config.atoken = tokens.access_token || tokens.accessToken;
      this.config.rtoken = tokens.refresh_token || tokens.refreshToken;

      return Promise.resolve();
    } catch (error) {
      if (error.response) {
        this.log.error("Status: " + error.response.status);
        this.log.error("Response: " + JSON.stringify(error.response.data));
      } else {
        this.log.error(error.message);
      }
      this.log.error("Failed refresh token. Relogin");

      // Reset login parameters because of wecharge
      this.type = "Id";
      this.clientId = "a24fba63-34b3-4d43-b181-942111e6bda8@apps_vw-dilab_com";
      this.scope = "openid profile badge cars dealers birthdate vin";
      this.redirect = "weconnect://authenticated";
      this.xrequest = "com.volkswagen.weconnect";
      this.responseType = "code id_token token";

      setTimeout(() => {
        this.log.error("restart adapter in 10min");
        this.restart();
      }, 10 * 60 * 1000);

      return Promise.reject(error);
    }
  }

  async refreshSkodaEToken() {
    this.log.debug("Token Refresh started");
    await axios({
      method: "post",
      url: "https://mysmob.api.connect.skoda-auto.cz/api/v1/authentication/refresh-token?tokenType=CONNECT",
      headers: {
        accept: "*/*",
        "content-type": "application/json",
        "user-agent": this.skodaUserAgent,
        "accept-language": "de-de",
      },
      data: {
        token: this.config.rtoken,
      },
    })
      .then((res) => {
        this.log.debug("Token Refresh successful");
        this.config.atoken = res.data.accessToken;
        this.config.rtoken = res.data.refreshToken;
        this.log.debug("Start new mqtt connection");
        // MQTT disabled: Skoda broker returns "Not authorized" since 2026-05-06 (server-side issue)
        // this.connectMqtt();
      })
      .catch((error) => {
        if (this.skodaClassicRefused) return;
        this.log.error("Failed refresh token. Relogin in 10min");
        this.reloginTimeout = this.setTimeout(() => {
          if (this.skodaClassicRefused) return;
          this.login().then(() => this._setSourceConnected("classic", true)).catch(() => this._handleLoginFailure());
        }, 10 * 60 * 1000);
        this.log.error(error);
      });
  }
  async refreshSeatCupraToken() {
    this.log.debug("Token Refresh started");
    axios({
      method: "post",
      maxBodyLength: Infinity,
      url: "https://ola.prod.code.seat.cloud.vwgroup.com/authorization/api/v1/token",
      headers: {
        Accept: "*/*",
        "Content-Type": "application/x-www-form-urlencoded; charset=utf-8",
        Connection: "keep-alive",
        "User-Agent": "OLACupra/2.16.0 (Android 14; Pixel 8; Google) Mobile",
        "Accept-Language": "de-DE,de;q=0.9",
      },
      data: {
        client_id: this.clientId,
        grant_type: "refresh_token",
        refresh_token: this.config.rtoken,
      },
    })
      .then((response) => {
        this.log.debug("Token Refresh successful");
        this.config.atoken = response.data.access_token;
        this.config.rtoken = response.data.refresh_token;
      })
      .catch((error) => {
        this.log.error("Failed refresh token. Relogin");
        this.log.error(error);
        error.response && this.log.error(error.response.status.toString());
        error.response && this.log.error(JSON.stringify(error.response.data));
        setTimeout(() => {
          this.log.error("restart adapter in 10min");
          this.restart();
        }, 10 * 60 * 1000);
      });
  }
  getVehicleData(vin) {
    return new Promise((resolve, reject) => {
      if (this.config.type === "go") {
        resolve();
        return;
      }
      let accept =
        "application/vnd.vwg.mbb.vehicleDataDetail_v2_1_0+json, application/vnd.vwg.mbb.genericError_v1_0_2+json";
      let url = this.replaceVarInUrl(
        "$homeregion/fs-car/vehicleMgmt/vehicledata/v2/$type/$country/vehicles/$vin/",
        vin,
      );
      if (
        this.config.type !== "vw" &&
        this.config.type !== "vwv2" &&
        this.config.type !== "audi" &&
        this.config.type !== "id" &&
        this.config.type !== "seat" &&
        this.config.type !== "skoda"
      ) {
        url = this.replaceVarInUrl(
          "https://msg.volkswagen.de/fs-car/promoter/portfolio/v1/$type/$country/vehicle/$vin/carportdata",
          vin,
        );
        accept = "application/json";
      }
      const atoken = this.config.vwatoken;

      request.get(
        {
          url: url,
          headers: {
            "User-Agent": this.userAgent,
            "X-App-Version": this.xappversion,
            "X-App-Name": this.xappname,
            "X-Market": "de_DE",
            Authorization: "Bearer " + atoken,
            "If-None-Match": this.etags[url] || "",
            Accept: accept,
          },
          followAllRedirects: true,
          gzip: true,
          json: true,
        },
        (err, resp, body) => {
          if (err || (resp && resp.statusCode >= 400)) {
            if (resp && resp.statusCode === 429) {
              this.log.error(
                "Too many requests. Please turn on your car to send new requests. Maybe force update/update erzwingen is too often.",
              );
            }
            err && this.log.error(err);
            resp && this.log.error(resp.statusCode.toString());
            body && this.log.error(JSON.stringify(body));
            reject();
            return;
          }
          try {
            this.log.debug(JSON.stringify(body));
            let result = body.vehicleData;
            if (!result) {
              result = body.vehicleDataDetail;
            }
            if (resp) {
              this.etags[url] = resp.headers.etag;
              if (resp.statusCode === 304) {
                this.log.debug("304 No values updated");
                resolve();
                return;
              }
            }
            if (result && result.carportData && result.carportData.modelName) {
              this.updateName(vin, result.carportData.modelName);
            }

            this.extractKeys(this, vin + ".general", result);

            resolve();
          } catch (err) {
            this.log.error(err);
            reject();
          }
        },
      );
    });
  }

  getVehicleRights(vin) {
    return new Promise((resolve, reject) => {
      if (this.config.type === "go" || !this.config.rights) {
        resolve();
        return;
      }
      let url = "https://mal-1a.prd.ece.vwg-connect.com/api/rolesrights/operationlist/v3/vehicles/" + vin;
      if (this.config.type === "vw" || this.config.type === "vwv2") {
        url += "/users/" + this.config.identifier;
      }
      request.get(
        {
          url: url,
          qs: {
            scope: "All",
          },
          headers: {
            "User-Agent": this.userAgent,
            "X-App-Version": this.xappversion,
            "X-App-Name": this.xappname,
            Authorization: "Bearer " + this.config.vwatoken,
            Accept:
              "application/json, application/vnd.vwg.mbb.operationList_v3_0_2+xml, application/vnd.vwg.mbb.genericError_v1_0_2+xml",
          },
          followAllRedirects: true,
          gzip: true,
          json: true,
        },
        (err, resp, body) => {
          if (err || (resp && resp.statusCode >= 400)) {
            if (resp && resp.statusCode === 429) {
              this.log.error(
                "Too many requests. Please turn on your car to send new requests. Maybe force update/update erzwingen is too often.",
              );
            }
            err && this.log.error(err);
            resp && this.log.error(resp.statusCode.toString());
            reject();
            return;
          }
          try {
            const adapter = this;
            traverse(body.operationList).forEach(function (value) {
              if (this.path.length > 0 && this.isLeaf) {
                const modPath = this.path;
                this.path.forEach((pathElement, pathIndex) => {
                  if (!isNaN(parseInt(pathElement))) {
                    let stringPathIndex = parseInt(pathElement) + 1 + "";
                    while (stringPathIndex.length < 2) stringPathIndex = "0" + stringPathIndex;
                    const key = this.path[pathIndex - 1] + stringPathIndex;
                    const parentIndex = modPath.indexOf(pathElement) - 1;
                    modPath[parentIndex] = key;
                    modPath.splice(parentIndex + 1, 1);
                  }
                });
                if (modPath[modPath.length - 1] !== "$") {
                  adapter
                    .setObjectNotExistsAsync(vin + ".rights." + modPath.join("."), {
                      type: "state",
                      common: {
                        name: this.key,
                        role: "indicator",
                        type: "mixed",
                        write: false,
                        read: true,
                      },
                      native: {},
                    })
                    .then(() => {
                      if (typeof value === "object") {
                        value = JSON.stringify(value);
                      }
                      adapter.setState(vin + ".rights." + modPath.join("."), value || this.node, true);
                    })
                    .catch((error) => {
                      adapter.log.error(error);
                    });
                }
              }
            });

            resolve();
          } catch (err) {
            this.log.error(err);
            reject();
          }
        },
      );
    });
  }

  requestStatusUpdate(vin) {
    return new Promise((resolve, reject) => {
      try {
        let method = "POST";
        let url = this.replaceVarInUrl("$homeregion/fs-car/bs/vsr/v1/$type/$country/vehicles/$vin/requests", vin);

        let accept = "application/json";
        // if (this.config.type === "audi") {
        //     url = this.replaceVarInUrl("https://mal-3a.prd.eu.dp.vwg-connect.com/api/bs/vsr/v1/vehicles/$vin/requests", vin);
        // }
        if (this.config.type === "vw") {
          accept =
            "application/vnd.vwg.mbb.VehicleStatusReport_v1_0_0+json, application/vnd.vwg.mbb.climater_v1_0_0+json, application/vnd.vwg.mbb.carfinderservice_v1_0_0+json, application/vnd.volkswagenag.com-error-v1+json, application/vnd.vwg.mbb.genericError_v1_0_2+json";
        }
        if (this.config.type === "vwv2") {
          method = "GET";
          url = this.replaceVarInUrl("$homeregion/fs-car/vehicleMgmt/vehicledata/v2/$type/$country/vehicles/$vin", vin);
          accept =
            " application/vnd.vwg.mbb.vehicleDataDetail_v2_1_0+json, application/vnd.vwg.mbb.genericError_v1_0_2+json";
        }
        this.log.debug("Request update " + url);
        request(
          {
            method: method,
            url: url,
            headers: {
              "User-Agent": this.userAgent,
              "X-App-Version": this.xappversion,
              "X-App-Name": this.xappname,
              Authorization: "Bearer " + this.config.vwatoken,
              "Accept-charset": "UTF-8",
              Accept: accept,
            },
            followAllRedirects: true,
            gzip: true,
            json: true,
          },
          (err, resp, body) => {
            if (err || (resp && resp.statusCode >= 400)) {
              this.log.error(vin);
              if (resp && resp.statusCode === 429) {
                this.log.error(
                  "Too many requests. Please turn on your car to send new requests. Maybe force update/update erzwingen is too often.",
                );
              }
              err && this.log.error(err);
              resp && this.log.error(resp.statusCode.toString());
              body && this.log.error(JSON.stringify(body));
              reject();
              return;
            }
            try {
              this.log.debug(JSON.stringify(body));
              resolve();
            } catch (err) {
              this.log.error("Request update failed: " + url);
              this.log.error(vin);
              this.log.error(err);
              reject();
            }
          },
        );
      } catch (err) {
        this.log.error(err);
        reject();
      }
    });
  }

  getVehicleStatus(vin, url, path, element, element2, element3, element4, tripType) {
    return new Promise((resolve, reject) => {
      url = this.replaceVarInUrl(url, vin, tripType);
      if (path === "tripdata") {
        if (this.tripsActive == false) {
          resolve();
          return;
        }
      }
      let accept = "application/json";
      if (this.config.type === "vw" || this.config.type === "vwv2") {
        accept =
          "application/vnd.vwg.mbb.VehicleStatusReport_v1_0_0+json, application/vnd.vwg.mbb.climater_v1_0_0+json, application/vnd.vwg.mbb.carfinderservice_v1_0_0+json, application/vnd.volkswagenag.com-error-v1+json, application/vnd.vwg.mbb.genericError_v1_0_2+json, */*";
        if (this.homeRegion[vin] === "https://msg.volkswagen.de") {
          accept += ", application/json";
        }
      }
      request.get(
        {
          url: url,
          headers: {
            "User-Agent": this.userAgent,
            "X-App-Version": this.xappversion,
            "X-App-Name": this.xappname,
            "If-None-Match": this.etags[url] || "",
            Authorization: "Bearer " + this.config.vwatoken,
            "Accept-charset": "UTF-8",
            Accept: accept,
          },
          followAllRedirects: true,
          gzip: true,
          json: true,
        },
        (err, resp, body) => {
          if (err || (resp && resp.statusCode >= 400)) {
            if (
              (resp && resp.statusCode === 403) ||
              (resp && resp.statusCode === 502) ||
              (resp && resp.statusCode === 406) ||
              (resp && resp.statusCode === 500)
            ) {
              body && this.log.debug(JSON.stringify(body));
              resolve();
              return;
            } else if (resp && resp.statusCode === 401) {
              this.log.error(vin);
              err && this.log.error(err);
              resp && this.log.error(resp.statusCode.toString());
              body && this.log.error(JSON.stringify(body));
              this.log.error("Refresh Token in 10min");
              if (!this.refreshTokenTimeout) {
                this.refreshTokenTimeout = setTimeout(() => {
                  this.refreshTokenTimeout = null;
                  this.refreshToken(true).catch(() => {
                    this.log.error("Refresh Token was not successful");
                  });
                }, 10 * 60 * 1000);
              }
              reject();
              return;
            } else {
              if (resp && resp.statusCode === 429) {
                this.log.error(
                  "Too many requests. Please turn on your car to send new requests. Maybe force update/update erzwingen is too often.",
                );
              }
              err && this.log.error(err);
              resp && this.log.error(resp.statusCode.toString());
              body && this.log.error(JSON.stringify(body));
              reject();
              return;
            }
          }
          try {
            this.log.debug(JSON.stringify(body));
            if (resp) {
              this.etags[url] = resp.headers.etag;
              if (resp.statusCode === 304) {
                this.log.debug("304 No values updated");
                resolve();
                return;
              }
            }
            if (path === "position") {
              if (body && body.storedPositionResponse && body.storedPositionResponse.parkingTimeUTC) {
                body.storedPositionResponse.position.parkingTimeUTC = body.storedPositionResponse.parkingTimeUTC;
              }
              this.setIsCarMoving(vin, resp.statusCode === 204);
            }

            if (body === undefined || body === "" || body.error) {
              if (body && body.error && body.error.description.indexOf("Token expired") !== -1) {
                this.log.error("Error response try to refresh token " + path);
                this.log.error(JSON.stringify(body));
                this.log.error("Refresh Token in 10min");
                if (!this.refreshTokenTimeout) {
                  this.refreshTokenTimeout = setTimeout(() => {
                    this.refreshTokenTimeout = null;
                    this.refreshToken(true).catch(() => {
                      this.log.error("Refresh Token was not successful");
                    });
                  }, 10 * 60 * 1000);
                }
              } else {
                this.log.debug("Not able to get " + path);
              }
              this.log.debug(JSON.stringify(body));
              reject();
              return;
            }

            const adapter = this;

            let result = body;
            if (result === "") {
              resolve();
              return;
            }
            if (result) {
              if (element && result[element]) {
                result = result[element];
              }
              if (element2 && result[element2]) {
                result = result[element2];
              }
              if (element3 && result[element3]) {
                result = result[element3];
              }
              if (element4 && result[element4]) {
                result = result[element4];
              }
              const isStatusData = path === "status";
              const isTripData = path === "tripdata";

              if (isTripData) {
                if (this.tripsActive == false) {
                  resolve();
                  return;
                }
                // result.tripData = result.tripData.reverse();
                result.tripData.sort((a, b) => {
                  return new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime();
                });
                if (this.config.numberOfTrips > 0)
                  result.tripData = result.tripData.slice(0, this.config.numberOfTrips);
                this.extendObjectAsync(vin + ".tripdata" + tripType + ".rawJson", {
                  type: "state",
                  common: {
                    name: "Raw Json",
                    role: "indicator",
                    type: "mixed",
                    write: false,
                    read: true,
                  },
                  native: {},
                })
                  .then(() => {
                    this.setState(vin + ".tripdata" + tripType + ".rawJson", JSON.stringify(result.tripData), true);
                  })
                  .catch((error) => {
                    this.log.error(error);
                  });

                this.extendObjectAsync(vin + ".tripdata" + tripType + ".lastTrip", {
                  type: "state",
                  common: {
                    name: "indexOfOldestTrip",
                    role: "indicator",
                    type: "mixed",
                    write: false,
                    read: true,
                  },
                  native: {},
                })
                  .then(() => {
                    this.setState(vin + ".tripdata" + tripType + ".lastTrip", result.tripData.length, true);
                  })
                  .catch((error) => {
                    this.log.error(error);
                  });

                this.extractKeys(this, vin + ".tripdata" + tripType, result, null, true);

                resolve();
                return;
              }

              let statusKeys = null;
              if (isStatusData) {
                statusKeys = this.getStatusKeys(result);
              }
              const tripKeys = null;

              traverse(result).forEach(function (value) {
                const modPath = this.path.slice();
                let dataId = null;
                let dataIndex = -1;
                let fieldId = null;
                let fieldUnit = null;
                let isNumberNode = false;
                let skipNode = false;
                this.path.forEach((pathElement, pathIndex) => {
                  if (isNaN(parseInt(pathElement))) {
                    isNumberNode = false;
                  } else {
                    isNumberNode = true;
                    let key;
                    if (isStatusData && this.path[pathIndex - 1] === "data") {
                      dataIndex = parseInt(pathElement);
                      dataId = statusKeys[dataIndex].dataId;
                      key = "_" + dataId;
                    } else if (isStatusData && this.path[pathIndex - 1] === "field") {
                      if (dataIndex >= 0) {
                        fieldId = statusKeys[dataIndex].fieldIds[parseInt(pathElement)].id;
                        key = "_" + fieldId;
                        if (this.key == "value" && statusKeys[dataIndex].fieldIds[parseInt(pathElement)].unit) {
                          fieldUnit = statusKeys[dataIndex].fieldIds[parseInt(pathElement)].unit;
                        }
                      } else {
                        adapter.log.error("no data entry found for field (path = " + this.path.join("."));
                        key = parseInt(pathElement) + 1 + "";
                      }
                    } else if (isTripData && this.path[pathIndex - 1]) {
                      const tripKey = tripKeys[parseInt(pathElement)];
                      if (tripKey === null) {
                        skipNode = true;
                      } else {
                        key = "_" + tripKeys[parseInt(pathElement)];
                      }
                    } else {
                      key = parseInt(pathElement) + 1 + "";
                      while (key.length < 2) key = "0" + key;
                    }
                    if (!skipNode) {
                      const parentIndex = modPath.indexOf(pathElement) - 1;
                      modPath[parentIndex] = this.path[pathIndex - 1] + key;
                      modPath.splice(parentIndex + 1, 1);
                    }
                  }
                });
                if (!skipNode) {
                  const newPath = vin + "." + path + "." + modPath.join(".");
                  if (this.path.length > 0 && this.isLeaf) {
                    value = value || this.node;
                    if (!isNaN(Number(value)) && Number(value) === parseFloat(value)) {
                      value = Number(value);
                    }
                    let name = this.key;
                    if (typeof this.key === "number") {
                      name = this.key.toString();
                    }
                    adapter
                      .setObjectNotExistsAsync(newPath, {
                        type: "state",
                        common: {
                          name: name,
                          role: "indicator",
                          type: typeof value,
                          unit: fieldUnit,
                          write: false,
                          read: true,
                        },
                        native: {},
                      })
                      .then(() => {
                        if (typeof value === "object") {
                          value = JSON.stringify(value);
                        }
                        adapter.setState(newPath, value, true);
                      })
                      .catch((error) => {
                        adapter.log.error(error);
                      });
                    //if (isStatusData && newPath.endsWith(".outdoorTemperature.content")) {
                    //	setOutsideTemperature(vin, value);
                    //}
                    if (isStatusData && this.key == "value") {
                      // Audi and Skoda have different (shorter) dataId
                      if ((dataId == "0x030104FFFF" || dataId == "0x0301FFFFFF") && fieldId == "0x0301040001") {
                        adapter.setIsCarLocked(vin, value == 2);
                      }
                      if ((dataId == "0x030102FFFF" || dataId == "0x0301FFFFFF") && fieldId == "0x0301020001") {
                        adapter.setOutsideTemperature(vin, value);
                      }
                      adapter.updateUnit(newPath, fieldUnit);
                    }
                  } else if (isStatusData && isNumberNode) {
                    let text = null;
                    if (this.node.textId) {
                      text = this.node.textId;
                    }
                    adapter.setObjectNotExists(newPath, {
                      type: "channel",
                      common: {
                        name: text,
                        role: "indicator",
                        type: "mixed",
                        write: false,
                        read: true,
                      },
                      native: {},
                    });
                    adapter.updateName(newPath, text);
                  } else if (isTripData && isNumberNode) {
                    let text = null;
                    if (this.node.timestamp) {
                      text = this.node.timestamp;
                    }
                    adapter.setObjectNotExists(newPath, {
                      type: "channel",
                      common: {
                        name: text,
                        role: "indicator",
                        type: "mixed",
                        write: false,
                        read: true,
                      },
                      native: {},
                    });
                    adapter.updateName(newPath, text);
                  }
                }
              });
              resolve();
            } else {
              this.log.error("Cannot find vehicle data " + path);
              this.log.error(JSON.stringify(body));
              reject();
            }
          } catch (err) {
            this.log.error(err);
            this.log.error(err.stack);
            reject();
          }
        },
      );
    });
  }
  async setOtherStatesInChannelNull(channel, ts) {
    const states = await this.getStatesAsync(channel + ".*");
    const allIds = Object.keys(states);
    for (const keyName of allIds) {
      if (states[keyName] && states[keyName].ts < ts) {
        await this.setStateAsync(keyName, null, true);
      }
    }
  }

  async setIsCarMoving(vin, isMoving, statusFolder) {
    if (!statusFolder) {
      statusFolder = "";
    }
    this.log.debug("Set is car moving to " + isMoving);
    await this.extendObjectAsync(vin + statusFolder + ".position.isMoving", {
      type: "state",
      common: {
        name: "is car moving",
        role: "indicator",
        type: "boolean",
        write: false,
        read: true,
      },
      native: {},
    });
    await this.setStateAsync(vin + statusFolder + ".position.isMoving", isMoving, true);
  }

  async setIsCarLocked(vin, value) {
    await this.extendObjectAsync(vin + ".status.isCarLocked", {
      type: "state",
      common: {
        name: "is car locked",
        role: "indicator",
        type: "boolean",
        write: false,
        read: true,
      },
      native: {},
    });
    this.setState(vin + ".status.isCarLocked", value, true);
  }

  async setOutsideTemperature(vin, value) {
    await this.extendObjectAsync(vin + ".status.outsideTemperature", {
      type: "state",
      common: {
        name: "outside temperature",
        role: "value.temperature",
        type: "number",
        unit: "°C",
        write: false,
        read: true,
      },
      native: {},
    });
    this.setState(vin + ".status.outsideTemperature", Math.round(value - 2731.5) / 10.0, true);
  }

  getStatusKeys(statusJson) {
    const adapter = this;
    let result = null;
    if (statusJson && statusJson.data) {
      if (Array.isArray(statusJson.data)) {
        result = new Array(statusJson.data.length);
        statusJson.data.forEach(function (dataValue, dataIndex) {
          if (dataValue && dataValue.id) {
            if (dataValue.field && Array.isArray(dataValue.field)) {
              const newList = new Array(dataValue.field.length);
              dataValue.field.forEach(function (fieldValue, fieldIndex) {
                if (fieldValue && fieldValue.id) {
                  newList[fieldIndex] = { id: fieldValue.id, unit: fieldValue.unit };
                } else {
                  adapter.log.warn("status[" + dataIndex + "," + fieldIndex + "] has no id");
                  adapter.log.debug(JSON.stringify(fieldValue));
                }
              });
              result[dataIndex] = { dataId: dataValue.id, fieldIds: newList };
            } else {
              adapter.log.warn("status[" + dataIndex + "] has no fields/is not an array");
              adapter.log.debug(JSON.stringify(dataValue));
            }
          } else {
            adapter.log.warn("status[" + dataIndex + "] has no id");
            adapter.log.debug(JSON.stringify(dataValue));
          }
        });
      } else {
        adapter.log.warn("status is not an array");
        adapter.log.debug(JSON.stringify(statusJson.data));
      }
    } else {
      adapter.log.warn("status data without status field");
      adapter.log.debug(JSON.stringify(statusJson));
    }
    adapter.log.debug(JSON.stringify(result));
    return result;
  }

  updateUnit(pathString, unit) {
    const adapter = this;
    this.getObject(pathString, function (err, obj) {
      if (err) adapter.log.error('Error "' + err + '" reading object ' + pathString + " for unit");
      else {
        // @ts-ignore
        if (obj && obj.common && obj.common.unit !== unit) {
          adapter.extendObject(pathString, {
            type: "state",
            common: {
              unit: unit,
            },
          });
        }
      }
    });
  }

  updateName(pathString, name) {
    const adapter = this;
    this.getObject(pathString, function (err, obj) {
      if (err) adapter.log.error('Error "' + err + '" reading object ' + pathString + " for name");
      else {
        if (obj && obj.common && obj.common.name !== name) {
          adapter.extendObject(pathString, {
            type: "channel",
            common: {
              name: name,
            },
          });
        }
      }
    });
  }

  setVehicleStatus(vin, url, body, contentType, secToken) {
    return new Promise((resolve, reject) => {
      url = this.replaceVarInUrl(url, vin);
      this.log.debug(JSON.stringify(body));
      this.log.debug(contentType);
      const headers = {
        "User-Agent": this.userAgent,
        "X-App-Version": this.xappversion,
        "X-App-Name": this.xappname,
        Authorization: "Bearer " + this.config.vwatoken,
        "Accept-charset": "UTF-8",
        "Content-Type": contentType,
        Accept:
          "application/json, application/vnd.vwg.mbb.ChargerAction_v1_0_0+xml,application/vnd.volkswagenag.com-error-v1+xml,application/vnd.vwg.mbb.genericError_v1_0_2+xml, application/vnd.vwg.mbb.RemoteStandheizung_v2_0_0+xml, application/vnd.vwg.mbb.genericError_v1_0_2+xml,application/vnd.vwg.mbb.RemoteLockUnlock_v1_0_0+xml,*/*",
      };

      if (secToken) {
        headers["x-mbbSecToken"] = secToken;
        headers["X-SecurityToken"] = secToken;
      }

      request.post(
        {
          url: url,
          headers: headers,
          body: body,
          followAllRedirects: true,
          gzip: true,
        },
        (err, resp, body) => {
          if (err || (resp && resp.statusCode >= 400)) {
            err && this.log.error(err);
            resp && this.log.error(resp.statusCode.toString());
            body && this.log.error(body);
            reject();
            return;
          }
          try {
            this.log.debug(JSON.stringify(body));
            if (body.indexOf("<error>") !== -1) {
              this.log.error("Error response try to refresh token " + url);
              this.log.error(JSON.stringify(body));
              this.refreshToken(true).catch(() => {
                this.log.error("Refresh Token was not successful");
              });
              reject();
              return;
            }
            resolve();
            this.log.info(body);
          } catch (err) {
            this.log.error(err);
            this.log.error(err.stack);
            reject();
          }
        },
      );
    });
  }
  setVehicleStatusv2(vin, url, body, contentType, secToken) {
    return new Promise((resolve, reject) => {
      url = this.replaceVarInUrl(url, vin);
      this.log.debug(JSON.stringify(body));
      this.log.debug(contentType);
      const headers = {
        "User-Agent": this.userAgent,
        "X-App-Version": this.xappversion,
        "X-App-Name": this.xappname,
        Authorization: "Bearer " + this.config.vwatoken,
        "Accept-charset": "UTF-8",
        "Content-Type": contentType,
        Accept:
          "application/json, application/vnd.vwg.mbb.ChargerAction_v1_0_0+xml,application/vnd.volkswagenag.com-error-v1+xml,application/vnd.vwg.mbb.genericError_v1_0_2+xml, application/vnd.vwg.mbb.RemoteStandheizung_v2_0_0+xml, application/vnd.vwg.mbb.genericError_v1_0_2+xml,application/vnd.vwg.mbb.RemoteLockUnlock_v1_0_0+xml,*/*",
      };
      if (secToken) {
        headers["x-mbbSecToken"] = secToken;
      }

      request.post(
        {
          url: url,
          headers: headers,
          body: body,
          followAllRedirects: true,
          gzip: true,
        },
        (err, resp, body) => {
          if (err || (resp && resp.statusCode >= 400)) {
            err && this.log.error(err);
            resp && this.log.error(resp.statusCode.toString());
            reject();
            return;
          }
          try {
            this.log.debug(JSON.stringify(body));
            if (body.indexOf("<error>") !== -1) {
              this.log.error("Error response try to refresh token " + url);
              this.log.error(JSON.stringify(body));
              this.refreshToken(true).catch(() => {
                this.log.error("Refresh Token was not successful");
              });
              reject();
              return;
            }
            this.log.info(body);
          } catch (err) {
            this.log.error(err);
            this.log.error(err.stack);
            reject();
          }
        },
      );
    });
  }
  requestSecToken(vin, service) {
    return new Promise((resolve, reject) => {
      let url =
        "https://mal-1a.prd.ece.vwg-connect.com/api/rolesrights/authorization/v2/vehicles/" +
        vin +
        "/services/" +
        service +
        "/security-pin-auth-requested";
      if (this.homeRegionSetter[vin]) {
        url = url.replace("https://mal-1a.prd.ece.vwg-connect.com", this.homeRegionSetter[vin]);
      }
      this.log.debug(url);
      request.get(
        {
          url: url,
          headers: {
            "user-agent": this.userAgent,
            "X-App-version": this.xappversion,
            "X-App-name": this.xappname,
            authorization: "Bearer " + this.config.vwatoken,
            accept: "application/json",
          },
          followAllRedirects: true,
          json: true,
          gzip: true,
        },
        async (err, resp, body) => {
          if (err || (resp && resp.statusCode >= 400)) {
            err && this.log.error(err);
            resp && this.log.error(resp.statusCode.toString());
            body && this.log.error(JSON.stringify(body));
            reject();
            return;
          }
          try {
            if (body.error) {
              this.log.error(JSON.stringify(body.error));
              reject();
            }
            this.log.debug(JSON.stringify(body));
            if (body.securityPinAuthInfo) {
              const secToken = body.securityPinAuthInfo.securityToken;
              const challenge = body.securityPinAuthInfo.securityPinTransmission.challenge;
              const securPin = await this.generateSecurPin(challenge);
              const rBody = {
                securityPinAuthentication: {
                  securityPin: {
                    challenge: challenge,
                    securityPinHash: securPin,
                  },
                  securityToken: secToken,
                },
              };
              let url =
                "https://mal-1a.prd.ece.vwg-connect.com/api/rolesrights/authorization/v2/security-pin-auth-completed";
              if (this.homeRegionSetter[vin]) {
                url = url.replace("https://mal-1a.prd.ece.vwg-connect.com", this.homeRegionSetter[vin]);
              }
              request.post(
                {
                  url: url,
                  headers: {
                    "user-agent": this.userAgent,
                    "Content-Type": "application/json",
                    "X-App-version": this.xappversion,
                    "X-App-name": this.xappname,
                    authorization: "Bearer " + this.config.vwatoken,
                    Accept: "application/json",
                  },
                  body: rBody,
                  gzip: true,
                  json: true,
                  followAllRedirects: true,
                },
                (err, resp, body) => {
                  if (err || (resp && resp.statusCode >= 400)) {
                    this.log.error("Failing to get sec token.");
                    err && this.log.error(err);
                    body && this.log.error(JSON.stringify(body));
                    resp && this.log.error(resp.statusCode.toString());
                    reject();
                    return;
                  }
                  try {
                    this.log.debug(JSON.stringify(body));
                    if (body.securityToken) {
                      resolve(body.securityToken);
                    } else {
                      this.log.error("No Security token found");
                      this.log.error(JSON.stringify(body));
                      reject();
                    }
                  } catch (err) {
                    this.log.error(err);
                    reject();
                  }
                },
              );
            } else {
              this.log.error("No Security information found");
              this.log.error(JSON.stringify(body));
              reject();
            }
          } catch (err) {
            this.log.error(err);
            reject();
          }
        },
      );
    });
  }
  generateSecurPin(challenge) {
    return new Promise((resolve, reject) => {
      if (!this.config.pin) {
        this.log.error("Please Enter your S-Pin in the Instance Options");
        reject();
        return;
      }
      const pin = this.toByteArray(this.config.pin);

      const byteChallenge = this.toByteArray(challenge);
      const webcrypto = new Crypto();
      const concat = new Int8Array(pin.concat(byteChallenge));
      webcrypto.subtle
        .digest("SHA-512", concat)
        .then((digest) => {
          const utf8Array = new Int8Array(digest);
          resolve(this.toHexString(utf8Array));
        })
        .catch((error) => {
          this.log.error(error);
        });
    });
  }
  getCodeChallenge() {
    const chars = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let result = "";
    for (let i = 64; i > 0; --i) result += chars[Math.floor(Math.random() * chars.length)];
    result = Buffer.from(result).toString("base64");
    result = result.replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
    let hash = crypto.createHash("sha256").update(result).digest("base64");
    hash = hash.replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");

    return [result, hash];
  }
  getCodeChallengev2() {
    const chars = "0123456789abcdef";
    let result = "";
    for (let i = 64; i > 0; --i) result += chars[Math.floor(Math.random() * chars.length)];
    let hash = crypto.createHash("sha256").update(result).digest("base64");
    hash = hash.replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");

    return [result, hash];
  }
  getNonce() {
    const timestamp = Date.now();
    let hash = crypto.createHash("sha256").update(timestamp.toString()).digest("base64");
    hash = hash.slice(0, hash.length - 1);
    return hash;
  }
  toHexString(byteArray) {
    return Array.prototype.map
      .call(byteArray, function (byte) {
        return ("0" + (byte & 0xff).toString(16).toUpperCase()).slice(-2);
      })
      .join("");
  }

  toByteArray(hexString) {
    const result = [];
    for (let i = 0; i < hexString.length; i += 2) {
      result.push(parseInt(hexString.substr(i, 2), 16));
    }
    return result;
  }
  stringIsAValidUrl(s) {
    try {
      new URL(s);
      return true;
    } catch (err) {
      this.log.debug(err);
      return false;
    }
  }
  randomString(length) {
    let result = "";
    const characters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    const charactersLength = characters.length;
    for (let i = 0; i < length; i++) {
      result += characters.charAt(Math.floor(Math.random() * charactersLength));
    }
    return result;
  }
  toCammelCase(string) {
    return string.replace(/-([a-z])/g, function (g) {
      return g[1].toUpperCase();
    });
  }
  extractHidden(body) {
    const returnObject = {};
    if (!body) return returnObject;
    let matches;
    if (body.matchAll) {
      matches = body.matchAll(/<input (?=[^>]* name=["']([^'"]*)|)(?=[^>]* value=["']([^'"]*)|)/g);
    } else {
      this.log.warn(
        "The adapter needs in the future NodeJS v12. https://forum.iobroker.net/topic/22867/how-to-node-js-f%C3%BCr-iobroker-richtig-updaten",
      );
      matches = this.matchAll(/<input (?=[^>]* name=["']([^'"]*)|)(?=[^>]* value=["']([^'"]*)|)/g, body);
    }
    for (const match of matches) {
      returnObject[match[1]] = match[2];
    }
    return returnObject;
  }
  extractStateToken(body) {
    if (!body) return null;
    const stateMatch = body.match(/<input[^>]*name=["']state["'][^>]*value=["']([^"']*)["']/i);
    if (stateMatch && stateMatch[1]) {
      return stateMatch[1];
    }
    return null;
  }
  async followRedirectsManually(redirectUrl, depth, code_verifier, reject, resolve) {
    // Follow redirects manually until we hit weconnect:// (like Python does)
    const maxDepth = 10;

    if (depth >= maxDepth) {
      this.log.error("Too many redirects (max " + maxDepth + ")");
      reject();
      return;
    }

    // Check if we've reached weconnect:// URL
    if (redirectUrl.startsWith("weconnect://")) {
      this.log.debug("Reached weconnect:// URL: " + redirectUrl.substring(0, 100) + "...");
      const code = this.extractCodeFromUrl(redirectUrl);
      if (code) {
        this.log.debug("Successfully extracted authorization code (JWT token)");
        this.exchangeCodeForTokens(code, code_verifier, reject, resolve);
        return;
      } else {
        this.log.error("Could not extract code from weconnect:// URL");
        reject();
        return;
      }
    }

    // Continue following redirects
    this.log.debug("Redirect " + (depth + 1) + ": " + redirectUrl.substring(0, 100) + "...");

    try {
      // Get cookies from request jar
      const cookies = this.jar.getCookies(redirectUrl);
      const cookieHeader = cookies.map((c) => c.cookieString()).join("; ");

      const response = await axios({
        method: "get",
        url: redirectUrl,
        headers: {
          "User-Agent": this.userAgent,
          "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
          "Accept-Language": "en-US,en;q=0.9",
          ...(cookieHeader ? { Cookie: cookieHeader } : {}),
        },
        maxRedirects: 0, // Don't follow redirects automatically
        validateStatus: (status) => status >= 200 && status < 400, // Accept redirects as valid
      });

      // Store any new cookies back into the jar
      if (response.headers["set-cookie"]) {
        response.headers["set-cookie"].forEach((cookie) => {
          this.jar.setCookie(cookie, redirectUrl);
        });
      }

      // Check for redirect response (302, 301, etc.)
      if (response.status >= 300 && response.status < 400) {
        const nextUrl = response.headers.location;

        if (!nextUrl) {
          this.log.error("Redirect response but no location header");
          reject();
          return;
        }

        // Check if this is a weconnect:// URL
        if (nextUrl.startsWith("weconnect://")) {
          this.log.debug("Found weconnect:// redirect: " + nextUrl.substring(0, 100) + "...");
          const code = this.extractCodeFromUrl(nextUrl);
          if (code) {
            this.log.debug("Successfully extracted authorization code (JWT token)");
            this.exchangeCodeForTokens(code, code_verifier, reject, resolve);
            return;
          }
        }

        // Check for error redirects
        if (nextUrl.includes("/error")) {
          this.log.error("Authentication error redirect: " + nextUrl);
          if (nextUrl.includes("error=access_denied")) {
            this.log.warn("========================================");
            this.log.warn("WICHTIG: Bitte loggen Sie sich einmal in der VW Connect App ein und akzeptieren Sie die neuen Nutzungsbedingungen.");
            this.log.warn("IMPORTANT: Please log in to the VW Connect App once and accept the new terms and conditions.");
            this.log.warn("========================================");
          }
          reject();
          return;
        }

        // Make relative URLs absolute
        let absoluteUrl = nextUrl;
        if (nextUrl.startsWith("/")) {
          const urlObj = new URL(redirectUrl);
          absoluteUrl = urlObj.protocol + "//" + urlObj.host + nextUrl;
        } else if (!nextUrl.startsWith("http") && !nextUrl.startsWith("weconnect://")) {
          absoluteUrl = redirectUrl + "/" + nextUrl;
        }

        // Continue following
        await this.followRedirectsManually(absoluteUrl, depth + 1, code_verifier, reject, resolve);
      } else if (response.status === 200) {
        // Check if we ended up at a consent/terms page
        if (response.data && (response.data.includes("termsAndConditions") || response.data.includes("consent"))) {
          this.log.warn("========================================");
          this.log.warn("WICHTIG: Bitte loggen Sie sich einmal in der VW Connect App ein und akzeptieren Sie die neuen Nutzungsbedingungen oder öffne die Final url im Browser.");
          this.log.warn("IMPORTANT: Please log in to the VW Connect App once and accept the new terms and conditions. Or open the final url in the browser.");
          this.log.warn("Final URL: " + redirectUrl);
          this.log.warn("========================================");
          reject();
          return;
        }

        this.log.error("Got 200 OK but expected redirect or weconnect:// URL");
        this.log.debug("Response body preview: " + (response.data ? response.data.substring(0, 200) : "empty"));
        reject();
      }
    } catch (error) {
      this.log.error("Error during redirect following: " + error.message);
      reject();
    }
  }
  extractCodeFromUrl(url) {
    // Extract authorization code from weconnect:// URL
    // Can be in query string: weconnect://authenticated?code=eyJ...&state=abc123
    // Or in fragment: weconnect://authenticated#code=eyJ...&state=abc123
    try {
      this.log.debug("Extracting code from URL: " + url.substring(0, 150) + "...");

      const urlObj = new URL(url);

      // Try query string first
      let code = urlObj.searchParams.get("code");
      if (code) {
        this.log.debug("Extracted code from query string: " + code.substring(0, 50) + "...");
        return code;
      }

      // Try fragment (hash) - parse it like a query string
      if (urlObj.hash) {
        const fragment = urlObj.hash.substring(1); // Remove #
        const fragmentParams = new URLSearchParams(fragment);
        code = fragmentParams.get("code");
        if (code) {
          this.log.debug("Extracted code from fragment: " + code.substring(0, 50) + "...");
          return code;
        }

        // Also check for access_token in fragment (alternate OAuth flow)
        const accessToken = fragmentParams.get("access_token");
        if (accessToken) {
          this.log.debug("Found access_token in fragment instead of code");
          this.log.debug("This appears to be implicit flow, not authorization code flow");
          // Return null as we need 'code', not 'access_token'
        }
      }

      this.log.debug("No code parameter found in URL");
    } catch (error) {
      this.log.debug("Error parsing URL: " + error.message);
    }
    return null;
  }
  async exchangeCodeForTokens(code, code_verifier, reject, resolve) {
    this.log.debug("Exchanging authorization code for tokens (Python-style, no code_verifier)");

    // VW migrated OIDC endpoints from /login/v1/idk/* to /auth/v1/idk/oidc/*
    // Confirmed via Volkswagen 3.61.0 APK: ProductionEnvironment.smali
    const tokenEndpoint = "https://emea.bff.cariad.digital/auth/v1/idk/oidc/token";

    // Exchange code for tokens WITHOUT code_verifier (like Python does)
    const tokenBody = {
      client_id: this.clientId,
      grant_type: "authorization_code",
      code: code,
      redirect_uri: this.redirect,
      // NO code_verifier - Python doesn't use it!
    };

    try {
      // Get cookies from jar for this request
      const cookies = this.jar.getCookies(tokenEndpoint);
      const cookieHeader = cookies.map((c) => c.cookieString()).join("; ");

      const response = await axios({
        method: "post",
        url: tokenEndpoint,
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          "User-Agent": this.userAgent,
          "Accept": "application/json",
          "Accept-Language": "en-US,en;q=0.9",
          "x-platform": "android",
          "x-android-package-name": this.androidPackageName || "com.volkswagen.weconnect",
          "x-assertion": await this.getAssertion("vw"),
          ...(cookieHeader ? { Cookie: cookieHeader } : {}),
        },
        data: new URLSearchParams(tokenBody).toString(),
        maxRedirects: 0,
      });

      // Store any new cookies back into the jar
      if (response.headers["set-cookie"]) {
        response.headers["set-cookie"].forEach((cookie) => {
          this.jar.setCookie(cookie, tokenEndpoint);
        });
      }

      this.log.debug("Token exchange successful");
      const tokens = response.data;

      // Store tokens directly like Python does
      this.config.atoken = tokens.access_token;
      this.config.rtoken = tokens.refresh_token;

      this.log.debug("Tokens received and stored, continuing with VW-specific flow");

      // Continue with VW-specific token handling
      await this.getVWToken(tokens, tokens.id_token, reject, resolve);
    } catch (error) {
      this.log.error("Failed to exchange code for tokens at OpenID endpoint");
      if (error.response) {
        this.log.error("Status: " + error.response.status);
        this.log.error("Response: " + JSON.stringify(error.response.data));
      } else {
        this.log.error(error.message);
      }
      reject();
    }
  }
  matchAll(re, str) {
    let match;
    const matches = [];

    while ((match = re.exec(str))) {
      // add all matched groups
      matches.push(match);
    }

    return matches;
  }
  /**
   * Is called when adapter shuts down - callback has to be called under any circumstances!
   * @param {() => void} callback
   */
  // ========================================================================
  // VW EU Data Act portal flow (replaces the legacy WeConnect/BFF "id" flow)
  // ========================================================================

  /**
   * Top-level entry point for `config.type === "id"`.
   *
   * The legacy ID/Volkswagen App login (BFF, MBB) was retired in favour of
   * the EU-Data-Act-mandated portal at eu-data-act.drivesomethinggreater.com,
   * which exposes the vehicle's "continuous data" (15-minute datasets) via
   * its own OIDC client. This method drives login + vehicle discovery +
   * initial status fetch and arms the periodic refresh.
   */
  async runEuDataAct(brand) {
    this.log.info(`Trying EU Data Act portal (optional 15-min data source, brand=${brand})`);
    // Initialise all per-VIN state maps up-front so getEuDataActStatus
    // (and the helpers it calls) can rely on them without lazy guards.
    // Use || {} so a second runEuDataAct (reconnect / manual refresh)
    // preserves accumulated state — last-dataset filenames, backoff
    // timers and once-per-session no-content flags would otherwise reset
    // and cause redundant downloads + log noise.
    this.euDataActIdentifiers = this.euDataActIdentifiers || {};
    this.euDataActLastDataset = this.euDataActLastDataset || {};
    this.euDataActNoContentLogged = this.euDataActNoContentLogged || {};
    this.euDataActBackoffUntil = this.euDataActBackoffUntil || {};
    // Per-VIN gate: earliest epoch-ms the next listing is worth doing. Set
    // after a successful download from the dataset's createdOn (+ one 15-min
    // slot), so we stop listing once a minute in the ~14 min where no new
    // dataset can exist yet. Unset -> the 1-min loop lists every tick.
    this.euDataActNextListAt = this.euDataActNextListAt || {};
    // Load json2iob enrichment maps once. Both files are derived from the
    // EU Data Act PDF data dictionary; descriptions are friendly names per
    // dataFieldName leaf, states are rawValue->label maps for enum fields.
    try {
      this.euDataActDescriptions = require("./lib/euDataActDescriptions.json");
      this.euDataActStates = require("./lib/euDataActStates.json");
    } catch (err) {
      this.log.warn(`EU Data Act: enrichment maps not loaded: ${err.message}`);
      this.euDataActDescriptions = {};
      this.euDataActStates = {};
    }
    // Construct + login on a local var first; only expose on `this` once
    // login() succeeds. Otherwise getEuDataActStatus could enter through a
    // concurrent updateStatus() tick, see a non-null this.euDataAct and try
    // to call methods on a not-yet-authenticated client.
    const client = new EuDataActClient({
      email: this.config.user,
      password: this.config.password,
      brand,
      log: this.log,
      onAuthStop: () => {
        clearInterval(this.euDataActInterval);
        this._setSourceConnected("eu", false);
        this.log.warn("EU Data Act session renewal failed. Polling paused until adapter restart.");
      },
    });
    await client.login();
    if (this.stopping) return;
    this.euDataAct = client;
    this.log.info("EU Data Act portal connected");
    this._setSourceConnected("eu", true);
    this.extendObject("refresh", {
      type: "state",
      common: {
        name: "Refresh All States",
        type: "boolean",
        role: "button",
        write: true,
      },
      native: {},
    });

    await this.discoverEuDataActVehicles();
    if (this.stopping || client.authStopped) return;

    if (!this.euVinArray.length) {
      this.log.warn(
        "No vehicles found on the EU Data Act portal. Please log in once at " +
          "https://eu-data-act.vwgroup-datahub.com/, link your car under " +
          "'Data clusters -> Vehicle overview', and enable a continuous 15-minute " +
          "data request. The adapter only consumes datasets the portal generates.",
      );
      return;
    }

    // The portal publishes one dataset every 15 min; we poll the (cheap)
    // list endpoint every minute and only download when the newest filename
    // changes. That avoids the clock-skew / cold-start / overdue-drop edge
    // cases of trying to predict the exact drop time from createdOn.
    //
    // Use a dedicated timer (not this.updateInterval) so we don't collide
    // with the classic VW-ID/Audi/Skoda update interval — the two flows
    // run in parallel for type=id and friends.
    if (this.euDataActInterval) clearInterval(this.euDataActInterval);
    this.euDataActInterval = setInterval(() => {
      for (const vin of this.euVinArray) {
        // Skip the listing while we're still inside the current 15-min slot
        // (gate set after the last download). The tick stays cheap and no
        // HTTP hits the portal until the next dataset can realistically exist.
        if (this.euDataActNextListAt[vin] && Date.now() < this.euDataActNextListAt[vin]) {
          continue;
        }
        this.getEuDataActStatus(vin).catch((err) => {
          this.log.error(`EU Data Act status for ${vin} failed: ${err.message || err}`);
        });
      }
    }, 60 * 1000);
    // Kick the first round off immediately, in parallel.
    for (const vin of this.euVinArray) {
      this.getEuDataActStatus(vin).catch((err) => {
        this.log.error(`EU Data Act status for ${vin} failed: ${err.message || err}`);
      });
    }
  }

  /**
   * Pull the newest content dataset for one VIN, parse it and write the
   * normalized values into `<vin>.statuseudata.*`. The portal only emits a
   * fresh dataset every ~15 min, so we list (cheap) every minute and only
   * download (expensive) when the newest filename changed since last cycle.
   */

  /**
   * Probe the portal for vehicles + per-VIN data-request identifier and set
   * up the ioBroker channel hierarchy. The Identifier is required for every
   * subsequent dataset list/download call, so we cache it on `this`.
   */
  async discoverEuDataActVehicles() {
    const vehicles = await this.euDataAct.listVehicles();
    this.euVinArray = [];
    for (const v of vehicles) {
      const vin = v.vin;
      this.euVinArray.push(vin);
      // Device name: prefer "Nickname (KENNZEICHEN)" so users with multiple
      // vehicles can tell them apart at a glance, fall back to nickname-only,
      // VIN-only, in that order.
      let deviceName = v.nickname || vin;
      if (v.nickname && v.licensePlate) {
        deviceName = `${v.nickname} (${v.licensePlate})`;
      }
      await this.extendObjectAsync(vin, {
        type: "device",
        common: { name: deviceName },
        native: {},
      });
      await this.json2iob.parse(
        vin + ".general",
        {
          vin,
          nickname: v.nickname || "",
          licensePlate: v.licensePlate || "",
          imageLocation: v.imageLocation || "",
          role: v.role || "",
          enrollmentStatus: v.enrollmentStatus || "",
        },
        { forceIndex: true, channelName: "General Information" },
      );
      // _ensureEuDataActIdentifier handles its own user-facing logging.
      // It re-throws genuine portal 5xx errors so getEuDataActStatus can
      // backoff — but here at startup we MUST swallow them so the rest of
      // the discovery (and the periodic poll) keeps working. The first
      // poll cycle will hit /metadata again and put the VIN into backoff
      // through its own try/catch.
      try {
        await this._ensureEuDataActIdentifier(vin);
      } catch (err) {
        if (this._euDataActRateLimited(vin, err)) continue;
        this.log.warn(
          `EU Data Act: ${vin} metadata unavailable at startup: ${(err && err.message) || err}`,
        );
      }
    }
  }

  /**
   * Lookup (and lazily fetch) the per-VIN data-request Identifier from the
   * portal. Cached on `this.euDataActIdentifiers` and dropped on rotation
   * detection in getEuDataActStatus, so a missing identifier means we need
   * to refetch /metadata. Returns null on failure or when the user has not
   * yet activated a continuous data request.
   */
  async _ensureEuDataActIdentifier(vin) {
    // Lazy-init: discoverEuDataActVehicles normally sets this map at
    // startup, but if discovery threw (e.g. portal listVehicles 5xx) the
    // periodic poll could land here with `this.euDataActIdentifiers`
    // undefined and crash on `undefined[vin]`.
    this.euDataActIdentifiers = this.euDataActIdentifiers || {};
    if (this.euDataActIdentifiers[vin]) return this.euDataActIdentifiers[vin];
    let meta;
    try {
      meta = await this.euDataAct.getMetadata(vin);
    } catch (err) {
      const msg = (err && err.message) || "";
      // Re-throw genuine portal degradation (5xx) and rate limiting (429) so
      // the outer catch in getEuDataActStatus can back this VIN off instead
      // of hitting /metadata again on the next one-minute poll.
      if (/HTTP (5\d\d)/.test(msg) || (err && err.status === 429)) {
        throw err;
      }
      // Body "No data request found for the given vin..." is the explicit
      // signal that the user has not yet activated a continuous data request
      // for this VIN on the portal — show the actionable instruction once
      // per cycle (info, not warn — it self-heals when the user sets it up).
      if (/No data request found/i.test(msg)) {
        this.log.info(
          `EU Data Act: ${vin} no data request configured. Open ` +
            `https://eu-data-act.vwgroup-datahub.com/, log in, and configure a ` +
            `continuous 15-min data request for this VIN (Data clusters -> Vehicle ` +
            `overview -> Get customised data -> All data, frequency 15 minutes).`,
        );
      } else {
        this.log.debug(`EU Data Act: ${vin} metadata fetch failed: ${msg || err}`);
      }
      return null;
    }
    if (meta && meta.Identifier) {
      this.euDataActIdentifiers[vin] = meta.Identifier;
      this.log.debug(
        `EU Data Act: ${vin} data request - ` +
          `Identifier=${meta.Identifier} ` +
          `Name=${meta.Name || "?"} ` +
          `Frequency=${meta.Frequency || "?"} ` +
          `StartDate=${meta.StartDate || "?"} ` +
          `EndDate=${meta.EndDate || "?"} ` +
          `EmailFrequency=${meta.EmailFrequency || "?"} ` +
          `LastNotificationDate=${meta.LastNotificationDate || "?"} ` +
          `DataClusters=[${(meta.DataClusters || []).join(", ")}]`,
      );
      return meta.Identifier;
    }
    this.log.debug(`EU Data Act: ${vin} metadata raw: ${JSON.stringify(meta || {})}`);
    return null;
  }

  /**
   * Back a VIN off after a portal rate limit (HTTP 429) that the lib could not
   * wait out: for the cooldown the portal asked for, at least one poll and at
   * most an hour. Returns true when err was a rate limit.
   */
  _euDataActRateLimited(vin, err) {
    if (!err || err.status !== 429) return false;
    const waitMs = Math.min(Math.max(err.retryAfterMs || 0, 60 * 1000), 60 * 60 * 1000);
    this.euDataActBackoffUntil = this.euDataActBackoffUntil || {};
    this.euDataActBackoffUntil[vin] = Date.now() + waitMs;
    this.log.info(`EU Data Act: ${vin} portal rate limit (HTTP 429); pausing ${Math.round(waitMs / 1000)} s.`);
    return true;
  }

  /**
   * Pull the newest content dataset for one VIN, parse it and write the
   * normalized values into `<vin>.statuseudata.*`. The raw payload is also
   * stored in `<vin>.statuseudata.rawJson` when `config.rawJson` is enabled.
   * A poll can outlast the one-minute tick (slow portal, Retry-After waits),
   * so only one runs per VIN; overlapping ones would race on the backoff and
   * the last-dataset marker.
   */
  async getEuDataActStatus(vin) {
    this.euDataActInFlight = this.euDataActInFlight || {};
    if (this.euDataActInFlight[vin]) return;
    this.euDataActInFlight[vin] = true;
    try {
      await this._pollEuDataActStatus(vin);
    } finally {
      delete this.euDataActInFlight[vin];
    }
  }

  async _pollEuDataActStatus(vin) {
    if (!this.euDataAct || this.euDataAct.authStopped) return;
    // Per-VIN backoff: when the portal returns a 5xx (even after the lib's
    // single re-login retry) we suspend polling for 15 min instead of
    // hammering the same broken endpoint every minute. Clearing the entry
    // on a successful list call resumes the normal cadence.
    this.euDataActBackoffUntil = this.euDataActBackoffUntil || {};
    if (this.euDataActBackoffUntil[vin] && Date.now() < this.euDataActBackoffUntil[vin]) {
      this.log.debug(
        `EU Data Act: ${vin} in backoff until ${new Date(this.euDataActBackoffUntil[vin]).toISOString()}`,
      );
      return;
    }
    this.euDataActLastDataset = this.euDataActLastDataset || {};
    this.euDataActNoContentLogged = this.euDataActNoContentLogged || {};
    try {
      // Identifier lookup is inside the try so a 5xx during /metadata also
      // routes through the catch and triggers the backoff. Other failures
      // (no data request, generic) return null softly and short-circuit.
      const identifier = await this._ensureEuDataActIdentifier(vin);
      if (!identifier) return;
      // Cheap step: just list. Listing is small (~few KB JSON) and the
      // portal happily serves it every minute.
      const listStart = Date.now();
      const datasets = await this.euDataAct.listDatasets(vin, identifier);
      // Successful list call -> portal is healthy again, clear any backoff.
      delete this.euDataActBackoffUntil[vin];
      const contentDatasets = datasets.filter((d) => d && d.name && !d.name.endsWith("_no_content_found.zip"));
      const newest = contentDatasets.sort(
        (a, b) => String(b.createdOn || b.name).localeCompare(String(a.createdOn || a.name)),
      )[0];
      this.log.debug(
        `EU Data Act: ${vin} listed ${datasets.length} datasets ` +
          `(${contentDatasets.length} with content) in ${Date.now() - listStart}ms`,
      );
      // Mixed-case detection: real datasets exist but the most recent
      // sampling slots produced no_content. Count the consecutive trailing
      // no_content entries (newest-first) before the first real one. >=2
      // means the car has missed at least the last two 15-min slots after
      // delivering data — enough to mention without flapping on a single
      // skipped slot.
      const sortedDesc = datasets
        .filter((d) => d && d.name)
        .slice()
        .sort((a, b) => String(b.createdOn || b.name).localeCompare(String(a.createdOn || a.name)));
      let trailingEmpty = 0;
      for (const d of sortedDesc) {
        if (d.name.endsWith("_no_content_found.zip")) trailingEmpty++;
        else break;
      }
      if (newest && trailingEmpty >= 2 && !this.euDataActNoContentLogged[vin]) {
        this.euDataActNoContentLogged[vin] = true;
        this.log.info(
          `EU Data Act: ${vin} last real telemetry was ${newest.createdOn} (UTC); ` +
            `the ${trailingEmpty} most recent slot(s) since then produced no content. ` +
            `Force-sync via the Volkswagen app or drive once if you expect newer data.`,
        );
      }
      if (!newest) {
        // Two distinct sub-cases worth telling the user about. Logged once
        // per VIN per session — the 1-min poll loop would otherwise spam.
        if (datasets.length === 0) {
          this.log.debug(`EU Data Act: ${vin} portal listing is empty (data request just activated?)`);
        } else if (!this.euDataActNoContentLogged[vin]) {
          this.euDataActNoContentLogged[vin] = true;
          this.log.info(
            `EU Data Act: ${vin} listing only contains '_no_content_found' files — ` +
              `${datasets.length} empty slot(s) and no real telemetry yet. ` +
              `The car needs to be awake during a sampling slot for the portal ` +
              `to capture data. Force-sync via the Volkswagen app or drive once.`,
          );
        } else {
          this.log.debug(`EU Data Act: ${vin} still only no-content datasets (${datasets.length})`);
        }
        return;
      }
      if (this.euDataActLastDataset[vin] === newest.name) {
        // Nothing new since last cycle — skip the download. With 1-minute
        // listing polling and 15-minute portal cadence we'll typically log
        // this 14 times in a row, then download once.
        this.log.debug(`EU Data Act: ${vin} no new dataset (${newest.name})`);
        return;
      }
      const downloadStart = Date.now();
      const dl = await this.euDataAct.downloadDataset(vin, identifier, newest.name);
      const { _timestamps: timestamps, ...normalized } = normalizeEuDataActDataset(dl.json);
      const dataPoints = (dl.json.Data || []).length;
      const normalizedKeys = Object.keys(normalized).length;
      this.log.debug(
        `EU Data Act: ${vin} downloaded new dataset in ${Date.now() - downloadStart}ms - ` +
          `name=${newest.name} ` +
          `createdOn=${newest.createdOn || "?"} ` +
          `rawPoints=${dataPoints} ` +
          `normalizedKeys=${normalizedKeys} ` +
          `bytes=${dl.byteSize || "?"} ` +
          `inner=${dl.fileName}`,
      );
      // json2iob creates the root channel + every leaf state itself; we just
      // tag the dataset metadata into the same object so it gets the same
      // treatment (no manual extendObject/setState dance needed).
      const payload = {
        ...normalized,
        _dataset_name: newest.name,
      };
      if (newest.createdOn) {
        payload._dataset_created_on = newest.createdOn;
      }
      await this.euDataActImporter.parse(vin + ".statuseudata", payload, timestamps, {
        forceIndex: true,
        channelName: "EU Data Act 15-min dataset",
        descriptions: this.euDataActDescriptions,
        states: this.euDataActStates,
      });
      // Remove the separate timestamp states created by the earlier test build.
      const legacyTimestamps = vin + ".statuseudata._timestamps";
      if (await this.getObjectAsync(legacyTimestamps)) {
        await this.delObjectAsync(legacyTimestamps, { recursive: true });
      }
      this.euDataActLastDataset[vin] = newest.name;
      // Reset the once-per-session no-content flag so a future stretch of
      // empty datasets (e.g. car parked for days) will log the hint again.
      this.euDataActNoContentLogged[vin] = false;
      // Schedule the next listing right after the following 15-min slot
      // instead of polling every minute. Only when createdOn is present and
      // parseable; otherwise fall back to the 1-min loop by clearing the gate.
      // Clamp to at most ~16 min out so a stale/skewed createdOn (in the past
      // or far future) can never suspend polling longer than one slot.
      const createdMs = newest.createdOn ? Date.parse(newest.createdOn) : NaN;
      if (!Number.isNaN(createdMs)) {
        const nextSlot = createdMs + 15 * 60 * 1000 + 60 * 1000; // +60s slot-boundary buffer
        this.euDataActNextListAt[vin] = Math.min(nextSlot, Date.now() + 16 * 60 * 1000);
        this.log.debug(
          `EU Data Act: ${vin} next listing gated until ` +
            `${new Date(this.euDataActNextListAt[vin]).toISOString()} (from createdOn ${newest.createdOn})`,
        );
      } else {
        delete this.euDataActNextListAt[vin];
      }
    } catch (err) {
      if (this._euDataActRateLimited(vin, err)) return;
      const msg = (err && err.message) || "";
      // The lib already retries once on 401/403 internally; if it still fails
      // here the session is genuinely dead and a manual re-login won't help.
      //
      // 404 on /list with body "No files available" is the expected cold-
      // start state right after the user activates a continuous data request
      // on the portal — the request itself is fine, the producer just hasn't
      // emitted anything yet. Treat it as "no content yet", not as rotation.
      //
      // 404/400 on /metadata (or /list with a different body) usually means
      // the request was rotated/cancelled on the portal — drop the cached
      // Identifier so the next cycle re-fetches metadata.
      if (/No files available/i.test(msg)) {
        this.log.debug(`EU Data Act: ${vin} no datasets emitted yet (data request just activated?)`);
        return;
      }
      // 5xx that survived the lib's single re-login retry — the portal is
      // genuinely degraded (Adobe AEM outage / backend hiccup) or our 500+HTML
      // heuristic was a false-positive (the body sometimes IS HTML for non-
      // session reasons). Either way, don't hammer the endpoint every minute:
      // pause this VIN for 15 min and try again on the next live cycle. The
      // info level keeps the noise low; this is self-healing.
      const serverError = msg.match(/HTTP (5\d\d)/);
      if (serverError) {
        this.euDataActBackoffUntil[vin] = Date.now() + 15 * 60 * 1000;
        this.log.info(
          `EU Data Act: ${vin} portal returned HTTP ${serverError[1]} (despite re-login retry); ` +
            `pausing 15 min before the next cycle. This typically self-heals.`,
        );
        return;
      }
      if (/HTTP (?:404|400)/.test(msg)) {
        this.log.warn(
          `EU Data Act: ${vin} data-request seems rotated, will re-fetch metadata next cycle`,
        );
        if (this.euDataActIdentifiers) delete this.euDataActIdentifiers[vin];
      }
      this.log.error(`EU Data Act: status fetch failed for ${vin}: ${msg || err}`);
      if (err && err.stack) this.log.debug(`EU Data Act: ${vin} stack: ${err.stack}`);
    }
  }

  // ===== Tibber Data API bridge =========================================
  // Optional additional source. User registers an OAuth2 client at
  // https://data-api.tibber.com/clients/manage, gets an authorize code via
  // browser, pastes it into the adapter settings, and the adapter exchanges
  // it once for a refresh_token. Refresh-token rotates on every refresh and
  // is persisted in a runtime state (not native config) so the rotation
  // doesn't restart the adapter.

  /**
   * Path of the runtime state that holds the rotating refresh token.
   * Per-instance: lives under <namespace>.info.tibberRefreshToken.
   */
  _tibberRefreshTokenStatePath() {
    return "info.tibberRefreshToken";
  }

  async _readTibberRefreshToken() {
    const path = this._tibberRefreshTokenStatePath();
    try {
      const s = await this.getStateAsync(path);
      return (s && s.val) || "";
    } catch {
      return "";
    }
  }

  async _writeTibberRefreshToken(token) {
    const path = this._tibberRefreshTokenStatePath();
    await this.extendObjectAsync(path, {
      type: "state",
      common: {
        name: "Tibber rotating refresh token (do not edit)",
        type: "string",
        role: "text",
        read: true,
        write: false,
      },
      native: {},
    });
    await this.setStateAsync(path, token, true);
  }

  async runTibber() {
    this.log.info("Trying Tibber Data API bridge (optional vehicle source)");

    let refreshToken = await this._readTibberRefreshToken();

    // First-run: user pasted either the bare authorize code OR the full
    // callback URL (http://localhost/?code=...&state=...) into the
    // settings. Extract the code, exchange it for tokens, persist the
    // refresh token, clear the code from native.
    const raw = (this.config.tibberCode || "").trim();
    let code = raw;
    if (raw) {
      try {
        // If it parses as a URL, pull the code parameter; otherwise treat
        // the value as the bare code.
        const parsed = new URL(raw);
        const fromQuery = parsed.searchParams.get("code");
        // Do not submit a whole authorize link or OAuth error page as a code.
        code = fromQuery || "";
      } catch {
        // not a URL — use the value as-is
      }
    }
    if (raw && !code) {
      this.log.warn("Tibber: the callback URL has no code. Paste the redirect URL after authorization.");
    }
    if (code) {
      this.log.info("Tibber: exchanging authorize code for refresh token");
      let tokens;
      try {
        tokens = await tibber.exchangeCode(this.config.tibberClientId.trim(), this.config.tibberClientSecret.trim(), code);
      } catch (err) {
        throw new Error(`Tibber code exchange failed: ${err.message || err}`, { cause: err });
      }
      if (!tokens.refresh_token) {
        throw new Error("Tibber code exchange returned no refresh_token");
      }
      refreshToken = tokens.refresh_token;
      await this._writeTibberRefreshToken(refreshToken);
      // Clear the consumed code from native so the next restart doesn't
      // try to exchange the (now invalid) code again. Setting
      // native.tibberCode to "" via extendForeignObject would trigger a
      // restart loop; use a direct config patch on the system.adapter
      // record instead. Same pattern other adapters use.
      try {
        const obj = await this.getForeignObjectAsync("system.adapter." + this.namespace);
        if (obj && obj.native && obj.native.tibberCode) {
          obj.native.tibberCode = "";
          await this.setForeignObjectAsync("system.adapter." + this.namespace, obj);
        }
      } catch (err) {
        this.log.debug(`Tibber: clearing tibberCode failed (non-fatal): ${err.message || err}`);
      }
      this.log.info("Tibber: code exchanged, refresh token stored");
    }

    if (!refreshToken) {
      this.log.info(
        "Tibber: no refresh token yet. Open the authorize URL shown in the adapter settings, " +
          "approve, and paste the 'code=' value into the 'Tibber Authorize Code' field.",
      );
      return;
    }

    if (this.stopping) return;
    this.tibberClient = new tibber.TibberClient({
      clientId: this.config.tibberClientId.trim(),
      clientSecret: this.config.tibberClientSecret.trim(),
      refreshToken,
      onRefreshToken: (newRt) => this._writeTibberRefreshToken(newRt),
      log: this.log,
    });

    // Schedule after completion. Two overlapping polls could both try to
    // rotate the same single-use refresh token on a slow connection.
    const minutes = Math.max(1, Number(this.config.tibberInterval) || 5);
    const tick = async () => {
      if (this.stopping) return;
      try {
        this._setSourceConnected("tibber", await this.pollTibber());
      } catch (err) {
        this._setSourceConnected("tibber", false);
        if (err.authRejected) {
          this.log.warn("Tibber authorization rejected. Check the client credentials and authorize again in the adapter settings.");
          return;
        }
        this.log.warn(`Tibber poll failed: ${err.message || err}`);
      }
      if (!this.stopping) this.tibberInterval = setTimeout(tick, minutes * 60 * 1000);
    };
    await tick();
  }

  /**
   * Cache successful discovery, but retry on the next tick if discovery
   * failed or returned nothing. One available device is enough; a failed
   * sibling must not mark the entire source offline.
   */
  async pollTibber() {
    if (!this.tibberDevices?.length) {
      this.tibberDevices = await this.tibberClient.listVehicles();
      this.log.info(`Tibber: ${this.tibberDevices.length} device(s) on account`);
    }
    let received = false;
    for (const dev of this.tibberDevices) {
      if (this.stopping) return false;
      let detail;
      try {
        detail = await this.tibberClient.getDevice(dev.homeId, dev.id);
      } catch (err) {
        if (err.authRejected) throw err;
        this.log.warn(`Tibber: getDevice(${dev.id}) failed: ${err.message || err}`);
        continue;
      }
      if (this.stopping) return false;
      const vin = tibber.vinFromDevice(dev) || dev.id;
      try {
        detail.homeId = dev.homeId;
        detail.homeName = dev.homeName;
        const normalized = tibber.normalizeDevice(detail);
        // Connectivity describes the API, not a local object write.
        received = true;
        await this.json2iob.parse(vin + ".statustibber", normalized, {
          forceIndex: true,
          channelName: "Tibber Data API state",
        });
        // Mirror the full raw device-detail response (capabilities array
        // included) under .statustibber.rawData so users can read
        // anything we don't expose in the curated normalized shape.
        await this.json2iob.parse(vin + ".statustibber.rawData", detail, {
          forceIndex: true,
          channelName: "Tibber raw device detail",
        });
        this.log.debug(
          `Tibber: ${vin} updated soc=${normalized.soc} rangeKm=${normalized.rangeKm} ` +
            `plug=${normalized.plugStatus} charging=${normalized.chargingStatus}`,
        );
      } catch (err) {
        this.log.warn(`Tibber: device update failed for ${vin}: ${err.message || err}`);
      }
    }
    return received;
  }

  onUnload(callback) {
    try {
      this.stopping = true;
      clearTimeout(this.classicRetry);
      this.setState("info.connection", false, true);
      this.log.info("cleaned everything up...");
      clearInterval(this.refreshTokenInterval);
      clearInterval(this.vwrefreshTokenInterval);
      clearInterval(this.updateInterval);
      clearInterval(this.fupdateInterval);
      clearInterval(this.euDataActInterval);
      clearInterval(this.vwIdRefreshInterval);
      clearTimeout(this.tibberInterval);
      clearTimeout(this.refreshTokenTimeout);
      clearTimeout(this.refreshTimeout);
      clearTimeout(this.restartTimeout);
      this.mqttClient && this.mqttClient.end();
      callback();
    } catch (e) {
      this.log.error(e);
      callback();
    }
  }

  scheduleStatusRefresh() {
    this.refreshTimeout && clearTimeout(this.refreshTimeout);
    this.refreshTimeout = setTimeout(() => {
      this.updateStatus();
    }, 10 * 1000);
  }

  /**
   * Is called if a subscribed state changes
   * @param {string} id
   * @param {ioBroker.State | null | undefined} state
   */
  async onStateChange(id, state) {
    try {
      if (state) {
        if (!state.ack) {
          const vin = id.split(".")[2];
          let body = "";
          let contentType = "";
          if (vin === "refresh") {
            this.updateStatus();
            return;
          }
          if (id.indexOf("remote.refresh") !== -1) {
            this.updateStatus();
            return;
          }
          if (id.indexOf("remote.forceRefresh") !== -1) {
            if (this.config.type === "audietron") {
              // PPE/ID platform: the old MBB requests endpoint does not exist
              // (see requestStatusUpdate). Wake the car via the CARIAD BFF,
              // then poll selectivestatus so it returns fresh data (issue #444).
              if (this.wakeUpInProgress[vin]) {
                this.log.info("Wakeup already in progress for " + vin);
                return;
              }
              this.wakeUpInProgress[vin] = true;
              this.wakeUpVehicle(vin)
                .then(() => {
                  this.setTimeout(() => {
                    this.wakeUpInProgress[vin] = false;
                    this.getIdStatus(vin).catch(() => {
                      this.refreshTokenv2().catch(() => {});
                    });
                  }, 20000);
                })
                .catch(() => {
                  // Wakeup failed: do not poll, just clear the guard.
                  this.wakeUpInProgress[vin] = false;
                });
              return;
            }
            this.requestStatusUpdate(vin);
            return;
          }
          if (id.indexOf("startCharging") !== -1) {
            const idArray = id.split(".");
            idArray.pop();
            idArray.push("id");
            const stationId = (await this.getStateAsync(idArray.join("."))).val;
            //  this.log.info("Start charging for id: " + stationID);
            axios({
              method: "post",
              maxBodyLength: Infinity,
              url: "https://prod.emea.mobile.charging.cariad.digital/charging_stations/start",
              headers: {
                "X-Api-Version": "2",
                traceparent: "00-91bf3a6b198647bda6368a0be4626811-xxxxxxxx-01",
                Authorization: "Bearer " + this.config.atoken,
                Connection: "Keep-Alive",
                "User-Agent": "okhttp/4.12.0",
                "X-Cookie": "4olkEx88/5FdWgb95anxwEwm6Rwp1YOxD6NKoBM4nw5j0ZmxxxxxxP+QLA==",
                "X-Debug-Log": "true",
                "Content-Type": "application/json",
                "Accept-Language": "de-DE",
                "X-Brand": this.xbrand,
                "X-Platform": "android",
                "X-Device-Timezone": "Europe/Berlin",
                "X-Sdk-Version": "4.5.4-(2025.18.0)",
                "X-Use-BffError-V2": "true",
                "X-Device-Manufacturer": "google",
                "X-Device-Name": "Pixel 4a",
                "X-Device-OS-Name": "13",
                "X-Device-OS-Version": "33",
              },
              data: { stationId },
            })
              .then((response) => {
                this.log.info(JSON.stringify(response.data));
              })
              .catch((error) => {
                this.log.error("Failed to start Charging");
                this.log.error(error);
                error.response && this.log.error(error.response.status.toString());
                error.response && this.log.error(JSON.stringify(error.response.data));
              });
          }
          if (id.indexOf("stopCharging") !== -1) {
            const idArray = id.split(".");
            idArray.pop();
            idArray.push("id");
            const sessionId = (await this.getStateAsync(idArray.join("."))).val;
            axios({
              method: "post",
              maxBodyLength: Infinity,
              url: "https://prod.emea.mobile.charging.cariad.digital/charging_stations/stop",
              headers: {
                "X-Api-Version": "2",
                traceparent: "00-91bf3a6b198647bda6368a0be4626811-xxxxxxxx-01",
                Authorization: "Bearer " + this.config.atoken,
                Connection: "Keep-Alive",
                "User-Agent": "okhttp/4.12.0",
                "X-Cookie": "4olkEx88/5FdWgb95anxwEwm6Rwp1YOxD6NKoBM4nw5j0ZmxxxxxxP+QLA==",
                "X-Debug-Log": "true",
                "Content-Type": "application/json",
                "Accept-Language": "de-DE",
                "X-Brand": this.xbrand,
                "X-Platform": "android",
                "X-Device-Timezone": "Europe/Berlin",
                "X-Sdk-Version": "4.5.4-(2025.18.0)",
                "X-Use-BffError-V2": "true",
                "X-Device-Manufacturer": "google",
                "X-Device-Name": "Pixel 4a",
                "X-Device-OS-Name": "13",
                "X-Device-OS-Version": "33",
              },
              data: { sessionId },
            })
              .then((response) => {
                this.log.info(JSON.stringify(response.data));
              })
              .catch((error) => {
                this.log.error("Failed to stop Charging");
                this.log.error(error);
                error.response && this.log.error(error.response.status.toString());
                error.response && this.log.error(JSON.stringify(error.response.data));
              });
          }
          if (id.indexOf("Settings.") != -1) {
            if (this.config.type === "id" || this.config.type === "audietron") {
              const action = id.split(".")[5];
              const settingsPath = id.split(".")[4];
              const pre = this.name + "." + this.instance;
              const states = await this.getStatesAsync(pre + "." + vin + ".status." + settingsPath + ".*");
              const body = {};
              const allIds = Object.keys(states);
              allIds.forEach((keyName) => {
                const key = keyName.split(".").splice(-1)[0];
                if (key.indexOf("Timestamp") === -1) {
                  body[key] = states[keyName].val;
                }
              });
              body[action] = state.val;
              if (action === "targetTemperature_C") {
                body["targetTemperature"] = state.val;
                body["targetTemperatureUnit"] = "celsius";
              }
              const firstPart = settingsPath.split("Settings")[0];
              this.setIdRemote(vin, firstPart, "settings", body).catch(() => {
                this.log.error("failed set state " + action);
              });
              return;
            }
          }
          if (id.indexOf(".settings.") != -1) {
            if (this.config.type === "skodae") {
              const idArray = id.split(".");
              const action = idArray[idArray.length - 1];
              const settingsPath = id.split(".")[4];
              const pre = this.name + "." + this.instance;
              const states = await this.getStatesAsync(pre + "." + vin + ".status." + settingsPath + ".settings.*");
              const body = {};
              const allIds = Object.keys(states);
              allIds.forEach((keyName) => {
                const keyNameArray = keyName.split(".");
                const key = keyNameArray[keyNameArray.length - 1];
                const subKey = keyNameArray[keyNameArray.length - 2];
                if (subKey === "settings" && states[keyName]) {
                  body[key] = states[keyName].val;
                  if (key === action) {
                    body[action] = state.val;
                  }
                } else if (states[keyName]) {
                  if (!body[subKey]) {
                    body[subKey] = {};
                  }
                  body[subKey][key] = states[keyName].val;
                  if (key === action) {
                    body[subKey][action] = state.val;
                  }
                }
              });
              this.setSkodaESettings(vin, settingsPath, "UpdateSettings", body).catch(() => {
                this.log.error("failed set state " + action);
              });
              return;
            }
          }

          if (id.indexOf("remote.") !== -1) {
            const action = id.split(".")[4];
            if (action === "batterycharge") {
              body = '<?xml version="1.0" encoding= "UTF-8" ?>\n<action>\n   <type>start</type>\n</action>';
              if (state.val === false) {
                body = '<?xml version="1.0" encoding= "UTF-8" ?>\n<action>\n   <type>stop</type>\n</action>';
              }
              contentType = "application/vnd.vwg.mbb.ChargerAction_v1_0_0+xml";
              this.setVehicleStatus(
                vin,
                "$homeregion/fs-car/bs/batterycharge/v1/$type/$country/vehicles/$vin/charger/actions",
                body,
                contentType,
              ).catch(() => {
                this.log.error("failed set state");
              });
            }
            if (action === "chargeMinLimit") {
              body = `<?xml version="1.0" encoding="UTF-8" ?>
                            <action>
                              <type>setChargeMinLimit</type>
                              <timersAndProfiles>
                                <timerProfileList>
                                </timerProfileList>
                                <timerList>
                                </timerList>
                                <timerBasicSetting>
                                  <chargeMinLimit>${state.val}</chargeMinLimit>
                                </timerBasicSetting>
                              </timersAndProfiles>
                            </action>`;

              contentType = "application/vnd.vwg.mbb.timeraction_v1_0_0+xml";
              this.setVehicleStatus(
                vin,
                "$homeregion/fs-car/bs/departuretimer/v1/$type/$country/vehicles/$vin/timer/actions",
                body,
                contentType,
              ).catch(() => {
                this.log.error("failed set min limit state");
              });
            }
            if (action === "maxChargeCurrent") {
              body =
                '<action xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:noNamespaceSchemaLocation="ChargerAction_v1_0_0.xsd">\n<type>setSettings</type> \n  <settings> \n<maxChargeCurrent>' +
                state.val +
                "</maxChargeCurrent> \n  </settings>\n</action>";
              contentType = "application/vnd.vwg.mbb.ChargerAction_v1_0_0+xml";
              this.setVehicleStatus(
                vin,
                "$homeregion/fs-car/bs/batterycharge/v1/$type/$country/vehicles/$vin/charger/actions",
                body,
                contentType,
              ).catch(() => {
                this.log.error("failed set state");
              });
            }
            if (action === "charging") {
              if (this.config.type === "id" || this.config.type === "audietron") {
                const value = state.val ? "start" : "stop";
                this.setIdRemote(vin, action, value).catch(() => {
                  this.log.error("failed set state " + action);
                });
                return;
              } else if (this.config.type === "seatcupra" || this.config.type === "seat") {
                const value = state.val ? "start" : "stop";
                this.setSeatCupraStatus(vin, action, value).catch(() => {
                  this.log.error("failed set state " + action);
                });
                return;
              } else if (this.config.type === "skodae") {
                const value = state.val ? "start" : "stop";
                this.setSkodaESettings(vin, action, value).catch(() => {
                  this.log.error("failed set state " + action);
                });
                return;
              }
            }
            if (action === "auxiliaryheating") {
              if (this.config.type === "id" || this.config.type === "audietron") {
                const value = state.val ? "start" : "stop";
                this.setIdRemote(vin, action, value).catch(() => {
                  this.log.error("failed set state " + action);
                });
                return;
              } else if (this.config.type === "seatcupra" || this.config.type === "seat") {
                const value = state.val ? "start" : "stop";
                this.setSeatCupraStatus(vin, action, value).catch(() => {
                  this.log.error("failed set state " + action);
                });
                return;
              } else if (this.config.type === "skodae") {
                this.setSkodaESettings(vin, action, state.val).catch(() => {
                  this.log.error("failed set state " + action);
                });
                return;
              }
            }
            if (action === "windowheating") {
              if (this.config.type === "id" || this.config.type === "audietron") {
                const value = state.val ? "start" : "stop";
                this.setIdRemote(vin, action, value).catch(() => {
                  this.log.error("failed set state " + action);
                });
                return;
              } else if (this.config.type === "seatcupra" || this.config.type === "seat") {
                const value = state.val ? "start" : "stop";
                this.setSeatCupraStatus(vin, action, value).catch(() => {
                  this.log.error("failed set state " + action);
                });
                return;
              } else if (this.config.type === "skodae") {
                const value = state.val ? "start" : "stop";
                this.setSkodaESettings(vin, action, value).catch(() => {
                  this.log.error("failed set state " + action);
                });
                return;
              }
            }
            if (action === "access") {
              if (this.config.type === "id" || this.config.type === "audietron") {
                const value = state.val ? "lock" : "unlock";
                this.setIdRemote(vin, action, value).catch(() => {
                  this.log.error("failed set state " + action);
                });
                return;
              } else if (this.config.type === "seatcupra" || this.config.type === "seat") {
                const value = state.val ? "lock" : "unlock";
                this.setSeatCupraStatus(vin, action, value).catch(() => {
                  this.log.error("failed set state " + action);
                });
                return;
              } else if (this.config.type === "skodae") {
                const value = state.val ? "lock" : "unlock";
                this.setSkodaESettings(vin, action, value)
                  .then(() => {
                    this.scheduleStatusRefresh();
                  })
                  .catch(() => {
                    this.log.error("failed set state " + action);
                  });
                return;
              }
            }
            if (action === "air-conditioning") {
              if (this.config.type === "skodae") {
                const value = state.val ? "start" : "stop";
                this.setSkodaESettings(vin, action, value).catch(() => {
                  this.log.error("failed set state " + action);
                });
                return;
              }
            }
            if (action === "ventilation") {
              if (this.config.type === "seatcupra" || this.config.type === "seat") {
                const value = state.val ? "start" : "stop";
                this.setSeatCupraStatus(vin, action, value).catch(() => {
                  this.log.error("failed set state " + action);
                });
                return;
              }
              if (this.config.type === "skodae") {
                const value = state.val ? "start" : "stop";
                this.setSkodaESettings(vin, action, value).catch(() => {
                  this.log.error("failed set state " + action);
                });
                return;
              }
            }
            if (action === "targetTemperatureInCelsius") {
              if (this.config.type === "skodae") {
                this.setSkodaESettings(vin, action, state.val).catch(() => {
                  this.log.error("failed set state " + action);
                });
                return;
              }
              if (this.config.type === "seatcupra" || this.config.type === "seat") {
                this.setSeatCupraStatus(vin, action, state.val).catch(() => {
                  this.log.error("failed set state " + action);
                });
                return;
              }
            }
            if (
              action === "climatisation" ||
              action === "climatisationv2" ||
              action === "climatisationv3" ||
              action === "standheizungv3"
            ) {
              let secToken = null;
              if ((this.config.type === "id" || this.config.type === "audietron") && action !== "climatisationv3") {
                const value = state.val ? "start" : "stop";
                this.setIdRemote(vin, action, value).catch(() => {
                  this.log.error("failed set state " + action);
                });
                return;
              } else if (this.config.type === "seatcupra" || this.config.type === "seat") {
                const value = state.val ? "start" : "stop";
                this.setSeatCupraStatus(vin, action, value).catch((error) => {
                  this.log.error("failed set state " + action);
                  this.log.error(error);
                });
                return;
              } else {
                body =
                  '<?xml version="1.0" encoding= "UTF-8" ?>\n<action>\n   <type>startClimatisation</type>\n</action>';
                if (action === "climatisationv2" || action === "standheizungv3") {
                  const heaterSourceState = await this.getStateAsync(vin + ".climater.settings.heaterSource.content");
                  let heaterSource = "electric";
                  if (action === "standheizungv3") {
                    heaterSource = "automatic";

                    secToken = await this.requestSecToken(vin, "rclima_v1/operations/P_START_CLIMA_AU");
                  }
                  if (heaterSourceState.val) {
                    heaterSource = heaterSourceState.val;
                  }
                  const tagetTempState = await this.getStateAsync(vin + ".climater.settings.targetTemperature.content");
                  let targetTemp = 2950;
                  if (tagetTempState && tagetTempState.val) {
                    targetTemp = tagetTempState.val;
                  }
                  body =
                    '<?xml version="1.0" encoding= "UTF-8" ?>\n<action>\n   <type>startClimatisation</type> <settings> <targetTemperature>' +
                    targetTemp +
                    "</targetTemperature> <climatisationWithoutHVpower>true</climatisationWithoutHVpower> <heaterSource>" +
                    heaterSource +
                    "</heaterSource> </settings>\n</action>";
                }
                if (state.val === false) {
                  body =
                    '<?xml version="1.0" encoding= "UTF-8" ?>\n<action>\n   <type>stopClimatisation</type>\n</action>';
                }
                contentType = "application/vnd.vwg.mbb.ClimaterAction_v1_0_2+xml";
                if (action === "climatisationv3") {
                  const heaterSourceState = await this.getStateAsync(vin + ".climater.settings.heaterSource.content");
                  let heaterSource = "electric";
                  if (heaterSourceState && heaterSourceState.val) {
                    heaterSource = heaterSourceState.val;
                  }
                  const isMirrorHeatingEnabledState = await this.getStateAsync(
                    vin + ".climater.settings.climaterElementSettings.isMirrorHeatingEnabled.content",
                  );
                  let isMirror = true;
                  if (isMirrorHeatingEnabledState && isMirrorHeatingEnabledState.val) {
                    isMirror = isMirrorHeatingEnabledState.val;
                  }
                  const tagetTempState = await this.getStateAsync(vin + ".climater.settings.targetTemperature.content");
                  let targetTemp = 2950;
                  if (tagetTempState && tagetTempState.val) {
                    targetTemp = tagetTempState.val;
                  }

                  body = {
                    action: {
                      type: "startClimatisation",
                      settings: {
                        targetTemperature: targetTemp,
                        heaterSource: heaterSource,
                        climaterElementSettings: {
                          isMirrorHeatingEnabled: isMirror,
                          zoneSettings: {
                            zoneSetting: [
                              {
                                value: {
                                  position: "frontLeft",
                                  isEnabled: true,
                                },
                              },
                              {
                                value: {
                                  position: "frontRight",
                                  isEnabled: true,
                                },
                              },
                              {
                                value: {
                                  position: "rearLeft",
                                  isEnabled: true,
                                },
                              },
                              {
                                value: {
                                  position: "rearRight",
                                  isEnabled: true,
                                },
                              },
                            ],
                          },
                        },
                      },
                    },
                  };
                  if (state.val === false) {
                    body = {
                      action: {
                        type: "stopClimatisation",
                      },
                    };
                  }
                  contentType = "application/json; charset=utf-8";
                  body = JSON.stringify(body);
                  this.log.debug(body);
                }
                this.setVehicleStatus(
                  vin,
                  "$homeregion/fs-car/bs/climatisation/v1/$type/$country/vehicles/$vin/climater/actions",
                  body,
                  contentType,
                  secToken,
                ).catch(() => {
                  this.log.error("failed set state");
                });
              }
            }

            if (action === "ventilation" || action === "ventilationv2" || action === "ventilationv3") {
              const idArray = id.split(".");
              idArray.pop();
              idArray.push(action + "Duration");
              const ventilationDurationPath = idArray.join(".");
              const durationState = await this.getStateAsync(ventilationDurationPath);
              let duration = 30;
              if (durationState && durationState.val) {
                duration = durationState.val;
              }
              let body =
                '<?xml version="1.0" encoding= "UTF-8" ?>\n<performAction xmlns="http://audi.de/connect/rs">\n   <quickstart>\n      <active>true</active>\n<climatisationDuration>' +
                duration +
                "</climatisationDuration>\n	<startMode>" +
                action +
                "</startMode></quickstart>\n</performAction>";
              if (state.val === false) {
                body =
                  '<?xml version="1.0" encoding= "UTF-8" ?>\n<performAction xmlns="http://audi.de/connect/rs">\n   <quickstop>\n      <active>false</active>\n   </quickstop>\n</performAction>';
              }
              contentType = "application/vnd.vwg.mbb.RemoteStandheizung_v2_0_2+xml";
              if (action === "ventilationv2") {
                body =
                  '{"performAction":{"quickstart":{"startMode":"ventilation","active":true,"climatisationDuration":' +
                  duration +
                  "}}}";
                if (state.val === false) {
                  body = '{"performAction":{"quickstop":{"active":false}}}';
                }
                contentType = "application/vnd.vwg.mbb.RemoteStandheizung_v2_0_2+json";
              }

              let secToken = await this.requestSecToken(vin, "rheating_v1/operations/P_QSACT");
              if (action === "ventilationv3") {
                body = '{"performAction":{"quickstart":{"active":true,"climatisationDuration":' + duration + "}}}";
                if (state.val === false) {
                  body = '{"performAction":{"quickstop":{"active":false}}}';
                  secToken = null;
                }
                contentType = "application/json; charset=utf-8";
              }
              this.setVehicleStatus(
                vin,
                "$homeregion/fs-car/bs/rs/v1/$type/$country/vehicles/$vin/action",
                body,
                contentType,
                secToken,
              ).catch(() => {
                this.log.error("failed set state");
              });
            }

            if (action === "climatisationTemperature") {
              let temp = 2950;
              if (state.val && !isNaN(state.val)) {
                temp = (parseFloat(state.val) + 273) * 10;
              }

              const climatisationWithoutHVpowerState = await this.getStateAsync(
                vin + ".climater.settings.climatisationWithoutHVpower.content",
              );
              let climatisationWithoutHVpower = false;

              if (climatisationWithoutHVpowerState.val) {
                climatisationWithoutHVpower = climatisationWithoutHVpowerState.val;
              }
              const heaterSourceState = await this.getStateAsync(vin + ".climater.settings.heaterSource.content");
              let heaterSource = "electric";
              if (heaterSourceState.val) {
                heaterSource = heaterSourceState.val;
              }
              body =
                '<?xml version="1.0" encoding= "UTF-8" ?>\n<action>\n   <type>setSettings</type> <settings> <targetTemperature>' +
                temp +
                "</targetTemperature> <climatisationWithoutHVpower>" +
                climatisationWithoutHVpower +
                "</climatisationWithoutHVpower> <heaterSource>" +
                heaterSource +
                "</heaterSource> </settings>\n</action>";
              contentType = "application/vnd.vwg.mbb.ClimaterAction_v1_0_0+xml";
              this.setVehicleStatus(
                vin,
                "$homeregion/fs-car/bs/climatisation/v1/$type/$country/vehicles/$vin/climater/actions",
                body,
                contentType,
              ).catch(() => {
                this.log.error("failed set state");
              });
            }

            if (action === "windowheating") {
              body =
                '<?xml version="1.0" encoding= "UTF-8" ?>\n<action>\n   <type>startWindowHeating</type>\n</action>';
              if (state.val === false) {
                body =
                  '<?xml version="1.0" encoding= "UTF-8" ?>\n<action>\n   <type>stopWindowHeating</type>\n</action>';
              }
              contentType = "application/vnd.vwg.mbb.ClimaterAction_v1_0_0+xml";
              this.setVehicleStatus(
                vin,
                "$homeregion/fs-car/bs/climatisation/v1/$type/$country/vehicles/$vin/climater/actions",
                body,
                contentType,
              ).catch(() => {
                this.log.error("failed set state");
              });
            }

            if (action === "honkandflash" || action === "flash") {
              if (this.config.type === "id" || this.config.type === "audietron") {
                this.setIdRemote(vin, action).catch(() => {
                  this.log.error("failed set state " + action);
                });
                return;
              }
            }
            if (action === "vehiclewakeuptrigger") {
              if (this.config.type === "id" || this.config.type === "audietron") {
                this.setIdRemote(vin, action).catch(() => {
                  this.log.error("failed set state " + action);
                });
                return;
              }
            }
            if (action === "flash") {
              //HONK_AND_FLASH
              const idArray = id.split(".");
              idArray.pop();
              idArray.pop();
              idArray.push("position.carCoordinate");
              const posId = idArray.join(".");
              const longitude = await this.getStateAsync(posId + ".longitude");
              const latitude = await this.getStateAsync(posId + ".latitude");
              if (!longitude || !latitude) {
                this.log.info("No Location available, location information needed for this action");
                return;
              }
              body =
                '{"honkAndFlashRequest":{"serviceOperationCode":"FLASH_ONLY","userPosition":{"latitude":' +
                latitude.val +
                ',"longitude":' +
                longitude.val +
                "}}}";
              contentType = "application/json; charset=UTF-8";
              this.setVehicleStatus(
                vin,
                "$homeregion/fs-car/bs/rhf/v1/$type/$country/vehicles/$vin/honkAndFlash",
                body,
                contentType,
              ).catch(() => {
                this.log.error("failed set state");
              });
            }

            if (action === "honk") {
              /*
               {
    "duration_s": 15,
    "mode": "flash",
    "userPosition": {
        "latitude": 48.2312143,
        "longitude": 11.232123
    }
}*/
              const idArray = id.split(".");
              idArray.pop();
              idArray.pop();
              idArray.push("position.carCoordinate");
              const posId = idArray.join(".");
              const longitude = await this.getStateAsync(posId + ".longitude");
              const latitude = await this.getStateAsync(posId + ".latitude");
              if (!longitude || !latitude) {
                this.log.info("No Location available, location information needed for this action");
                return;
              }
              body =
                '{"honkAndFlashRequest":{"serviceOperationCode":"HONK_AND_FLASH","userPosition":{"latitude":' +
                latitude.val +
                ',"longitude":' +
                longitude.val +
                "}}}";
              contentType = "application/json; charset=UTF-8";
              this.setVehicleStatus(
                vin,
                "$homeregion/fs-car/bs/rhf/v1/$type/$country/vehicles/$vin/honkAndFlash",
                body,
                contentType,
              ).catch(() => {
                this.log.error("failed set state");
              });
            }

            if (action === "standheizung" || action === "standheizungv2") {
              body =
                '<?xml version="1.0" encoding= "UTF-8" ?>\n<performAction xmlns="http://audi.de/connect/rs">\n   <quickstart>\n      <active>true</active>\n   </quickstart>\n</performAction>';
              if (state.val === false) {
                body =
                  '<?xml version="1.0" encoding= "UTF-8" ?>\n<performAction xmlns="http://audi.de/connect/rs">\n   <quickstop>\n      <active>false</active>\n   </quickstop>\n</performAction>';
              }
              contentType = "application/vnd.vwg.mbb.RemoteStandheizung_v2_0_0+xml";
              if (action === "standheizungv2") {
                body =
                  '{"performAction":{"quickstart":{"startMode":"heating","active":true,"climatisationDuration":30}}}';
                if (state.val === false) {
                  body = '{"performAction":{"quickstop":{"active":false}}}';
                }
                contentType = "application/vnd.vwg.mbb.RemoteStandheizung_v2_0_2+json";
              }

              const secToken = await this.requestSecToken(vin, "rheating_v1/operations/P_QSACT");
              this.setVehicleStatus(
                vin,
                "$homeregion/fs-car/bs/rs/v1/$type/$country/vehicles/$vin/action",
                body,
                contentType,
                secToken,
              ).catch(() => {
                this.log.error("failed set state");
              });
            }
            if (action === "lock" || action === "lockv2") {
              body =
                '<?xml version="1.0" encoding= "UTF-8" ?>\n<rluAction xmlns="http://audi.de/connect/rlu">\n   <action>lock</action>\n</rluAction>';
              let lockAction = "LOCK";
              if (state.val === false) {
                body =
                  '<?xml version="1.0" encoding= "UTF-8" ?>\n<rluAction xmlns="http://audi.de/connect/rlu">\n   <action>unlock</action>\n</rluAction>';
                lockAction = "UNLOCK";
              }
              contentType = "application/vnd.vwg.mbb.RemoteLockUnlock_v1_0_0+xml";
              const secToken = await this.requestSecToken(vin, "rlu_v1/operations/" + lockAction);
              this.setVehicleStatus(
                vin,
                "$homeregion/fs-car/bs/rlu/v1/$type/$country/vehicles/$vin/actions",
                body,
                contentType,
                secToken,
              ).catch(() => {
                this.log.error("failed set state");
              });
            }
          }

          this.scheduleStatusRefresh();
        } else {
          const vin = id.split(".")[2];
          if (id.indexOf("climatisationState.content") !== -1) {
            let value = false;
            if (state.val === "on" || state.val === "heating") {
              value = true;
            }
            this.setState(vin + ".remote.climatisation", value, true);
            this.setState(vin + ".remote.climatisationv2", value, true);
          }
          if (id.indexOf("maxChargeCurrent.content") !== -1) {
            this.setState(vin + ".remote.maxChargeCurrent", state.val, true);
          }
          if (id.indexOf(".statusv2.locked") !== -1) {
            if (await this.getObjectAsync(vin + ".remote.access")) {
              this.setState(vin + ".remote.access", state.val, true);
            }
          }
          if (id.indexOf("climatisationStatus.climatisationState") !== -1) {
            let value = false;
            if (state.val === "on" || state.val === "heating") {
              value = true;
            }
            this.setState(vin + ".remote.climatisation", value, true);
          }
          if (id.indexOf("chargingStatus.chargingState") !== -1) {
            if (this.config.type === "id" || this.config.type === "audietron") {
              this.setState(vin + ".remote.charging", state.val !== "readyForCharging" ? true : false, true);
            } else {
              this.setState(vin + ".remote.batterycharge", state.val !== "readyForCharging" ? true : false, true);
            }
          }
          if (id.indexOf("status.charging.state") !== -1) {
            if (this.config.type === "skodae") {
              this.setState(vin + ".remote.charging", state.val === "On" ? true : false, true);
            }
          }
          if (id.indexOf("air-conditioning.status.state") !== -1) {
            if (this.config.type === "skodae") {
              this.setState(vin + ".remote.air-conditioning", state.val === "On" ? true : false, true);
            }
          }
          if (id.indexOf("ventilation.status.state") !== -1) {
            if (this.config.type === "skodae") {
              this.setState(vin + ".remote.ventilation", state.val === "On" ? true : false, true);
            }
          }
          if (id.indexOf("settings.targetTemperatureInKelvin") !== -1) {
            if (this.config.type === "skodae") {
              this.setState(vin + ".remote.targetTemperatureInCelsius", state.val - 273.15, true);
            }
          }
          if (id.endsWith(".status.vehicle-status.overall.doorsLocked")) {
            if ((state.val === "YES" || state.val === "NO") && (await this.getObjectAsync(vin + ".remote.access"))) {
              this.setState(vin + ".remote.access", state.val === "YES", true);
            }
          }
          if (id.indexOf(".status.isCarLocked") !== -1) {
            if (this.hasRemoteLock === true) {
              this.setState(vin + ".remote.lock", state.val, true);
            }
          }
          if (id.endsWith(".carCoordinate.latitude")) {
            await this.setLatitude(vin, state.val / 1000000);
          }
          if (id.endsWith(".carCoordinate.longitude")) {
            await this.setLongitude(vin, state.val / 1000000);
          }
          if (id.endsWith(".position.latitude")) {
            await this.setLatitude(vin, parseFloat(state.val));
          }
          if (id.endsWith(".position.longitude")) {
            await this.setLongitude(vin, parseFloat(state.val));
          }
          // Gather general values from ID. models
          if (id.endsWith("accessStatus.doorLockStatus")) {
            const isLocked = state.val === "locked";
            this.setIsCarLocked(vin, isLocked);
            // remote.access is a lock/unlock command button that only exists
            // for types the adapter can actually lock/unlock (id, skoda(e),
            // seat(cupra)). audietron and other types report doorLockStatus but
            // have no such button, so mirror the status only when it exists
            // instead of maintaining a per-type allowlist.
            if (await this.getObjectAsync(vin + ".remote.access")) {
              this.setState(vin + ".remote.access", isLocked, true);
            }
          }
          if (id.endsWith(".parkingposition.lat")) {
            this.setLatitude(vin, state.val);
          }
          if (id.endsWith(".parkingposition.lon")) {
            this.setLongitude(vin, state.val);
          }
          if (id.indexOf(".windowHeatingStatus") !== -1) {
            if (state.val && state.val.toLowerCase) {
              this.setState(vin + ".remote.windowheating", state.val.toLowerCase() === "off" ? false : true, true);
            }
          }
        }
      } else {
        // The state was deleted
        //	this.log.info(`state ${id} deleted`);
      }
    } catch (err) {
      this.log.error("Error in OnStateChange: " + err);
      this.log.error(err.stack);
    }
  }

  async setPositionChanel(vin) {
    await this.extendObjectAsync(vin + ".position", {
      type: "channel",
      common: {
        name: "Position",
      },
      native: {},
    });
  }

  async setLatitude(vin, value) {
    await this.setPositionChanel(vin);
    await this.extendObjectAsync(vin + ".position.latitudeConv", {
      type: "state",
      common: {
        name: "latitude converted",
        role: "indicator",
        type: "mixed",
        write: false,
        read: true,
      },
      native: {},
    });
    await this.setStateAsync(vin + ".position.latitudeConv", value, true);
    await this.updateGeohash(vin);
  }

  async setLongitude(vin, value) {
    await this.setPositionChanel(vin);
    await this.extendObjectAsync(vin + ".position.longitudeConv", {
      type: "state",
      common: {
        name: "longitude converted",
        role: "indicator",
        type: "mixed",
        write: false,
        read: true,
      },
      native: {},
    });
    await this.setStateAsync(vin + ".position.longitudeConv", value, true);
    await this.updateGeohash(vin);
  }

  async updateGeohash(vin) {
    await this.sleep(5000); //wait for all states
    const latitude = await this.getStateAsync(vin + ".position.latitudeConv");
    if (latitude == null) {
      return;
    }
    const longitude = await this.getStateAsync(vin + ".position.longitudeConv");
    if (longitude == null) {
      return;
    }
    if (this.isFirstLocation === true) {
      this.isFirstLocation = false;
    } else {
      // Update only if one of both have been changed
      if (latitude.ts !== latitude.lc && longitude.ts !== longitude.lc) {
        this.log.debug(
          "No update lat ts " +
            latitude.ts +
            " <-> lc " +
            latitude.lc +
            ", long ts " +
            longitude.ts +
            " <-> lc " +
            longitude.lc,
        );
        return;
      }
      // Update only if both longitude and latitude were updated within the same 3 seconds.
      // Otherwise only one value of both were updated yet and coordinates are not yet valid.
      if (Math.abs(latitude.lc - longitude.lc) > 3000) {
        this.log.debug("No update lat = " + latitude.lc + ", long =" + longitude.lc);
        return;
      }
    }

    const latitudeValue = latitude.val;
    const longitudeValue = longitude.val;
    await this.extendObjectAsync(vin + ".position.geohash", {
      type: "state",
      common: {
        name: "Geohash",
        role: "indicator",
        type: "mixed",
        write: false,
        read: true,
      },
      native: {},
    });
    await this.setStateAsync(vin + ".position.geohash", geohash.encode(latitudeValue, longitudeValue), true);
    if (!this.config.reversePos) {
      this.log.debug("reverse pos deactivated");
      return;
    }
    await this.reversePosition(latitudeValue, longitudeValue, vin);
  }
  sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
  }

  async reversePosition(latitudeValue, longitudeValue, vin, retryCount = 0) {
    this.log.debug("reverse pos started");

    request.get(
      {
        url:
          "https://nominatim.openstreetmap.org/reverse?lat=" +
          latitudeValue +
          "&lon=" +
          longitudeValue +
          "&format=json",

        headers: {
          "User-Agent": "ioBroker/vw-connect",
        },
        json: true,
        followAllRedirects: true,
      },
      async (err, resp, body) => {
        this.log.debug("reverse pos received");
        this.log.debug(JSON.stringify(body));
        if (err || (resp && resp.statusCode >= 400) || !body) {
          body && this.log.error(JSON.stringify(body));
          resp && resp.statusCode && this.log.error(resp.statusCode.toString());
          if (err) {
            this.log.error(err.message || err.toString());
          }
          // Retry up to 3 times with increasing delay
          if (retryCount < 3) {
            const delay = (retryCount + 1) * 30000; // 30s, 60s, 90s
            this.log.debug(`Reverse geocoding failed, retry ${retryCount + 1}/3 in ${delay / 1000}s`);
            setTimeout(() => {
              this.reversePosition(latitudeValue, longitudeValue, vin, retryCount + 1);
            }, delay);
          }
          return;
        }
        if (body.display_name) {
          try {
            const timestamp = Date.now();
            const number = body.address.house_number || "";
            const city = body.address.city || body.address.town || body.address.village;
            const fullAdress =
              body.address.road +
              (number == "" ? "" : " ") + // skip blank if house number missing
              number +
              ", " +
              body.address.postcode +
              " " +
              city +
              ", " +
              body.address.country;
            await this.extendObjectAsync(vin + ".position.address.displayName", {
              type: "state",
              common: {
                name: "displayName",
                role: "indicator",
                type: "mixed",
                write: false,
                read: true,
              },
              native: {},
            });
            await this.setStateAsync(vin + ".position.address.displayName", fullAdress, true);
            const keys = Object.keys(body.address);
            for (const keyIndex in keys) {
              const key = keys[keyIndex];
              await this.extendObjectAsync(vin + ".position.address." + key, {
                type: "state",
                common: {
                  name: key,
                  role: "indicator",
                  type: "mixed",
                  write: false,
                  read: true,
                },
                native: {},
              });
              await this.setStateAsync(vin + ".position.address." + key, body.address[key], true);
            }
            this.setOtherStatesInChannelNull(vin + ".position.address", timestamp);
          } catch (err) {
            this.log.error(err);
          }
        } else {
          this.log.error(JSON.stringify(body));
        }
      },
    );
  }
}

// @ts-ignore parent is a valid property on module
if (module.parent) {
  // Export the constructor in compact mode
  /**
   * @param {Partial<ioBroker.AdapterOptions>} [options={}]
   */
  module.exports = (options) => new VwWeconnect(options);
} else {
  // otherwise start the instance directly
  new VwWeconnect();
}

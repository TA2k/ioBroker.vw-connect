"use strict";

const { AsyncLocalStorage } = require("node:async_hooks");
const Json2iob = require("json2iob");

/**
 * Keep json2iob's object creation and enrichment, but publish vehicle readings
 * with their original measurement time in state.ts. Each parse has its own
 * timestamp map, including when vehicle imports overlap.
 *
 * @param {any} adapter ioBroker adapter instance.
 */
function createEuDataActImporter(adapter) {
  const context = new AsyncLocalStorage();
  const forbiddenChars = adapter.FORBIDDEN_CHARS ||
    new RegExp(String.raw`[^._\-/ :!#$%&()+=@^{}|~\p{Ll}\p{Lu}\p{Nd}]+`, "gu");
  const normalizeId = (id) => id.replace(forbiddenChars, "_");

  const write = (method) => (id, value, ack) => {
    const timestamps = context.getStore();
    const key = normalizeId(id);
    if (timestamps && timestamps.has(key)) {
      const ts = timestamps.get(key);
      if (Number.isFinite(ts) && ts > 0) {
        // Clear an earlier quality warning even if the value has not changed.
        return adapter[method](id, { val: value, ack, ts, q: 0 });
      }
      // Unknown/invalid/reconstructed measurement time: use publication time
      // for history compatibility, but mark the reading BAD (0x01). Consumers
      // must not mistake the replacement timestamp for a fresh measurement.
      // Publish value, timestamp and quality atomically, never ts=0 (1970).
      return adapter[method](id, { val: value, ack, ts: Date.now(), q: 0x01 });
    }
    // Package metadata and _meta retain their normal ioBroker publication time.
    return adapter[method](id, value, ack);
  };

  const importer = new Json2iob({
    // Resolve lazily: the importer is created in the adapter constructor,
    // before js-controller has assigned adapter.log.
    get log() {
      return adapter.log;
    },
    FORBIDDEN_CHARS: forbiddenChars,
    extendObjectAsync: adapter.extendObjectAsync.bind(adapter),
    delObjectAsync: adapter.delObjectAsync.bind(adapter),
    setStateAsync: write("setStateAsync"),
    setStateChangedAsync: write("setStateChangedAsync"),
  });

  return {
    parse(path, values, sourceTimestamps, options) {
      const timestamps = new Map();
      const collect = (node, prefix) => {
        for (const [key, value] of Object.entries(node)) {
          const id = `${prefix}.${key}`;
          if (value !== null && typeof value === "object") {
            collect(value, id);
          } else {
            timestamps.set(normalizeId(id), value);
          }
        }
      };
      collect(sourceTimestamps, path);
      return context.run(timestamps, () => importer.parse(path, values, options));
    },
  };
}

module.exports = createEuDataActImporter;

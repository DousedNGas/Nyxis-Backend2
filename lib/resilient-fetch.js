/**
 * Resilient fetch wrapper — retries, timeouts, exponential backoff.
 * Wraps Node 18+ native fetch (global).
 *
 * Usage:
 *   const { rfetch } = require("./lib/resilient-fetch");
 *   const res = await rfetch("https://api.example.com/data", {
 *     headers: { ... },
 *   }, { retries: 3, timeoutMs: 8000, label: "Polymarket" });
 */

const DEFAULT_OPTS = {
  retries:   2,
  timeoutMs: 10000,  // 10 seconds
  backoffMs: 1000,   // initial backoff — doubles each retry
  label:     "",     // for logging
};

async function rfetch(url, fetchOpts = {}, opts = {}) {
  const { retries, timeoutMs, backoffMs, label } = { ...DEFAULT_OPTS, ...opts };
  const tag = label ? `[${label}] ` : "";
  let lastError;

  for (let attempt = 1; attempt <= retries + 1; attempt++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    try {
      const res = await fetch(url, {
        ...fetchOpts,
        signal: controller.signal,
      });
      clearTimeout(timer);

      // Retry on 429 or 5xx — not on 4xx client errors
      if (res.status === 429 || res.status >= 500) {
        lastError = new Error(`${tag}HTTP ${res.status}`);
        if (attempt <= retries) {
          const wait = backoffMs * Math.pow(2, attempt - 1);
          console.warn(`${tag}${res.status} on attempt ${attempt}/${retries + 1} — retrying in ${wait}ms`);
          await sleep(wait);
          continue;
        }
        return res; // exhausted retries — return the failed response so caller can handle
      }

      return res;
    } catch (e) {
      clearTimeout(timer);
      lastError = e;
      const isAbort = e.name === "AbortError";
      const isNetwork = e.message?.includes("fetch") || e.message?.includes("ECONNREFUSED") || e.message?.includes("ENOTFOUND");

      if ((isAbort || isNetwork) && attempt <= retries) {
        const wait = backoffMs * Math.pow(2, attempt - 1);
        console.warn(`${tag}${isAbort ? "Timeout" : "Network error"} on attempt ${attempt}/${retries + 1} — retrying in ${wait}ms`);
        await sleep(wait);
        continue;
      }
      throw e; // non-retryable or exhausted
    }
  }

  throw lastError || new Error(`${tag}rfetch failed after ${retries + 1} attempts`);
}

function sleep(ms) {
  return new Promise(r => setTimeout(r, ms));
}

module.exports = { rfetch };

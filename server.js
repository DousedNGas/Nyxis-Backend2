/**
 * NYXIS — Backend Server
 * Deploy to Railway. Runs 24/7.
 *
 * Behavior:
 *  - Scans markets on an adaptive schedule (night mode overnight, full pipeline during hours)
 *  - Executes trades ONLY during market hours (9:30–16:00 ET, Mon–Fri)
 *  - Exposes REST API for the React frontend
 *
 * Scan modes (auto-selected by time of day):
 *  - full  — 4 analysts + debate + alt data  (~$0.10/scan, 7 AM–6 PM ET weekdays)
 *  - lite  — news + technical only           (~$0.04/scan, auto at 70% daily budget)
 *  - night — technical analyst only          (~$0.01/scan, 6 PM–7 AM ET + weekends/holidays)
 *
 * lib/ utilities (actually imported):
 *  - lib/mutex.js           — Zero-dep async mutex
 *  - lib/resilient-fetch.js — Retry/timeout wrapper for fetch
 *  - lib/validators.js      — Structured JSON parsing + validation for Claude responses
 */

const express    = require("express");
const cors       = require("cors");
const crypto     = require("crypto");
const fs         = require("fs");
const Anthropic  = require("@anthropic-ai/sdk");
const Alpaca     = require("@alpacahq/alpaca-trade-api");
const Bottleneck = require("bottleneck");

// ── LIB MODULES (Grok fix #1–#4) ────────────────────────────────────────────
const { Mutex }                    = require("./lib/mutex");
const { rfetch }                   = require("./lib/resilient-fetch");
const { parseAndValidateSignals, parseDebateResponse, parseRiskResponse } = require("./lib/validators");

// Mutexes — prevent overlapping scan/trade cycles (Grok fix #3)
const scanMutex  = new Mutex();
const tradeMutex = new Mutex();

const app = express();

// ── SECURITY: Body size limit — prevents oversized payload attacks ────────────
app.use(express.json({ limit: "10kb" }));

// ── SECURITY: HTTP hardening headers (Helmet equivalent, zero dependencies) ──
// These headers defend against XSS, clickjacking, MIME sniffing, and info leaks.
app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");       // block MIME sniffing
  res.setHeader("X-Frame-Options", "DENY");                 // prevent clickjacking
  res.setHeader("X-XSS-Protection", "0");                   // disable legacy XSS auditor (CSP handles it)
  res.setHeader("Referrer-Policy", "no-referrer");           // don't leak URLs in referrer
  res.setHeader("X-Permitted-Cross-Domain-Policies", "none");
  res.removeHeader("X-Powered-By");                          // hide Express fingerprint
  // CSP: only allow same-origin scripts and styles, block inline unless hashed
  res.setHeader("Content-Security-Policy",
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'"
  );
  // HSTS: tell browsers to only use HTTPS (1 year, include subdomains)
  if (req.secure || req.headers["x-forwarded-proto"] === "https") {
    res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  }
  next();
});

// ── CONFIG ────────────────────────────────────────────────────────────────────
const PORT               = process.env.PORT || 3001;
const ANTHROPIC_API_KEY  = process.env.ANTHROPIC_API_KEY;
const ALPACA_KEY         = process.env.ALPACA_KEY         || null;
const ALPACA_SECRET      = process.env.ALPACA_SECRET      || null;
const DASHBOARD_SECRET   = process.env.DASHBOARD_SECRET;
const ALLOWED_ORIGIN     = process.env.ALLOWED_ORIGIN     || null;
const VAPID_PUBLIC_KEY   = process.env.VAPID_PUBLIC_KEY   || null;
const VAPID_PRIVATE_KEY  = process.env.VAPID_PRIVATE_KEY  || null;
const VAPID_EMAIL        = process.env.VAPID_EMAIL        || "mailto:admin@nyxis.app";
const RISK_LEVEL = ["conservative", "moderate", "aggressive"].includes(process.env.RISK_LEVEL)
  ? process.env.RISK_LEVEL
  : "moderate";
const PAPER      = process.env.PAPER      !== "false";
const AUTOSTART  = process.env.AUTOSTART  === "true"; // auto-start agent on boot if keys are configured

if (!DASHBOARD_SECRET) {
  console.warn("⚠️  WARNING: DASHBOARD_SECRET is not set. All endpoints are unprotected!");
}

// Fix 5: Validate required env vars at startup — fail loudly rather than
// running silently with no AI capability.
const MISSING = [];
if (!ANTHROPIC_API_KEY)  MISSING.push("ANTHROPIC_API_KEY");
if (!DASHBOARD_SECRET)   MISSING.push("DASHBOARD_SECRET");
if (MISSING.length > 0) {
  console.error(`\n❌  FATAL: Missing required environment variable(s): ${MISSING.join(", ")}`);
  console.error("   Set these in Railway → Variables before deploying.\n");
  // Don't exit — let the server start so /health still responds.
  // But the agent will refuse to start without ANTHROPIC_API_KEY.
}

// ── SECURITY: CORS — lock to your Vercel domain in production ─────────────────
// If DASHBOARD_SECRET is set (= production), ALLOWED_ORIGIN is REQUIRED.
// Without it, cross-origin requests are rejected — no silent fallthrough.
app.use(cors({
  origin: (origin, cb) => {
    // Allow requests with no origin (Railway health checks, curl, server-to-server)
    if (!origin) return cb(null, true);
    // If ALLOWED_ORIGIN is set, enforce it strictly
    if (ALLOWED_ORIGIN) {
      if (origin === ALLOWED_ORIGIN) return cb(null, true);
      return cb(new Error(`CORS: origin ${origin} not allowed`));
    }
    // Production without ALLOWED_ORIGIN = misconfiguration — BLOCK, don't warn-and-allow
    if (DASHBOARD_SECRET) {
      console.error(`🚫 CORS BLOCKED: ${origin} — set ALLOWED_ORIGIN in Railway to allow your frontend`);
      return cb(new Error("CORS: ALLOWED_ORIGIN not configured — set it in Railway Variables"));
    }
    // Dev mode (no DASHBOARD_SECRET) — allow everything
    cb(null, true);
  },
  methods: ["GET", "POST", "OPTIONS"],
  allowedHeaders: ["Content-Type", "x-dashboard-secret", "x-live-mode-confirm"],
}));

// ── SECURITY: Auth rate limiter — brute-force protection ─────────────────────
// Tracks failed auth attempts per IP. After 5 failures, blocks that IP for
// 15 minutes. Uses an in-memory map (acceptable for single-instance Railway
// deploy; resets on redeploy which is fine — attackers can't bank attempts).
const authFailures = new Map(); // ip → { count, blockedUntil }
const AUTH_MAX_FAILURES  = 5;
const AUTH_BLOCK_MS      = 15 * 60 * 1000; // 15 minutes

function checkAuthRateLimit(ip) {
  const now = Date.now();
  const rec = authFailures.get(ip);
  if (!rec) return { blocked: false };
  if (rec.blockedUntil && now < rec.blockedUntil) {
    const remainSec = Math.ceil((rec.blockedUntil - now) / 1000);
    return { blocked: true, remainSec };
  }
  // Block expired — reset
  if (rec.blockedUntil && now >= rec.blockedUntil) {
    authFailures.delete(ip);
  }
  return { blocked: false };
}

function recordAuthFailure(ip) {
  const now = Date.now();
  const rec = authFailures.get(ip) || { count: 0, blockedUntil: null };
  rec.count += 1;
  if (rec.count >= AUTH_MAX_FAILURES) {
    rec.blockedUntil = now + AUTH_BLOCK_MS;
    console.warn(`🔒 Auth: IP ${ip} blocked for 15 min after ${rec.count} failed attempts`);
  }
  authFailures.set(ip, rec);
}

function recordAuthSuccess(ip) {
  authFailures.delete(ip); // clear on success
}

// Periodically clean up expired entries (hourly) to avoid memory growth
setInterval(() => {
  const now = Date.now();
  for (const [ip, rec] of authFailures.entries()) {
    if (!rec.blockedUntil || now >= rec.blockedUntil) authFailures.delete(ip);
  }
}, 60 * 60 * 1000);

// ── SECURITY: Auth middleware — protects all routes except /health ─────────────
// Secret ONLY accepted in the x-dashboard-secret header — never in query params.
// Query param auth was removed: secrets in URLs leak via access logs, browser
// history, referrer headers, and proxy/CDN logs.
function requireAuth(req, res, next) {
  if (!DASHBOARD_SECRET) return next(); // skip if secret not configured (dev only)

  const ip = req.headers["x-forwarded-for"]?.split(",")[0]?.trim() || req.socket.remoteAddress || "unknown";

  // Check rate limit before comparing secret
  const { blocked, remainSec } = checkAuthRateLimit(ip);
  if (blocked) {
    return res.status(429).json({
      ok: false,
      error: `Too many failed attempts. Try again in ${remainSec} seconds.`,
    });
  }

  const token = req.headers["x-dashboard-secret"] || "";
  // Timing-safe comparison prevents character-by-character secret extraction
  const a = Buffer.from(token);
  const b = Buffer.from(DASHBOARD_SECRET);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    recordAuthFailure(ip);
    return res.status(401).json({ ok: false, error: "Unauthorized" });
  }

  recordAuthSuccess(ip);
  next();
}

// ── WEB PUSH NOTIFICATIONS ────────────────────────────────────────────────────
// VAPID keys are auto-generated on first startup if not set as env vars.
// Persisted to /tmp/nyxis-vapid.json — survive Railway restarts.
// Zero manual setup required.

const webpush  = require("web-push");

function loadOrGenerateVapid() {
  // 1. Prefer env vars (set by user for production)
  if (VAPID_PUBLIC_KEY && VAPID_PRIVATE_KEY) {
    return { publicKey: VAPID_PUBLIC_KEY, privateKey: VAPID_PRIVATE_KEY };
  }
  // 2. Load persisted auto-generated keys (encrypted at rest if DASHBOARD_SECRET is set)
  try {
    if (fs.existsSync(VAPID_PATH)) {
      const saved = JSON.parse(fs.readFileSync(VAPID_PATH, "utf8"));
      let pub  = saved.publicKey;
      let priv = saved.privateKey;
      // Decrypt if keys were encrypted
      if (saved._encrypted && DASHBOARD_SECRET) {
        priv = decryptValue(priv);
      }
      if (pub && priv) {
        console.log("Loaded auto-generated VAPID keys from disk");
        return { publicKey: pub, privateKey: priv };
      }
    }
  } catch (e) { console.warn("Could not load VAPID keys:", e.message); }
  // 3. Generate fresh keys and persist them (encrypt private key at rest)
  try {
    const keys = webpush.generateVAPIDKeys();
    const persisted = {
      publicKey:  keys.publicKey,
      privateKey: DASHBOARD_SECRET ? encryptValue(keys.privateKey) : keys.privateKey,
      _encrypted: !!DASHBOARD_SECRET,
    };
    fs.writeFileSync(VAPID_PATH, JSON.stringify(persisted), "utf8");
    console.log("✅ Auto-generated VAPID keys — push notifications ready (private key encrypted at rest)");
    return keys;
  } catch (e) {
    console.warn("Could not generate VAPID keys:", e.message);
    return null;
  }
}

// Store push subscriptions in memory (persisted to disk)
let pushSubscriptions = [];

function loadSubscriptions() {
  try {
    // fs already required at top
    if (fs.existsSync(SUBS_PATH)) {
      pushSubscriptions = JSON.parse(fs.readFileSync(SUBS_PATH, "utf8"));
      console.log(`Loaded ${pushSubscriptions.length} push subscription(s)`);
    }
  } catch (e) { console.warn("Could not load subscriptions:", e.message); }
}

function saveSubscriptions() {
  try {
    // fs already required at top
    fs.writeFileSync(SUBS_PATH, JSON.stringify(pushSubscriptions), "utf8");
  } catch (e) { console.warn("Could not save subscriptions:", e.message); }
}

// NOTE: loadSubscriptions() is called after vapidKeys is initialized (see below line 297)

async function sendAlert(title, message, priority = "high") {
  if (!vapidKeys || pushSubscriptions.length === 0) return;
  const payload = JSON.stringify({ title, message, priority });
  const dead    = [];

  await Promise.allSettled(
    pushSubscriptions.map(async (sub, i) => {
      try {
        await webpush.sendNotification(sub, payload);
      } catch (e) {
        if (e.statusCode === 404 || e.statusCode === 410) dead.push(i);
        else console.warn("Push send failed:", e.message);
      }
    })
  );

  if (dead.length > 0) {
    pushSubscriptions = pushSubscriptions.filter((_, i) => !dead.includes(i));
    saveSubscriptions();
  }
}
// Alpaca allows 200 req/min. We cap at 180. Bottleneck queues automatically.
// highWaterMark + BLOCK strategy drops new jobs if queue > 20 deep
// (prevents unbounded queue buildup during error storms)
const alpacaLimiter = new Bottleneck({
  reservoir:                180,
  reservoirRefreshAmount:   180,
  reservoirRefreshInterval: 60 * 1000,
  maxConcurrent:            5,
  minTime:                  350,
  highWaterMark:            20,       // max jobs waiting in queue
  strategy:                 Bottleneck.strategy.BLOCK, // drop new jobs if queue full
});

// Wrap every Alpaca API call through the limiter with automatic 429 retry
async function alpacaCall(fn, retries = 3) {
  for (let attempt = 1; attempt <= retries; attempt++) {
    try {
      return await alpacaLimiter.schedule(fn);
    } catch (e) {
      const is429 = e?.statusCode === 429 || e?.message?.includes("429") || e?.message?.includes("rate limit");
      if (is429 && attempt < retries) {
        const wait = attempt * 2000; // 2s, 4s backoff
        log(`Alpaca 429 rate limit hit — retrying in ${wait / 1000}s (attempt ${attempt}/${retries})`, "error");
        await new Promise(r => setTimeout(r, wait));
        continue;
      }
      throw e; // re-throw non-429 or exhausted retries
    }
  }
}

alpacaLimiter.on("depleted", () => {
  log("⚠️ Alpaca rate limit reservoir depleted — queuing until refill", "error");
});

alpacaLimiter.on("error", (e) => {
  log(`Alpaca limiter error: ${e.message}`, "error");
});

const RISK_CONFIG = {
  conservative: { pct: 0.01, minConf: 80, maxPositions: 3, maxSectorPct: 0.4, takeProfitPct: 0.06 },
  moderate:     { pct: 0.03, minConf: 70, maxPositions: 5, maxSectorPct: 0.5, takeProfitPct: 0.10 },
  aggressive:   { pct: 0.06, minConf: 60, maxPositions: 8, maxSectorPct: 0.6, takeProfitPct: 0.15 },
};

// Sector concentration maps — prevents over-exposure to any single sector
const SECTOR_TICKERS = {
  tech:        new Set(["NVDA","MSFT","AAPL","GOOGL","GOOG","META","AMZN","TSLA","AMD","INTC","CRM","ORCL","ADBE","NFLX","QCOM","AVGO","TXN","MU","AMAT","LRCX","KLAC"]),
  financials:  new Set(["JPM","BAC","WFC","GS","MS","C","BLK","AXP","V","MA","COF","USB","PNC","SCHW","BK"]),
  energy:      new Set(["XOM","CVX","COP","SLB","EOG","PXD","MPC","PSX","VLO","HAL","DVN","OXY","HES"]),
  healthcare:  new Set(["UNH","JNJ","PFE","ABBV","LLY","MRK","ABT","TMO","DHR","AMGN","BMY","MDT","ISRG","GILD","CVS"]),
  consumer:    new Set(["WMT","HD","MCD","NKE","SBUX","TGT","LOW","COST","TJX","YUM","CMG","EBAY","ETSY"]),
  industrials: new Set(["BA","HON","CAT","GE","MMM","RTX","LMT","UPS","FDX","DE","EMR","ETN","PH","ITW"]),
};



// Fix 7: Liquidity gate — blocks illiquid stocks using bid-ask spread percentage.
// A wide spread (>1.5%) means poor fills and hidden cost. Falls back to a $1 floor
// as a last resort if the quote is unavailable.
const MIN_STOCK_PRICE    = 1.00;  // hard floor — OTC penny stocks
const MAX_SPREAD_PCT     = 0.015; // 1.5% max bid-ask spread — tighter than the old $5 cutoff

async function checkLiquidity(ticker) {
  try {
    const alpaca = getAlpaca();
    // getLatestQuotes returns NBBO — national best bid/offer
    const qmap  = await alpacaCall(() => alpaca.getLatestQuotes([ticker], { feed: "iex" }));
    const quote = qmap?.[ticker] || qmap?.get?.(ticker);
    const bid   = parseFloat(quote?.bp || quote?.BidPrice  || 0);
    const ask   = parseFloat(quote?.ap || quote?.AskPrice  || 0);
    const mid   = (bid + ask) / 2;

    if (mid <= 0) return { ok: false, reason: `no quote for ${ticker}` };
    if (mid < MIN_STOCK_PRICE) return { ok: false, reason: `price $${mid.toFixed(2)} below $${MIN_STOCK_PRICE} floor` };

    if (bid > 0 && ask > 0) {
      const spreadPct = (ask - bid) / mid;
      if (spreadPct > MAX_SPREAD_PCT) {
        return { ok: false, reason: `spread ${(spreadPct * 100).toFixed(2)}% exceeds ${(MAX_SPREAD_PCT * 100).toFixed(1)}% limit (bid $${bid.toFixed(2)} / ask $${ask.toFixed(2)})` };
      }
    }
    return { ok: true, mid, bid, ask };
  } catch (e) {
    // Quote unavailable — fall back to price floor only
    return { ok: true, reason: "quote unavailable — skipping spread check" };
  }
}

// Liquid large-caps scanned by the technical analyst on every cycle
const TECH_WATCHLIST = [
  "SPY","QQQ","AAPL","MSFT","NVDA","META","GOOGL","AMZN","TSLA","AMD",
  "JPM","BAC","XOM","UNH","JNJ","V","MA","COST","HD","AVGO",
];

const TRADE_INTERVAL_MS  = 30 * 60 * 1000;
const SIGNAL_EXPIRY_MS   = 24 * 60 * 60 * 1000; // default fallback

// Type-aware TTLs — news goes stale in hours; fundamentals hold for days
const SIGNAL_EXPIRY_BY_TYPE = {
  news:        4  * 60 * 60 * 1000,  // 4h
  technical:   8  * 60 * 60 * 1000,  // 8h
  sentiment:   6  * 60 * 60 * 1000,  // 6h
  fundamental: 48 * 60 * 60 * 1000,  // 48h
};

// ── SELF-FUNDING SCAN TIERS ───────────────────────────────────────────────────
// Scan frequency scales up automatically as cumulative realized profits grow.
// The app earns its own API budget before unlocking faster scanning.
//
// Tier 0  $0    profit → 3 scans/day   (~$3/mo Claude cost)
// Tier 1  $10+  profit → 8 scans/day   (~$8/mo)
// Tier 2  $30+  profit → 18 scans/day  (~$18/mo)
// Tier 3  $75+  profit → 28 scans/day  (~$28/mo — full adaptive)
//
// Within each tier, intervals still vary by time of day (market vs overnight).
// Multiplier scales the base interval: higher tier = shorter intervals.

const SCAN_TIERS = [
  { minProfit:  0, label: "Bootstrapping", multiplier: 6.0 }, // ~3 scans/day
  { minProfit: 10, label: "Breaking even",  multiplier: 2.5 }, // ~8 scans/day
  { minProfit: 30, label: "Self-funded",    multiplier: 1.2 }, // ~18 scans/day
  { minProfit: 75, label: "Full speed",     multiplier: 1.0 }, // ~28 scans/day (full adaptive)
];

function getCurrentTier() {
  const profit = state.taxSummary?.realizedPL || 0;
  // Walk tiers in reverse — pick the highest tier whose threshold is met
  for (let i = SCAN_TIERS.length - 1; i >= 0; i--) {
    if (profit >= SCAN_TIERS[i].minProfit) return SCAN_TIERS[i];
  }
  return SCAN_TIERS[0];
}

function getScanIntervalMs() {
  const et   = new Date(new Date().toLocaleString("en-US", { timeZone: "America/New_York" }));
  const day  = et.getDay();
  const mins = et.getHours() * 60 + et.getMinutes();
  const tier = getCurrentTier();

  // Base intervals (at full-speed tier 3)
  let baseMs;
  if (day === 0 || day === 6)                             baseMs = 3  * 60 * 60 * 1000; // weekend: 3hr
  else if (mins >= 9 * 60 && mins < 16 * 60 + 30)        baseMs = 30 * 60 * 1000;       // market hours: 30min
  else if (mins >= 7 * 60 && mins < 9 * 60)              baseMs = 45 * 60 * 1000;       // pre-market: 45min
  else                                                    baseMs = 3  * 60 * 60 * 1000;  // overnight: 3hr (night mode)

  return Math.round(baseMs * tier.multiplier);
}

// ── PERSISTENCE PATHS — must be defined before loadPersisted* is called ───────
// Fix 4: Use DATA_DIR env var to support Railway persistent Volume.
// Without a Volume, /tmp is wiped on every redeploy — losing all trade history,
// PDT records, VAPID keys, and agent memory. Set DATA_DIR to your Volume mount
// path (e.g. /mnt/nyxis-data) in Railway to make all data survive deploys.
const DATA_DIR        = (process.env.DATA_DIR || "/tmp").replace(/\/$/, "");
const STATE_PATH      = `${DATA_DIR}/nyxis-state.json`;
const CONFIG_PATH     = `${DATA_DIR}/nyxis-config.json`;
const SUBS_PATH       = `${DATA_DIR}/nyxis-subscriptions.json`;
const VAPID_PATH      = `${DATA_DIR}/nyxis-vapid.json`;
const DECISION_LOG_PATH = `${DATA_DIR}/nyxis-decisions.log`;
const WAL_PATH          = `${DATA_DIR}/nyxis-wal.json`;  // Grok fix #6: write-ahead log

// Initialize VAPID now that VAPID_PATH is defined
const vapidKeys = loadOrGenerateVapid();
if (vapidKeys) {
  webpush.setVapidDetails(VAPID_EMAIL, vapidKeys.publicKey, vapidKeys.privateKey);
  loadSubscriptions(); // moved here — vapidKeys must exist before loading subs
} else {
  console.warn("⚠️  Push notifications unavailable — VAPID setup failed");
}

// Load persisted data before building state — both are needed inside the state object literal
const savedConfig = loadPersistedConfig();
const savedState  = loadPersistedState();

// ── STATE ─────────────────────────────────────────────────────────────────────
let state = {
  running:      false,
  marketOpen:   false,
  signals:      [],
  agentLog:     [],
  portfolio:    null,
  positions:    [],
  cycleCounts:  { scan: 0, trade: 0 },
  nextScan:     null,
  nextTrade:    null,
  lastUpdated:  null,
  regime:       "unknown",

  // ── HARD STOPS ──────────────────────────────────────────────────────────────
  hardStop: {
    active:          false,
    reason:          null,
    dayOpenValue:    savedState?.hardStop?.dayOpenValue || null, // Fix 3: survive restarts
    dailyLossLimit:  0.03,
  },

  // ── TRADE COOLDOWN ───────────────────────────────────────────────────────────
  // Prevents re-buying same ticker within 2 hours of a trade (noise filter)
  recentTrades: {},           // { [ticker]: ISO timestamp of last trade }

  taxSummary: {
    realizedPL:       0,
    shortTermGains:   0,
    longTermGains:    0,
    estimatedTaxBill: 0,
    trades:           [],
  },

  // ── SELF-FUNDING TIER ────────────────────────────────────────────────────────
  scanTier: savedState?.scanTier || "Bootstrapping",

  // ── PDT (Pattern Day Trader) TRACKING ────────────────────────────────────────
  // Tracks same-day round trips per ticker to avoid PDT rule violation.
  // A "day trade" = buy and sell same ticker on same calendar day.
  // PDT rule: 4+ day trades in 5 business days → account restricted 90 days.
  // Only applies to accounts under $25,000.
  dayTrades: [],   // [{ ticker, date }] — one entry per completed day trade

  // ── OPEN ORDERS ──────────────────────────────────────────────────────────────
  pendingOrders: [], // [{ id, ticker, side, qty, limitPrice, placedAt }]

  // ── FIX 9: CACHED PERFORMANCE METRICS ───────────────────────────────────────
  performanceCache: null, // computed on trade close, not on every /status poll

  // ── FIX 5: TRAILING STOP HIGH-WATER MARKS ───────────────────────────────────
  positionHighWater: savedState?.positionHighWater || {},

  // ── LAYERED MEMORY ───────────────────────────────────────────────────────────
  memory: savedState?.memory || {
    regimeWinRates:   {},
    losingPatterns:   [],
    sectorReturns:    {},
    reflections:      [],
  },

  // ── USER PROFILE (item 12) ────────────────────────────────────────────────────
  userProfile: savedState?.userProfile || {
    moneyMeaning:  null,  // "afford-to-lose"|"savings"|"primary"
    onboarded:     false,
  },

  // ── SIGNAL ANOMALY COUNTER (item 8) ──────────────────────────────────────────
  signalHealth: {
    parseFailStreak: 0,   // consecutive scan cycles with 0 parseable signals
    lastAlertSent:   null,
  },

  // ── PAPER SUMMARY SNAPSHOT (item 6) ──────────────────────────────────────────
  // Frozen when user switches to live — gives baseline to compare against
  paperSummary: savedState?.paperSummary || null,

  // ── EQUITY CURVE — daily snapshots for charting portfolio vs S&P 500 ────────
  equityCurve: savedState?.equityCurve || [],
  // [{date, value, spyPrice}]
};

// Restore persisted state
if (savedState) {
  if (savedState.taxSummary)        state.taxSummary        = savedState.taxSummary;
  if (savedState.cycleCounts)       state.cycleCounts       = savedState.cycleCounts;
  if (savedState.recentTrades)      state.recentTrades      = savedState.recentTrades;
  if (savedState.dayTrades)         state.dayTrades         = savedState.dayTrades;
  if (savedState.performanceCache)  state.performanceCache  = savedState.performanceCache;
  if (savedState.hardStop?.active)  state.hardStop.active   = savedState.hardStop.active;
  if (savedState.hardStop?.reason)  state.hardStop.reason   = savedState.hardStop.reason;
  if (savedState.memory)            state.memory            = savedState.memory;
  if (savedState.userProfile)       state.userProfile       = savedState.userProfile;
  if (savedState.paperSummary)      state.paperSummary      = savedState.paperSummary;
  if (savedState.equityCurve)       state.equityCurve       = savedState.equityCurve;
}

let scanTimer  = null;
let tradeTimer = null;

// ── FIX 1: STATE PERSISTENCE ──────────────────────────────────────────────────
// Saves taxSummary, cycleCounts, scanTier, recentTrades to disk.
// Survives Railway restarts — scan tier and P&L history never reset.

function persistState() {
  try {
    // fs already required at top
    const snapshot = {
      taxSummary:        state.taxSummary,
      cycleCounts:       state.cycleCounts,
      scanTier:          state.scanTier,
      recentTrades:      state.recentTrades,
      dayTrades:         state.dayTrades,
      performanceCache:  state.performanceCache,
      positionHighWater: state.positionHighWater,
      memory:            state.memory,
      userProfile:       state.userProfile,
      paperSummary:      state.paperSummary,
      equityCurve:       (state.equityCurve || []).slice(-90), // keep last 90 days
      hardStop: {
        active:       state.hardStop.active,
        reason:       state.hardStop.reason,
        dayOpenValue: state.hardStop.dayOpenValue, // Fix 3: survives restart
      },
    };
    fs.writeFileSync(STATE_PATH, JSON.stringify(snapshot), "utf8");
  } catch (e) { console.warn("Could not persist state:", e.message); }
}

function loadPersistedState() {
  try {
    // fs already required at top
    if (fs.existsSync(STATE_PATH)) {
      const s = JSON.parse(fs.readFileSync(STATE_PATH, "utf8"));
      console.log(`Loaded persisted state — realized P&L: $${s.taxSummary?.realizedPL?.toFixed(2) || "0"}`);
      return s;
    }
  } catch (e) { console.warn("Could not load persisted state:", e.message); }
  return null;
}

// ── FIX 2: NYSE MARKET HOLIDAYS ───────────────────────────────────────────────
// Markets are closed on these dates regardless of weekday.
// Update annually — format: "YYYY-MM-DD" in ET timezone.
const NYSE_HOLIDAYS = new Set([
  // 2025
  "2025-01-01","2025-01-20","2025-02-17","2025-04-18",
  "2025-05-26","2025-06-19","2025-07-04","2025-09-01",
  "2025-11-27","2025-12-25",
  // 2026
  "2026-01-01","2026-01-19","2026-02-16","2026-04-03",
  "2026-05-25","2026-06-19","2026-07-03","2026-09-07",
  "2026-11-26","2026-12-25",
]);

function isMarketHours() {
  const now = new Date();
  const et  = new Date(now.toLocaleString("en-US", { timeZone: "America/New_York" }));
  const day  = et.getDay();
  if (day === 0 || day === 6) return false;
  // Use ET local date components — toISOString() returns UTC which can be a different date
  const mm     = String(et.getMonth() + 1).padStart(2, "0");
  const dd     = String(et.getDate()).padStart(2, "0");
  const dateStr = `${et.getFullYear()}-${mm}-${dd}`;
  if (NYSE_HOLIDAYS.has(dateStr)) return false;
  const mins = et.getHours() * 60 + et.getMinutes();
  return mins >= 9 * 60 + 30 && mins < 16 * 60;
}

// Off-hours = outside the 7 AM – 6 PM ET window (covers pre/post-market buffer)
// Also treats NYSE holidays as off-hours — no point running full pipeline on a closed day.
// Night mode auto-engages here: only technical analyst runs, no debate/risk-mgr
function isOffHours() {
  const et   = new Date(new Date().toLocaleString("en-US", { timeZone: "America/New_York" }));
  const day  = et.getDay();
  if (day === 0 || day === 6) return true; // weekends always off-hours
  const mm      = String(et.getMonth() + 1).padStart(2, "0");
  const dd      = String(et.getDate()).padStart(2, "0");
  const dateStr = `${et.getFullYear()}-${mm}-${dd}`;
  if (NYSE_HOLIDAYS.has(dateStr)) return true; // NYSE holiday — treat as off-hours
  const mins = et.getHours() * 60 + et.getMinutes();
  return mins < 7 * 60 || mins >= 18 * 60; // before 7 AM or after 6 PM ET
}

function etTimeString() {
  return new Date().toLocaleTimeString("en-US", {
    timeZone: "America/New_York",
    hour12: false,
    hour: "2-digit", minute: "2-digit", second: "2-digit"
  });
}

function log(msg, type = "info") {
  const entry = { id: Date.now() + Math.random(), msg, type, time: etTimeString() };
  state.agentLog = [entry, ...state.agentLog].slice(0, 100);
  console.log(`[${entry.time}] [${type.toUpperCase()}] ${msg}`);
}

// ── RUNTIME CONFIG (overrides env vars if set via UI) ─────────────────────────
// Keys are persisted to /tmp/nyxis-config.json so they survive Railway restarts

function loadPersistedConfig() {
  try {
    // fs already required at top
    if (fs.existsSync(CONFIG_PATH)) {
      const saved = JSON.parse(fs.readFileSync(CONFIG_PATH, "utf8"));
      // Decrypt API keys if they were encrypted
      if (saved._encrypted) {
        saved.alpacaKey    = decryptValue(saved.alpacaKey);
        saved.alpacaSecret = decryptValue(saved.alpacaSecret);
        delete saved._encrypted;
      }
      console.log("Loaded persisted config from disk");
      return saved;
    }
  } catch (e) {
    console.warn("Could not load persisted config:", e.message);
  }
  return null;
}

// Simple symmetric encryption for API keys at rest — uses DASHBOARD_SECRET as passphrase
function encryptValue(text) {
  if (!DASHBOARD_SECRET || !text) return text;
  try {
    const key = crypto.scryptSync(DASHBOARD_SECRET, "nyxis-salt", 32);
    const iv  = crypto.randomBytes(16);
    const cipher = crypto.createCipheriv("aes-256-cbc", key, iv);
    const enc = Buffer.concat([cipher.update(text, "utf8"), cipher.final()]);
    return iv.toString("hex") + ":" + enc.toString("hex");
  } catch { return text; }
}

function decryptValue(text) {
  if (!DASHBOARD_SECRET || !text || !text.includes(":")) return text;
  try {
    const key = crypto.scryptSync(DASHBOARD_SECRET, "nyxis-salt", 32);
    const [ivHex, encHex] = text.split(":");
    const decipher = crypto.createDecipheriv("aes-256-cbc", key, Buffer.from(ivHex, "hex"));
    return Buffer.concat([decipher.update(Buffer.from(encHex, "hex")), decipher.final()]).toString("utf8");
  } catch { return text; }
}

function persistConfig(cfg) {
  try {
    // fs already required at top
    // Encrypt sensitive keys before writing to disk
    const safe = {
      ...cfg,
      alpacaKey:    encryptValue(cfg.alpacaKey),
      alpacaSecret: encryptValue(cfg.alpacaSecret),
      _encrypted:   !!DASHBOARD_SECRET,
    };
    fs.writeFileSync(CONFIG_PATH, JSON.stringify(safe), "utf8");
  } catch (e) {
    console.warn("Could not persist config:", e.message);
  }
}

let runtimeConfig = {
  alpacaKey:    savedConfig?.alpacaKey    || ALPACA_KEY    || null,
  alpacaSecret: savedConfig?.alpacaSecret || ALPACA_SECRET || null,
  riskLevel:    savedConfig?.riskLevel    || RISK_LEVEL,
  paper:        savedConfig?.paper        ?? PAPER,
};

// Cached Alpaca client — avoids creating a new instance on every call.
// Invalidated automatically when keys or paper mode change via /configure.
let _alpacaClient    = null;
let _alpacaClientKey = "";  // fingerprint: "key|secret|paper"

function getAlpaca() {
  const fingerprint = `${runtimeConfig.alpacaKey}|${runtimeConfig.alpacaSecret}|${runtimeConfig.paper}`;
  if (_alpacaClient && _alpacaClientKey === fingerprint) return _alpacaClient;
  _alpacaClient = new Alpaca({
    keyId:     runtimeConfig.alpacaKey,
    secretKey: runtimeConfig.alpacaSecret,
    paper:     runtimeConfig.paper,
  });
  _alpacaClientKey = fingerprint;
  return _alpacaClient;
}

async function refreshPortfolio() {
  try {
    const alpaca = getAlpaca();
    const [account, positions] = await Promise.all([
      alpacaCall(() => alpaca.getAccount()),
      alpacaCall(() => alpaca.getPositions()),
    ]);
    state.portfolio   = account;
    state.positions   = positions;
    state.lastUpdated = new Date().toISOString();
  } catch (e) {
    log(`Portfolio refresh failed: ${e.message}`, "error");
  }
}

// ── EQUITY CURVE SNAPSHOT — one per day for charting ──────────────────────────
async function snapshotEquityCurve() {
  const today = new Date().toISOString().slice(0, 10);
  const last = state.equityCurve[state.equityCurve.length - 1];
  if (last?.date === today) return; // already snapped today

  const val = parseFloat(state.portfolio?.portfolio_value || 0);
  if (val === 0) return;

  // Fetch SPY close for benchmark comparison
  let spyPrice = null;
  try {
    const alpaca = getAlpaca();
    const tmap   = await alpacaCall(() => alpaca.getLatestTrades(["SPY"], { feed: "iex" }));
    const lt     = tmap?.["SPY"] || tmap?.get?.("SPY");
    spyPrice     = parseFloat(lt?.p || lt?.price || 0);
  } catch {}

  state.equityCurve.push({ date: today, value: val, spyPrice });
  if (state.equityCurve.length > 90) state.equityCurve = state.equityCurve.slice(-90);
}

// ── ANALYST SCOREBOARD — per-analyst-type win/loss and P&L ───────────────────
function computeAnalystStats() {
  const trades = state.taxSummary?.trades || [];
  const sells  = trades.filter(t => t.side === "sell" && t.closed);
  const stats  = {}; // { "news": { wins, losses, pl, trades }, ... }
  const matchedBuyIndices = new Set(); // track which buys we've already paired

  for (const sell of sells) {
    // Match sell to the earliest unpaired closed buy for this ticker
    const buyIdx = trades.findIndex((b, i) =>
      !matchedBuyIndices.has(i) && b.ticker === sell.ticker && b.side === "buy" && b.closed && new Date(b.date) < new Date(sell.date)
    );
    if (buyIdx === -1) continue;
    matchedBuyIndices.add(buyIdx);
    const buy = trades[buyIdx];
    const pl = sell.notional - buy.notional;
    const win = pl > 0;
    const types = buy.signalTypes?.length ? buy.signalTypes : ["unknown"];
    for (const t of types) {
      if (!stats[t]) stats[t] = { wins: 0, losses: 0, pl: 0, trades: 0 };
      stats[t].trades++;
      stats[t].pl += pl;
      if (win) stats[t].wins++; else stats[t].losses++;
    }
  }

  // Sort by P&L descending
  return Object.entries(stats)
    .map(([type, s]) => ({ type, ...s, winRate: s.trades > 0 ? Math.round((s.wins / s.trades) * 100) : 0 }))
    .sort((a, b) => b.pl - a.pl);
}

// ── ITEM 2: REGIME DETECTION ──────────────────────────────────────────────────
// Runs once per day — regime doesn't change on 15-min intervals
let lastRegimeDate = null;

async function detectMarketRegime() {
  const todayStr = new Date().toISOString().slice(0, 10);
  if (lastRegimeDate === todayStr && state.regime !== "unknown") {
    return state.regime; // already detected today — skip
  }

  try {
    const alpaca   = getAlpaca();
    const start    = new Date();
    start.setDate(start.getDate() - 35);
    const startStr = start.toISOString().slice(0, 10);

    // Fetch SPY (trend + vol), VIXY (fear proxy), XLK/XLF (sector rotation) in parallel
    const [spyGen, vixyGen, xlkGen, xlfGen] = await Promise.all([
      alpacaCall(() => alpaca.getBarsV2("SPY",  { timeframe: "1Day", start: startStr, limit: 20, feed: "iex" })),
      alpacaCall(() => alpaca.getBarsV2("VIXY", { timeframe: "1Day", start: startStr, limit: 10, feed: "iex" })).catch(() => null),
      alpacaCall(() => alpaca.getBarsV2("XLK",  { timeframe: "1Day", start: startStr, limit: 10, feed: "iex" })).catch(() => null),
      alpacaCall(() => alpaca.getBarsV2("XLF",  { timeframe: "1Day", start: startStr, limit: 10, feed: "iex" })).catch(() => null),
    ]);

    const spyPrices = [];
    for await (const bar of spyGen) spyPrices.push(bar.c);
    if (spyPrices.length < 10) return "unknown";

    // SPY trend: 5-day avg vs prior 5-day avg
    const recent     = spyPrices.slice(-5);
    const earlier    = spyPrices.slice(-10, -5);
    const recentAvg  = recent.reduce((a,b)  => a+b, 0) / recent.length;
    const earlierAvg = earlier.reduce((a,b) => a+b, 0) / earlier.length;

    // SPY realized volatility (avg abs daily move)
    const moves   = spyPrices.slice(1).map((p, i) => Math.abs((p - spyPrices[i]) / spyPrices[i]));
    const avgMove = moves.reduce((a,b) => a+b, 0) / moves.length;

    // VIXY spike: 5-day change > 20% = fear spiking = high-vol signal
    let vixySpike = false;
    if (vixyGen) {
      const vixyPx = [];
      for await (const bar of vixyGen) vixyPx.push(bar.c);
      if (vixyPx.length >= 5) {
        const vixyChg = (vixyPx[vixyPx.length-1] - vixyPx[0]) / vixyPx[0];
        if (vixyChg > 0.20) vixySpike = true;
      }
    }

    // Sector rotation: tech vs financials 10-day return
    let sectorNote = "";
    if (xlkGen && xlfGen) {
      const xlkPx = [], xlfPx = [];
      for await (const bar of xlkGen) xlkPx.push(bar.c);
      for await (const bar of xlfGen) xlfPx.push(bar.c);
      if (xlkPx.length >= 5 && xlfPx.length >= 5) {
        const xlkRet = (xlkPx[xlkPx.length-1] - xlkPx[0]) / xlkPx[0];
        const xlfRet = (xlfPx[xlfPx.length-1] - xlfPx[0]) / xlfPx[0];
        sectorNote   = ` | tech ${(xlkRet*100).toFixed(1)}% vs fin ${(xlfRet*100).toFixed(1)}% (10d)`;
      }
    }

    let regime;
    if      (avgMove > 0.018 || vixySpike)       regime = "high-vol";
    else if (recentAvg > earlierAvg * 1.015)     regime = "bull";
    else if (recentAvg < earlierAvg * 0.985)     regime = "bear";
    else                                          regime = "choppy";

    state.regime   = regime;
    lastRegimeDate = todayStr;
    log(`Market regime: ${regime} (SPY avg move: ${(avgMove*100).toFixed(2)}%${sectorNote}${vixySpike ? " | VIXY spike" : ""})`, "info");
    return regime;
  } catch (e) {
    log(`Regime detection failed: ${e.message}`, "error");
    return state.regime || "unknown";
  }
}

// ── ITEM 3: DYNAMIC POSITION SIZING ───────────────────────────────────────────
// Volatility-adjusted sizing: smaller positions in high-vol environments
async function calcPositionSize(ticker, portfolioVal, basePct) {
  try {
    const alpaca = getAlpaca();
    const start  = new Date();
    start.setDate(start.getDate() - 20); // 20 calendar days back → ~14 trading days

    const barsGen = await alpacaCall(() => alpaca.getBarsV2(ticker, {
      timeframe: "1Day",
      start:     start.toISOString().slice(0, 10),
      limit:     10,
      feed:      "iex",
    }));
    const prices = [];
    for await (const bar of barsGen) prices.push(bar.c);

    if (prices.length < 2) return portfolioVal * basePct;

    // 10-day realized volatility
    const returns = prices.slice(1).map((p, i) => (p - prices[i]) / prices[i]);
    const avgRet  = returns.reduce((a, b) => a + b, 0) / returns.length;
    const variance = returns.reduce((a, r) => a + Math.pow(r - avgRet, 2), 0) / returns.length;
    const vol = Math.sqrt(variance * 252); // annualized

    // Scale: target 15% annualized vol per position
    // High vol stock → smaller position; low vol → can size up slightly
    const TARGET_VOL = 0.15;
    const volScalar  = Math.min(Math.max(TARGET_VOL / (vol || TARGET_VOL), 0.4), 1.5);

    // Regime adjustment
    const regimeScalar = state.regime === "high-vol" ? 0.6
                       : state.regime === "bear"     ? 0.7
                       : state.regime === "bull"     ? 1.1
                       : 1.0;

    const notional = portfolioVal * basePct * volScalar * regimeScalar;
    log(`Position size for ${ticker}: $${notional.toFixed(2)} (vol=${(vol*100).toFixed(1)}%, scalar=${volScalar.toFixed(2)}, regime=${regimeScalar})`, "info");
    return parseFloat(notional.toFixed(2));
  } catch {
    return portfolioVal * basePct; // fallback to base %
  }
}

// ── ITEM 4: MULTI-SECTOR CONCENTRATION CHECK ──────────────────────────────────
function getSector(ticker) {
  for (const [sector, tickers] of Object.entries(SECTOR_TICKERS)) {
    if (tickers.has(ticker)) return sector;
  }
  return "other";
}

function checkConcentrationRisk(ticker, positions, portfolioVal) {
  const risk = RISK_CONFIG[runtimeConfig.riskLevel] || RISK_CONFIG["moderate"];

  // Max positions check
  if (positions.length >= risk.maxPositions) {
    log(`Concentration block: already at max ${risk.maxPositions} positions`, "info");
    return false;
  }

  // Sector concentration check across all tracked sectors
  const tickerSector = getSector(ticker);
  if (tickerSector !== "other") {
    const sectorTickers  = SECTOR_TICKERS[tickerSector];
    const sectorVal      = positions
      .filter(p => sectorTickers.has(p.symbol))
      .reduce((sum, p) => sum + parseFloat(p.market_value || 0), 0);
    const sectorPct      = portfolioVal > 0 ? sectorVal / portfolioVal : 0;

    if (sectorPct >= risk.maxSectorPct) {
      log(`Concentration block: ${tickerSector} sector already at ${(sectorPct * 100).toFixed(0)}% of portfolio (limit ${risk.maxSectorPct * 100}%)`, "info");
      return false;
    }
  }

  // Max drawdown circuit breaker — if peak-to-trough drawdown exceeds threshold, stop new buys
  const maxDDLimit = { conservative: 0.05, moderate: 0.10, aggressive: 0.20 };
  const ddLimit = maxDDLimit[runtimeConfig.riskLevel] || 0.10;
  if (state.performanceCache?.maxDrawdown && portfolioVal > 0) {
    const ddPct = state.performanceCache.maxDrawdown / portfolioVal;
    if (ddPct >= ddLimit) {
      log(`Drawdown block: max drawdown $${state.performanceCache.maxDrawdown.toFixed(2)} is ${(ddPct * 100).toFixed(1)}% of portfolio (limit ${ddLimit * 100}%)`, "info");
      return false;
    }
  }

  // Correlation check — block if adding same-sector position when portfolio is already >50% in that sector direction
  // (prevents doubling down on a sector that's already dominant)
  if (tickerSector !== "other" && positions.length >= 2) {
    const sameDir = positions.filter(p => {
      const pSector = getSector(p.symbol);
      return pSector === tickerSector;
    });
    if (sameDir.length >= 2) {
      log(`Correlation block: already hold ${sameDir.length} positions in ${tickerSector} sector — too correlated`, "info");
      return false;
    }
  }

  return true;
}

// Volatility-adjusted position sizing — scales down for volatile stocks
function getVolatilityAdjustedPct(ticker, basePct) {
  // Use recent P&L volatility as proxy — if the stock has had big swings, size down
  const trades = (state.taxSummary.trades || []).filter(t => t.ticker === ticker);
  if (trades.length < 2) return basePct; // not enough history, use base
  const pls = [];
  for (let i = 1; i < trades.length; i++) {
    if (trades[i].side === "sell" && trades[i-1].side === "buy") {
      pls.push(trades[i].notional - trades[i-1].notional);
    }
  }
  if (pls.length < 2) return basePct;
  const mean = pls.reduce((a,b) => a+b, 0) / pls.length;
  const vol  = Math.sqrt(pls.reduce((s, r) => s + (r - mean) ** 2, 0) / (pls.length - 1));
  // If vol is > 2x average trade size, halve the position
  if (vol > Math.abs(mean) * 2) {
    const adjusted = basePct * 0.5;
    log(`Vol-adjusted sizing for ${ticker}: ${(basePct*100).toFixed(1)}% → ${(adjusted*100).toFixed(1)}% (high historical volatility)`, "info");
    return adjusted;
  }
  return basePct;
}

// ── GROK FIX #6: WRITE-AHEAD LOG (WAL) ──────────────────────────────────────
// Before mutating state for a trade, write the trade intent to disk first.
// If the process crashes between Alpaca fill and state write, the WAL survives
// and is replayed on next startup via reconcileWAL().
function walWrite(entry) {
  try {
    fs.writeFileSync(WAL_PATH, JSON.stringify({ ...entry, ts: new Date().toISOString() }), "utf8");
  } catch (e) { console.warn("WAL write failed:", e.message); }
}

function walClear() {
  try {
    if (fs.existsSync(WAL_PATH)) fs.unlinkSync(WAL_PATH);
  } catch { /* not critical */ }
}

function reconcileWAL() {
  try {
    if (!fs.existsSync(WAL_PATH)) return;
    const raw = JSON.parse(fs.readFileSync(WAL_PATH, "utf8"));
    if (!raw?.ticker || !raw?.side) { walClear(); return; }

    // Check if this trade was already recorded (duplicate guard)
    const alreadyRecorded = state.taxSummary.trades.some(
      t => t.ticker === raw.ticker && t.side === raw.side &&
      Math.abs(new Date(t.date).getTime() - new Date(raw.ts).getTime()) < 60000
    );
    if (alreadyRecorded) {
      console.log(`WAL: trade ${raw.side} ${raw.ticker} already recorded — clearing`);
      walClear();
      return;
    }

    console.log(`WAL: replaying unfinished trade — ${raw.side} ${raw.ticker} $${raw.notional}`);
    recordTrade(raw.ticker, raw.side, raw.notional, [], raw.signalTypes || [], raw.reasoning || "", raw.exitReason || "");
    walClear();
  } catch (e) {
    console.warn("WAL reconciliation failed:", e.message);
    walClear();
  }
}

// ── ITEM 6: TAX TRACKING ──────────────────────────────────────────────────────
function recordTrade(ticker, side, notional, positions, signalTypes = [], reasoning = "", exitReason = "") {
  // Grok fix #6: WAL — write to disk BEFORE mutating state
  walWrite({ ticker, side, notional, signalTypes, reasoning, exitReason });
  const now = new Date();
  const existing = state.taxSummary.trades.find(t => t.ticker === ticker && t.side === "buy" && !t.closed);

  if (side === "sell" && existing) {
    const holdDays = Math.round((now - new Date(existing.date)) / (1000 * 60 * 60 * 24));
    const gainLoss = notional - existing.notional;
    existing.closed  = true;

    const isLongTerm = holdDays >= 365;
    // Track gains AND losses per category so tax bill is accurate
    if (isLongTerm) state.taxSummary.longTermGains  += gainLoss;
    else            state.taxSummary.shortTermGains += gainLoss;

    state.taxSummary.realizedPL += gainLoss;

    // Fix 4 — warn if wash sale rule may apply
    checkWashSale(ticker, gainLoss);

    // Check if profits just unlocked a new scan tier
    const newTier = getCurrentTier();
    if (newTier.label !== state.scanTier) {
      state.scanTier = newTier.label;
      log(`🚀 Scan tier unlocked: "${newTier.label}" — profits crossed $${newTier.minProfit}`, "success");
      sendAlert(
        `🚀 Nyxis tier unlocked: ${newTier.label}`,
        `Realized profits hit $${state.taxSummary.realizedPL.toFixed(2)}. Scan frequency increased.`,
        "default"
      );
    }

    // Estimated tax: 37% on net short-term gains, 20% on net long-term gains
    // Clamp at 0 — losses reduce future tax but don't create a negative bill
    state.taxSummary.estimatedTaxBill =
      Math.max(0, state.taxSummary.shortTermGains * 0.37) +
      Math.max(0, state.taxSummary.longTermGains  * 0.20);

    log(`Tax note: ${ticker} sold after ${holdDays} days — ${gainLoss >= 0 ? "gain" : "loss"} $${Math.abs(gainLoss).toFixed(2)} (${isLongTerm ? "long-term" : "short-term"})`, "info");

    // Track win in regime win rates (losses are tracked in runSelfReflection)
    if (gainLoss > 0 && state.regime && state.regime !== "unknown") {
      if (!state.memory.regimeWinRates[state.regime]) state.memory.regimeWinRates[state.regime] = { wins: 0, losses: 0 };
      state.memory.regimeWinRates[state.regime].wins++;
    }

    computeAndCachePerformance(gainLoss); // incremental O(1) update with this trade's P&L
  }

  state.taxSummary.trades.push({
    ticker, side, notional,
    date:        now.toISOString(),
    closed:      side === "sell",
    signalTypes: signalTypes || [],
    reasoning:   reasoning  || "",
    exitReason:  exitReason || "",  // Item 4: "stop-loss"|"trailing-stop"|"profit-target"|"stale"|"manual"|"signal"|"friday-close"
  });
  // Keep last 200 trades, but never discard unclosed buys (needed for P&L matching)
  if (state.taxSummary.trades.length > 200) {
    const unclosedBuys = state.taxSummary.trades.filter(t => t.side === "buy" && !t.closed);
    const rest         = state.taxSummary.trades.filter(t => !(t.side === "buy" && !t.closed)).slice(-200);
    state.taxSummary.trades = [...unclosedBuys, ...rest];
    _perfAccum.dirty = true; // accumulators no longer match pruned trade list — force rebuild
  }
  persistState(); // survive Railway restarts
  walClear();     // Grok fix #6: trade fully recorded — clear WAL
}

// ── INCREMENTAL PERFORMANCE TRACKER ──────────────────────────────────────────
// Instead of re-walking the entire trade history on every sell, we maintain
// running accumulators that update in O(1) per trade close. The results array
// is kept for Sharpe/drawdown (max 200 entries, bounded by trade pruning).
const _perfAccum = {
  results:     [],   // individual trade P&L results (bounded by trade list size)
  grossGains:  0,
  grossLosses: 0,
  winCount:    0,
  lossCount:   0,
  bestTrade:   0,
  worstTrade:  0,
  cumPL:       0,
  peakPL:      0,
  maxDD:       0,
  dirty:       true, // true = needs full rebuild (startup, trade pruning)
};

function computeAndCachePerformance(newTradeResult) {
  const acc = _perfAccum;

  // Full rebuild if accumulator is dirty (first run or after trade list pruning)
  if (acc.dirty) {
    acc.results = []; acc.grossGains = 0; acc.grossLosses = 0;
    acc.winCount = 0; acc.lossCount = 0;
    acc.bestTrade = 0; acc.worstTrade = 0;
    acc.cumPL = 0; acc.peakPL = 0; acc.maxDD = 0;

    const trades = state.taxSummary.trades || [];
    const closed = trades.filter(t => t.side === "sell" && t.closed);
    const matchedBuyIndices = new Set();
    for (const t of closed) {
      const buyIdx = trades.findIndex((b, i) =>
        !matchedBuyIndices.has(i) && b.ticker === t.ticker && b.side === "buy" && b.closed && new Date(b.date) < new Date(t.date)
      );
      if (buyIdx === -1) continue;
      matchedBuyIndices.add(buyIdx);
      _ingestResult(t.notional - trades[buyIdx].notional);
    }
    acc.dirty = false;
  } else if (newTradeResult !== undefined) {
    // Incremental: O(1) update with the new sell result
    _ingestResult(newTradeResult);
  }

  // Derive computed metrics from accumulators
  const total     = acc.winCount + acc.lossCount;
  const avgGain   = acc.winCount  ? acc.grossGains / acc.winCount  : 0;
  const avgLoss   = acc.lossCount ? acc.grossLosses / acc.lossCount : 0;

  // Sharpe still needs the results array, but it's bounded at ~200
  const mean   = total ? acc.results.reduce((a, b) => a + b, 0) / total : 0;
  const stdDev = total > 1
    ? Math.sqrt(acc.results.reduce((sum, r) => sum + (r - mean) ** 2, 0) / (total - 1))
    : 0;
  const sharpeRatio  = stdDev > 0 ? parseFloat(((mean / stdDev) * Math.sqrt(252)).toFixed(2)) : 0;
  const profitFactor = acc.grossLosses > 0
    ? parseFloat((acc.grossGains / acc.grossLosses).toFixed(2))
    : (acc.grossGains > 0 ? Infinity : 0);

  const winRateDec    = total ? acc.winCount / total : 0;
  const expectancy    = parseFloat((winRateDec * avgGain + (1 - winRateDec) * avgLoss).toFixed(2));

  state.performanceCache = {
    totalTrades:  total,
    wins:         acc.winCount,
    losses:       acc.lossCount,
    winRate:      total ? Math.round(winRateDec * 100) : 0,
    avgGain:      parseFloat(avgGain.toFixed(2)),
    avgLoss:      parseFloat(avgLoss.toFixed(2)),
    bestTrade:    parseFloat(acc.bestTrade.toFixed(2)),
    worstTrade:   parseFloat(acc.worstTrade.toFixed(2)),
    sharpeRatio,
    profitFactor: profitFactor === Infinity ? "∞" : profitFactor,
    maxDrawdown:  parseFloat(acc.maxDD.toFixed(2)),
    expectancy,
  };
}

// Internal: add one trade result to the running accumulators
function _ingestResult(pl) {
  const acc = _perfAccum;
  acc.results.push(pl);
  if (pl > 0) {
    acc.winCount++;
    acc.grossGains += pl;
    if (pl > acc.bestTrade) acc.bestTrade = pl;
  } else {
    acc.lossCount++;
    acc.grossLosses += Math.abs(pl);
    if (pl < acc.worstTrade) acc.worstTrade = pl;
  }
  acc.cumPL += pl;
  if (acc.cumPL > acc.peakPL) acc.peakPL = acc.cumPL;
  const dd = acc.peakPL - acc.cumPL;
  if (dd > acc.maxDD) acc.maxDD = dd;
}

// Called at market open each day to record the starting portfolio value
function resetDayTracking(portfolioVal) {
  if (!state.hardStop.dayOpenValue) {
    state.hardStop.dayOpenValue = portfolioVal;
    state.hardStop.active       = false;
    state.hardStop.reason       = null;
    log(`Day tracking reset — open value: $${portfolioVal.toFixed(2)}`, "info");
  }
}

// Checks daily drawdown — halts trading if breached
async function checkDailyDrawdown(portfolioVal) {
  const { dayOpenValue, dailyLossLimit } = state.hardStop;
  if (!dayOpenValue) return false;

  const drawdown = (dayOpenValue - portfolioVal) / dayOpenValue;
  if (drawdown >= dailyLossLimit) {
    const wasAlreadyActive = state.hardStop.active;
    state.hardStop.active = true;
    state.hardStop.reason = `Daily loss limit hit: portfolio down ${(drawdown * 100).toFixed(1)}% from open ($${dayOpenValue.toFixed(2)} → $${portfolioVal.toFixed(2)})`;
    log(`🛑 HARD STOP: ${state.hardStop.reason}`, "error");
    // Only alert once — not on every subsequent trade cycle check
    if (!wasAlreadyActive) {
      await sendAlert(
        "🛑 Nyxis Hard Stop Triggered",
        state.hardStop.reason + "\n\nTrading halted until tomorrow.",
        "urgent"
      );
    }
    return true;
  }
  return false;
}

// Reset day open value at midnight ET so tomorrow gets a fresh baseline
let _dailyResetTimer  = null;
let _weeklyDigestTimer = null;

function scheduleDailyReset() {
  clearTimeout(_dailyResetTimer);
  const now   = new Date();
  const etNow = new Date(now.toLocaleString("en-US", { timeZone: "America/New_York" }));
  const msUntilMidnight =
    ((24 - etNow.getHours()) * 60 * 60 - etNow.getMinutes() * 60 - etNow.getSeconds()) * 1000;
  _dailyResetTimer = setTimeout(() => {
    state.hardStop.dayOpenValue = null;
    state.hardStop.active       = false;
    state.recentTrades          = {}; // also clear cooldowns at midnight
    log("Day reset — hard stop and cooldowns cleared", "info");
    scheduleDailyReset(); // reschedule for next midnight
  }, msUntilMidnight);
}

// Fix 1: tracks positions currently being closed to prevent double-close
// Note: this is intentionally in-memory only — it resets on restart,
// which is correct because pending close orders are reconciled via Alpaca API state.
const closingPositions = new Set();

// Per-position exit logic: trailing stop, profit-take, fixed stop, stale exit
async function checkPositionExits(positions) {
  const STOP_PCT = { conservative: 0.04, moderate: 0.06, aggressive: 0.10 };
  const STALE_DAYS = { conservative: 14,  moderate: 21,  aggressive: 30  };

  const risk       = RISK_CONFIG[runtimeConfig.riskLevel] || RISK_CONFIG["moderate"];
  const stopPct    = STOP_PCT[runtimeConfig.riskLevel]    || 0.06;
  const profitPct  = risk.takeProfitPct;
  const staleDays  = STALE_DAYS[runtimeConfig.riskLevel]  || 21;
  const alpaca     = getAlpaca();

  // Fix 8: Friday gap risk — last 30 min before close (3:30pm ET) reduce all positions 50%
  const et        = new Date(new Date().toLocaleString("en-US", { timeZone: "America/New_York" }));
  const isFriday  = et.getDay() === 5;
  const mins      = et.getHours() * 60 + et.getMinutes();
  const isFridayClose = isFriday && mins >= 15 * 60 + 30 && mins < 16 * 60;

  for (const pos of positions) {
    const symbol  = pos.symbol;
    const isShort = parseFloat(pos.qty || 0) < 0; // Alpaca reports short qty as negative

    // Fix 1: skip if already being closed this cycle
    if (closingPositions.has(symbol)) continue;

    const plPct     = parseFloat(pos.unrealized_plpc || 0);
    const plAbs     = parseFloat(pos.unrealized_pl   || 0);
    const mktVal    = parseFloat(pos.market_value    || 0);
    const currPrice = parseFloat(pos.current_price   || pos.avg_entry_price || 0);

    // Trailing stop: long positions only — track high-water mark
    // For shorts, Alpaca's plPct is already correctly signed (positive = profitable)
    // so fixed stop and profit target handle them without needing a low-water analog.
    if (!isShort && currPrice > 0) {
      const prevHigh = state.positionHighWater[symbol] || 0;
      if (currPrice > prevHigh) state.positionHighWater[symbol] = currPrice;
    }
    const highWater = state.positionHighWater[symbol] || currPrice;
    const trailPct  = highWater > 0 ? (currPrice - highWater) / highWater : 0;
    const hitTrail  = !isShort && trailPct <= -stopPct && highWater > parseFloat(pos.avg_entry_price || highWater);

    // Fix 6: stale position — no movement for N days (long positions only)
    const entryRecord = state.taxSummary.trades.find(t => t.ticker === symbol && (t.side === "buy" || t.side === "short") && !t.closed);
    const holdDays    = entryRecord ? Math.round((Date.now() - new Date(entryRecord.date).getTime()) / 86400000) : 0;
    const isStale     = !isShort && holdDays >= staleDays && Math.abs(plPct) < 0.02;

    // Fix 8: Friday gap risk — reduce long positions only (covering shorts before weekend adds gap risk)
    // Fix 8: Friday gap risk — sell HALF the position in last 30 min before close
    // Reduces weekend gap exposure while keeping skin in the game for Monday
    if (isFridayClose && mktVal > 0 && !isShort) {
      const qty    = parseFloat(pos.qty || 0);
      const halfQty = Math.floor(qty / 2);
      if (halfQty < 1) continue; // position too small to halve — leave it
      log(`📅 Friday close: selling half of ${symbol} (${halfQty} of ${qty} shares) before weekend`, "info");
      closingPositions.add(symbol);
      try {
        await alpacaCall(() => alpaca.createOrder({
          symbol,
          qty:           String(halfQty),
          side:          "sell",
          type:          "market",
          time_in_force: "day",
        }));
        const halfVal = mktVal * (halfQty / qty);
        recordTrade(symbol, "sell", halfVal, positions, [], "", "friday-close");
        setCooldown(symbol);
        await sendAlert(`📅 Weekend risk: ${symbol}`, `Sold ${halfQty} of ${qty} shares before weekend to reduce gap risk.`, "default");
      } catch (e) { log(`Friday partial close failed for ${symbol}: ${e.message}`, "error"); }
      finally     { closingPositions.delete(symbol); }
      continue;
    }

    // Fix 5: trailing stop triggered
    if (hitTrail) {
      log(`📉 Trailing stop: ${symbol} dropped ${(trailPct*100).toFixed(1)}% from high of $${highWater.toFixed(2)}`, "error");
      closingPositions.add(symbol);
      try {
        const order = await alpacaCall(() => alpaca.closePosition(symbol));
        // Fix 2: use filled price for cost basis if available
        const saleVal = order?.filled_avg_price ? parseFloat(order.filled_avg_price) * parseFloat(pos.qty || 1) : mktVal;
        recordTrade(symbol, "sell", saleVal, positions, [], "", "trailing-stop");
        setCooldown(symbol);
        delete state.positionHighWater[symbol];
        await sendAlert(`📉 Trailing Stop: ${symbol}`, `Closed at ${(trailPct*100).toFixed(1)}% from high. Loss: $${Math.abs(plAbs).toFixed(2)}`, "urgent");
      } catch (e) { log(`Trailing stop failed for ${symbol}: ${e.message}`, "error"); }
      finally     { closingPositions.delete(symbol); }
      continue;
    }

    // Fixed stop loss
    if (plPct <= -stopPct) {
      log(`🛑 Stop loss: ${symbol} down ${(plPct*100).toFixed(1)}%`, "error");
      closingPositions.add(symbol);
      try {
        const order = await alpacaCall(() => alpaca.closePosition(symbol));
        const saleVal = order?.filled_avg_price ? parseFloat(order.filled_avg_price) * parseFloat(pos.qty || 1) : mktVal;
        recordTrade(symbol, "sell", saleVal, positions, [], "", "stop-loss");
        setCooldown(symbol);
        delete state.positionHighWater[symbol];
        await sendAlert(`🛑 Stop Loss: ${symbol}`, `Closed at ${(plPct*100).toFixed(1)}% loss ($${Math.abs(plAbs).toFixed(2)})`, "urgent");
      } catch (e) { log(`Stop loss failed for ${symbol}: ${e.message}`, "error"); }
      finally     { closingPositions.delete(symbol); }
      const buyRec = state.taxSummary.trades.find(t => t.ticker === symbol && t.side === "buy" && !t.closed);
      if (buyRec) runSelfReflection(symbol, state.regime, buyRec.signalTypes, buyRec.reasoning || "unknown", plAbs * -1, "loss").catch(()=>{});
      continue;
    }

    // Profit taking
    if (plPct >= profitPct) {
      log(`💰 Profit taking: ${symbol} up ${(plPct*100).toFixed(1)}%`, "success");
      closingPositions.add(symbol);
      try {
        const order = await alpacaCall(() => alpaca.closePosition(symbol));
        const saleVal = order?.filled_avg_price ? parseFloat(order.filled_avg_price) * parseFloat(pos.qty || 1) : mktVal;
        recordTrade(symbol, "sell", saleVal, positions, [], "", "profit-target");
        setCooldown(symbol);
        delete state.positionHighWater[symbol];
        await sendAlert(`💰 Profit Taken: ${symbol}`, `Sold at +${(plPct*100).toFixed(1)}% (+$${plAbs.toFixed(2)})`, "default");
      } catch (e) { log(`Profit-taking failed for ${symbol}: ${e.message}`, "error"); }
      finally     { closingPositions.delete(symbol); }
      const winRec = state.taxSummary.trades.find(t => t.ticker === symbol && t.side === "buy" && !t.closed);
      if (winRec) runSelfReflection(symbol, state.regime, winRec.signalTypes, winRec.reasoning || "unknown", plAbs, "win").catch(()=>{});
      continue;
    }

    // Stale position exit
    if (isStale) {
      log(`⏰ Stale exit: ${symbol} held ${holdDays} days with no meaningful movement`, "info");
      closingPositions.add(symbol);
      try {
        const order = await alpacaCall(() => alpaca.closePosition(symbol));
        const saleVal = order?.filled_avg_price ? parseFloat(order.filled_avg_price) * parseFloat(pos.qty || 1) : mktVal;
        recordTrade(symbol, "sell", saleVal, positions, [], "", "stale");
        setCooldown(symbol);
        delete state.positionHighWater[symbol];
        await sendAlert(`⏰ Stale Position: ${symbol}`, `Closed ${symbol} after ${holdDays} days of low activity. P&L: $${plAbs.toFixed(2)}`, "default");
      } catch (e) { log(`Stale exit failed for ${symbol}: ${e.message}`, "error"); }
      finally     { closingPositions.delete(symbol); }
      const staleRec = state.taxSummary.trades.find(t => t.ticker === symbol && t.side === "buy" && !t.closed);
      if (staleRec) runSelfReflection(symbol, state.regime, staleRec.signalTypes, staleRec.reasoning || "unknown", plAmount, "stale").catch(()=>{});
    }
  }
}

// ── TRADE COOLDOWN ────────────────────────────────────────────────────────────
// Prevents trading the same ticker more than once per 2 hours
const COOLDOWN_MS = 2 * 60 * 60 * 1000;

function isOnCooldown(ticker) {
  const last = state.recentTrades[ticker];
  if (!last) return false;
  return (Date.now() - new Date(last).getTime()) < COOLDOWN_MS;
}

function setCooldown(ticker) {
  state.recentTrades[ticker] = new Date().toISOString();
}

// ── FIX 1: PDT (PATTERN DAY TRADER) RULE ─────────────────────────────────────
// Counts completed day trades (buy+sell same ticker same day) in last 5 business days.
// Blocks BUY if executing it could complete a 4th day trade while under $25k.
function getBusinessDaysBack(n) {
  const dates = [];
  const d = new Date();
  while (dates.length < n) {
    d.setDate(d.getDate() - 1);
    if (d.getDay() !== 0 && d.getDay() !== 6) {
      const et = new Date(d.toLocaleString("en-US", { timeZone: "America/New_York" }));
      const mm = String(et.getMonth()+1).padStart(2,"0");
      const dd = String(et.getDate()).padStart(2,"0");
      dates.push(`${et.getFullYear()}-${mm}-${dd}`);
    }
  }
  return dates;
}

function wouldTriggerPDT(ticker, portfolioVal) {
  // PDT only applies to margin accounts under $25,000
  if (portfolioVal >= 25000) return false;

  const window5 = new Set(getBusinessDaysBack(5));
  const recentDayTrades = state.dayTrades.filter(dt => window5.has(dt.date));

  // Old logic blocked at 3 day trades which was too conservative — most BUYs
  // are NOT sold same-day (our typical hold is days to weeks).
  //
  // New approach: only block if the BUY is HIGH RISK of becoming a day trade.
  // A same-day sell is likely if:
  //  1. We already have 3 day trades AND there's a stop-loss or exit that could
  //     fire today (we hold this ticker and it's near a stop), OR
  //  2. We have 3 day trades AND this specific ticker was day-traded before
  //     (pattern of quick flips for this symbol).
  if (recentDayTrades.length < 3) return false; // plenty of headroom

  // At exactly 3: one more day trade = PDT flag. Be selective about blocking.
  const tickerDayTradedRecently = recentDayTrades.some(dt => dt.ticker === ticker);
  if (tickerDayTradedRecently) {
    log(`PDT protection: ${ticker} was already day-traded this week (${recentDayTrades.length}/3 used) — blocking BUY to avoid restriction`, "error");
    return true;
  }

  // At 3 day trades but this ticker has no pattern of quick flips — allow
  // the trade but warn. The exit logic (stop-loss, profit-take) respects a
  // separate "PDT safe" check before selling same-day.
  if (recentDayTrades.length >= 3) {
    log(`PDT caution: ${recentDayTrades.length} day trades in 5-day window — allowing BUY ${ticker} (no same-day sell history)`, "info");
  }
  return false;
}

function recordDayTrade(ticker) {
  const et  = new Date(new Date().toLocaleString("en-US", { timeZone: "America/New_York" }));
  const mm  = String(et.getMonth()+1).padStart(2,"0");
  const dd  = String(et.getDate()).padStart(2,"0");
  const today = `${et.getFullYear()}-${mm}-${dd}`;

  // Check if we already bought this ticker today (ET) — if so, selling it = day trade
  const boughtToday = state.taxSummary.trades.some(
    t => t.ticker === ticker && t.side === "buy" &&
    t.date?.startsWith(today)
  );
  if (boughtToday) {
    state.dayTrades.push({ ticker, date: today });
    // Keep only last 30 days of day trade records
    const cutoff = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000).getTime();
    state.dayTrades = state.dayTrades.filter(dt => new Date(dt.date).getTime() > cutoff);
    log(`Day trade recorded: ${ticker} (${state.dayTrades.length} in rolling 5-day window)`, "info");
    persistState();
  }
}

// ── FIX 4: WASH SALE DETECTION ───────────────────────────────────────────────
// If we sell at a loss and re-buy within 30 days, IRS disallows the loss.
// Flag it in the tax summary so the user isn't surprised at tax time.
function checkWashSale(ticker, gainLoss) {
  if (gainLoss >= 0) return; // only relevant for losses
  const thirtyDaysAgo = Date.now() - 30 * 24 * 60 * 60 * 1000;
  const recentBuy = state.taxSummary.trades.find(
    t => t.ticker === ticker && t.side === "buy" && new Date(t.date).getTime() > thirtyDaysAgo
  );
  if (recentBuy) {
    log(`⚠️ Wash sale warning: ${ticker} sold at loss but was bought within 30 days — IRS may disallow this loss of $${Math.abs(gainLoss).toFixed(2)}`, "error");
  }
}

// ── FIX 10: MINIMUM NOTIONAL GUARD ───────────────────────────────────────────
const MIN_ORDER_NOTIONAL = 5.00; // Alpaca minimum for fractional shares

function isAboveMinimum(notional) {
  if (parseFloat(notional) < MIN_ORDER_NOTIONAL) {
    log(`Order skipped — notional $${parseFloat(notional).toFixed(2)} below minimum $${MIN_ORDER_NOTIONAL}`, "info");
    return false;
  }
  return true;
}

// ── FIX 2: ORDER FILL CONFIRMATION ───────────────────────────────────────────
// Polls Alpaca until the order is filled, cancelled, or times out.
// Returns true if filled, false otherwise.
async function waitForFill(alpaca, orderId, maxWaitMs = 30000) {
  const start = Date.now();
  while (Date.now() - start < maxWaitMs) {
    try {
      const order = await alpacaCall(() => alpaca.getOrder(orderId));
      if (order.status === "filled")    return { filled: true,  order };
      if (order.status === "cancelled" ||
          order.status === "expired"   ||
          order.status === "rejected")  return { filled: false, order };
      // Still pending — wait 2s and retry
      await new Promise(r => setTimeout(r, 2000));
    } catch (e) {
      log(`Order status check failed: ${e.message}`, "error");
      return { filled: false, order: null };
    }
  }
  // Timeout — log it but don't crash
  log(`Order ${orderId} still pending after ${maxWaitMs/1000}s — will check next cycle`, "info");
  return { filled: false, order: null };
}

// ── FIX 6: OPEN ORDER RECONCILIATION ─────────────────────────────────────────
// Called at start of each trade cycle — checks any pending orders from last cycle.
async function reconcileOpenOrders(alpaca) {
  if (state.pendingOrders.length === 0) return;
  log(`Checking ${state.pendingOrders.length} pending order(s) from previous cycle`, "info");

  const stillPending = [];
  for (const pending of state.pendingOrders) {
    try {
      const order = await alpacaCall(() => alpaca.getOrder(pending.id));
      if (order.status === "filled") {
        log(`Pending order filled: ${order.side.toUpperCase()} ${pending.ticker} — recording trade`, "success");
        const filledQty   = parseFloat(order.filled_qty   || 0);
        const filledPrice = parseFloat(order.filled_avg_price || 0);
        if (filledQty > 0 && filledPrice > 0) {
          recordTrade(pending.ticker, order.side, filledPrice * filledQty, state.positions, pending.signalTypes, pending.reasoning);
        } else {
          log(`Skipping trade record for ${pending.ticker} — filled_qty or filled_avg_price missing`, "error");
        }
      } else if (order.status === "cancelled" || order.status === "expired") {
        log(`Pending limit order for ${pending.ticker} expired unfilled — signal opportunity lost`, "info");
        // Re-open the signal so it can be retried next scan
        state.signals = state.signals.map(s =>
          s.ticker === pending.ticker ? { ...s, acted: false } : s
        );
      } else {
        stillPending.push(pending); // still open
      }
    } catch (e) {
      log(`Could not check order ${pending.id}: ${e.message}`, "error");
      stillPending.push(pending);
    }
  }
  state.pendingOrders = stillPending;
}
// Check if a ticker has earnings within the next 3 days.
// If so, block the BUY to avoid gap risk from earnings surprises.
async function hasUpcomingEarnings(ticker) {
  try {
    const now  = new Date();
    const in3  = new Date(now.getTime() + 3 * 24 * 60 * 60 * 1000);
    const from = now.toISOString().slice(0, 10);
    const to   = in3.toISOString().slice(0, 10);
    // Wrapped with rfetch — retries + timeout (Grok fix #4)
    const res  = await rfetch(
      `https://data.alpaca.markets/v1beta1/news?symbols=${ticker}&start=${from}&end=${to}&limit=10`,
      {
        headers: {
          "APCA-API-KEY-ID":     runtimeConfig.alpacaKey,
          "APCA-API-SECRET-KEY": runtimeConfig.alpacaSecret,
        },
      },
      { retries: 2, timeoutMs: 8000, label: "Alpaca-earnings" }
    );
    if (!res.ok) return false;
    const data = await res.json();
    const news = data?.news || [];
    const earningsKeywords = /earnings|EPS|revenue beat|guidance|quarterly result/i;
    const hasEarnings = news.some(n => earningsKeywords.test(n.headline || ""));
    if (hasEarnings) log(`Earnings detected for ${ticker} in next 3 days — blocking BUY`, "info");
    return hasEarnings;
  } catch {
    return false; // if check fails, don't block the trade
  }
}
async function fetchPolymarketSignals() {
  try {
    const res = await rfetch(
      "https://gamma-api.polymarket.com/markets?active=true&limit=12&order=volume&ascending=false",
      {}, { retries: 2, timeoutMs: 8000, label: "Polymarket" }
    );
    if (!res.ok) return [];
    const data = await res.json();
    const markets = Array.isArray(data) ? data : (data.markets || []);
    return markets.slice(0, 10).map(m => ({
      question: m.question || m.title || "Unknown",
      probability: (() => {
        try { return JSON.parse(m.outcomePrices || "[]")[0]; } catch { return null; }
      })(),
      volume: m.volumeNum || m.volume || 0,
      category: m.category || "General",
    }));
  } catch (e) {
    log(`Polymarket fetch failed: ${e.message}`, "error");
    return [];
  }
}

// ── CLAUDE AI ─────────────────────────────────────────────────────────────────
const anthropic    = new Anthropic({ apiKey: ANTHROPIC_API_KEY });
const rateLimit    = require("express-rate-limit");

// ── FIX 3: API COST TRACKING ──────────────────────────────────────────────────
// claude-sonnet-4-6 pricing (as of 2026): $3/M input tokens, $15/M output tokens
// web_search_20250305 tool: $10/1000 searches (Anthropic's rate)
// These are estimates — always check console.anthropic.com for current prices.
const COST_PER_M_INPUT  = 3.00;
const COST_PER_M_OUTPUT = 15.00;
const COST_PER_SEARCH   = 0.01;  // $10 / 1000 searches
const DAILY_COST_LIMIT  = parseFloat(process.env.DAILY_COST_LIMIT_USD || "2.00");
const WEEKLY_COST_LIMIT = parseFloat(process.env.WEEKLY_COST_LIMIT_USD || "10.00");
const COST_HARD_KILL    = parseFloat(process.env.COST_HARD_KILL_USD || "5.00"); // hard stop trading at this daily spend

let costToday = {
  date:       new Date().toISOString().slice(0, 10),
  inputTokens:  0,
  outputTokens: 0,
  searches:     0,
  usd:          0,
  calls:        0,
  alertSent:    false,
  hardKilled:   false,  // true = spending paused for the day
  byMode: { full: 0, lite: 0, night: 0 }, // cost breakdown by scan mode
};
let costWeek = { weekStart: getWeekStart(), usd: 0, calls: 0, warned: false };
let liteMode  = false; // auto-engages when nearing daily limit
let nightMode = false; // auto-engages off-hours: tech-only, no debate/risk-mgr
let nightModeManual = false; // true = user forced night mode, skip auto-detect

function getWeekStart() {
  const d = new Date(); d.setDate(d.getDate() - d.getDay());
  return d.toISOString().slice(0, 10);
}

function resetWeekIfNew() {
  const ws = getWeekStart();
  if (costWeek.weekStart !== ws) costWeek = { weekStart: ws, usd: 0, calls: 0, warned: false };
}

function resetCostIfNewDay() {
  const today = new Date().toISOString().slice(0, 10);
  if (costToday.date !== today) {
    costToday = { date: today, inputTokens: 0, outputTokens: 0, searches: 0, usd: 0, calls: 0, alertSent: false, hardKilled: false, byMode: { full: 0, lite: 0, night: 0 } };
    liteMode = false;        // reset lite mode for new day
    nightModeManual = false; // release manual override — auto-detect resumes each day
  }
}

function trackCost(response) {
  resetCostIfNewDay();
  const usage     = response?.usage || {};
  const inTok     = usage.input_tokens  || 0;
  const outTok    = usage.output_tokens || 0;
  const searches  = (response?.content || []).filter(b => b.type === "tool_use" && b.name === "web_search").length;
  const callCost  = (inTok / 1e6) * COST_PER_M_INPUT
                  + (outTok / 1e6) * COST_PER_M_OUTPUT
                  + searches * COST_PER_SEARCH;

  costToday.inputTokens  += inTok;
  costToday.outputTokens += outTok;
  costToday.searches     += searches;
  costToday.usd          += callCost;
  costToday.calls++;

  // Per-mode cost breakdown
  const mode = nightMode ? "night" : liteMode ? "lite" : "full";
  if (!costToday.byMode) costToday.byMode = { full: 0, lite: 0, night: 0 };
  costToday.byMode[mode] += callCost;

  // Weekly tracking
  resetWeekIfNew();
  costWeek.usd   += callCost;
  costWeek.calls++;

  // Auto-engage lite mode at 70% of daily limit (uses fewer analysts)
  if (!liteMode && costToday.usd >= DAILY_COST_LIMIT * 0.7) {
    liteMode = true;
    log("⚡ Lite mode auto-engaged — nearing daily cost limit, using 2 analysts instead of 4", "info");
  }

  // Alert once when daily spend crosses the soft limit
  if (!costToday.alertSent && costToday.usd >= DAILY_COST_LIMIT) {
    costToday.alertSent = true;
    const msg = `Daily API spend reached $${costToday.usd.toFixed(3)} — limit is $${DAILY_COST_LIMIT}. Lite mode active.`;
    log(`💸 ${msg}`, "error");
    sendAlert("💸 Nyxis cost alert", msg, "urgent").catch(() => {});
  }

  // Hard kill-switch: stop ALL API calls for the day at hard limit
  if (!costToday.hardKilled && costToday.usd >= COST_HARD_KILL) {
    costToday.hardKilled = true;
    const msg = `Daily API spend hit hard limit $${COST_HARD_KILL.toFixed(2)} — scanning paused until tomorrow.`;
    log(`🛑 ${msg}`, "error");
    sendAlert("🛑 Nyxis cost kill-switch", msg, "urgent").catch(() => {});
  }

  // Weekly limit warning
  if (costWeek.usd >= WEEKLY_COST_LIMIT && !costWeek.warned) {
    costWeek.warned = true;
    log(`💸 Weekly spend reached $${costWeek.usd.toFixed(2)} — limit is $${WEEKLY_COST_LIMIT}`, "error");
  }
}

// ── AUDIT LOG — records every AI prompt + response for compliance ────────────
const auditLog = [];
const MAX_AUDIT_ENTRIES = 200;

function auditRecord(type, prompt, response) {
  auditLog.push({
    timestamp: new Date().toISOString(),
    type,
    promptSummary: typeof prompt === "string" ? prompt.slice(0, 300) : JSON.stringify(prompt).slice(0, 300),
    responseSummary: typeof response === "string" ? response.slice(0, 500) : JSON.stringify(response).slice(0, 500),
  });
  if (auditLog.length > MAX_AUDIT_ENTRIES) auditLog.splice(0, auditLog.length - MAX_AUDIT_ENTRIES);
}

// ── HUMAN VETO MODE — requires manual approval before executing trades ──────
// When enabled, trades are queued for approval instead of auto-executed
let humanVetoMode = process.env.HUMAN_VETO === "true" || false;
let pendingApprovals = []; // [{ id, signal, tradeNotional, timestamp }]

// Single wrapper for every Claude API call — tracks cost, surfaces errors cleanly.
async function claudeCall(params) {
  const resp = await anthropic.messages.create(params);
  trackCost(resp);
  // Audit log: record the prompt system/user messages and response
  const promptText = (params.messages || []).map(m => `${m.role}: ${typeof m.content === "string" ? m.content.slice(0, 200) : "..."}`).join(" | ");
  const respText = (resp.content || []).map(c => c.type === "text" ? c.text?.slice(0, 300) : c.type).join(" ");
  auditRecord(params.model || "claude", promptText, respText);
  return resp;
}

// Rate limiter for dashboard API — prevents abuse even with the secret header
const apiLimiter = rateLimit({
  windowMs: 60 * 1000,  // 1 minute
  max:      60,          // 60 requests/min per IP — well above any dashboard need
  standardHeaders: true,
  legacyHeaders:   false,
  message: { ok: false, error: "Too many requests — slow down" },
});

// Stricter limiter for mutation endpoints (trades, config changes, scans)
// These trigger Alpaca API calls or Claude calls — limit harder to prevent abuse
const mutationLimiter = rateLimit({
  windowMs: 60 * 1000,
  max:      10,           // 10 requests/min — no legitimate use case exceeds this
  standardHeaders: true,
  legacyHeaders:   false,
  message: { ok: false, error: "Rate limited — mutation endpoints allow 10 req/min" },
});

// Read-only endpoints — standard limiter
app.use("/status",           apiLimiter);
app.use("/decisions",        apiLimiter);
app.use("/memory",           apiLimiter);
app.use("/audit-log",        apiLimiter);
app.use("/export-trades",    apiLimiter);
app.use("/pending-approvals", apiLimiter);

// Mutation endpoints — stricter limiter
app.use("/configure",        mutationLimiter);
app.use("/start",            mutationLimiter);
app.use("/stop",             mutationLimiter);
app.use("/close-position",   mutationLimiter);
app.use("/force-scan",       mutationLimiter);
app.use("/approve-trade",    mutationLimiter);
app.use("/veto-mode",        mutationLimiter);
app.use("/lite-mode",        mutationLimiter);
app.use("/night-mode",       mutationLimiter);
app.use("/cancel-pending-orders", mutationLimiter);
app.use("/subscribe",        mutationLimiter);
app.use("/unsubscribe",      mutationLimiter);
app.use("/user-profile",     mutationLimiter);
app.use("/refresh",          mutationLimiter);

// Proper agentic loop for web_search_20250305 — handles multi-turn tool calls.
// Claude will call web_search internally (Anthropic handles the actual search),
// return tool_use blocks, then we feed tool_result back and get the final text.
// Without this loop, tool_use blocks are silently dropped and Claude falls back
// to pre-training knowledge — no real-time edge.
async function callClaudeWithSearch(systemPrompt, userMsg) {
  const messages = [{ role: "user", content: userMsg }];
  const MAX_TURNS = 6; // allow up to 5 search rounds + final answer

  for (let turn = 0; turn < MAX_TURNS; turn++) {
    const response = await claudeCall({
      model:       "claude-sonnet-4-6",
      max_tokens:  2000,
      temperature: 0,   // deterministic JSON output
      tools:       [{ type: "web_search_20250305", name: "web_search", max_uses: 5 }],
      system:      systemPrompt,
      messages,
    });

    // Collect any text blocks in this turn
    const textBlocks    = response.content.filter(b => b.type === "text");
    const toolUseBlocks = response.content.filter(b => b.type === "tool_use");

    // If Claude gave us text and no more tool calls → we're done
    if (response.stop_reason === "end_turn" || toolUseBlocks.length === 0) {
      const text = textBlocks.map(b => b.text).join("");
      return text;
    }

    // Claude wants to use the web_search tool — add its response to the conversation,
    // then add tool_result blocks so it can continue with the search results.
    // The web_search_20250305 tool is native to Anthropic — we don't call any external API.
    // We just acknowledge each tool_use with an empty tool_result so Claude proceeds.
    messages.push({ role: "assistant", content: response.content });

    const toolResults = toolUseBlocks.map(tu => ({
      type:        "tool_result",
      tool_use_id: tu.id,
      // Empty content signals to Claude: "search done, synthesize your findings now"
      // The actual search is handled server-side by Anthropic — results are already
      // embedded in Claude's context before we receive the tool_use block.
      content: "",
    }));
    messages.push({ role: "user", content: toolResults });
  }

  // Exhausted turns — return whatever text we have
  log("Web search loop exhausted turns — returning partial response", "error");
  return "";
}

// ── DECISION LOGGING ─────────────────────────────────────────────────────────
const DECISION_LOG_MAX_LINES = 500;
let _decisionLogLines = 0; // tracks approximate line count to avoid reading file every write

function logDecision(label, prompt, response) {
  try {
    const fs    = require("fs");
    const entry = JSON.stringify({
      ts: new Date().toISOString(), label,
      promptSnippet: String(prompt).slice(0, 300),
      response:      String(response).slice(0, 1000),
    }) + "\n";
    fs.appendFileSync(DECISION_LOG_PATH, entry, "utf8");
    _decisionLogLines++;

    // Rotate: when log exceeds max, keep only the last half
    if (_decisionLogLines >= DECISION_LOG_MAX_LINES) {
      const lines = fs.readFileSync(DECISION_LOG_PATH, "utf8").split("\n").filter(Boolean);
      const keep  = lines.slice(-Math.floor(DECISION_LOG_MAX_LINES / 2));
      fs.writeFileSync(DECISION_LOG_PATH, keep.join("\n") + "\n", "utf8");
      _decisionLogLines = keep.length;
    }
  } catch { /* never crash the agent over logging */ }
}

// ── ALTERNATIVE DATA ──────────────────────────────────────────────────────────
async function fetchInsiderActivity(ticker) {
  try {
    const start = new Date(Date.now() - 7 * 86400000).toISOString().slice(0, 10);
    const end   = new Date().toISOString().slice(0, 10);
    const res   = await rfetch(
      `https://efts.sec.gov/LATEST/search-index?q=%22${ticker}%22&dateRange=custom&startdt=${start}&enddt=${end}&forms=4`,
      { headers: { "User-Agent": "Nyxis/1.0 trading-agent@nyxis.app" } },
      { retries: 2, timeoutMs: 8000, label: "SEC-insider" }
    );
    if (!res.ok) return { ticker, insiderFilings: 0, recentActivity: false };
    const data = await res.json();
    const hits = data?.hits?.hits || [];
    return { ticker, insiderFilings: hits.length, recentActivity: hits.length > 0 };
  } catch { return { ticker, insiderFilings: 0, recentActivity: false }; }
}

async function fetchFredMacro() {
  const FRED_KEY = process.env.FRED_API_KEY || "";
  if (!FRED_KEY) return null;
  try {
    const series  = ["CPIAUCSL", "UNRATE", "DFF"];
    const results = await Promise.all(series.map(async id => {
      const r   = await rfetch(
        `https://api.stlouisfed.org/fred/series/observations?series_id=${id}&limit=2&sort_order=desc&api_key=${FRED_KEY}&file_type=json`,
        {}, { retries: 2, timeoutMs: 8000, label: "FRED" }
      );
      if (!r.ok) return { id, latest: null, prior: null };
      const d   = await r.json();
      const obs = d?.observations || [];
      return { id, latest: obs[0]?.value, prior: obs[1]?.value };
    }));
    return results;
  } catch { return null; }
}

async function fetchOptionsSignals(ticker) {
  try {
    const res  = await rfetch(
      `https://data.alpaca.markets/v1beta1/news?symbols=${ticker}&limit=5`,
      { headers: { "APCA-API-KEY-ID": runtimeConfig.alpacaKey, "APCA-API-SECRET-KEY": runtimeConfig.alpacaSecret } },
      { retries: 2, timeoutMs: 8000, label: "Alpaca-options" }
    );
    if (!res.ok) return { ticker, optionsSignal: false, count: 0 };
    const data = await res.json();
    const news = data?.news || [];
    const kw   = /unusual option|call sweep|put sweep|options flow|large call|large put|IV spike/i;
    const hits = news.filter(n => kw.test(n.headline || ""));
    return { ticker, optionsSignal: hits.length > 0, count: hits.length };
  } catch { return { ticker, optionsSignal: false, count: 0 }; }
}

// ── MULTI-TIMEFRAME CONFIRMATION ─────────────────────────────────────────────
async function getMultiTimeframeScore(ticker, direction) {
  try {
    const alpaca = getAlpaca();
    const start  = new Date(Date.now() - 5 * 86400000).toISOString().slice(0, 10);
    let score    = 0;
    for (const { tf, bars } of [{ tf: "15Min", bars: 8 }, { tf: "1Hour", bars: 24 }, { tf: "1Day", bars: 5 }]) {
      try {
        const gen = await alpacaCall(() => alpaca.getBarsV2(ticker, { timeframe: tf, start, limit: bars, feed: "iex" }));
        const px  = [];
        for await (const bar of gen) px.push(bar.c);
        if (px.length < 2) continue;
        const trend   = px[px.length - 1] > px[0] ? "up" : "down";
        const aligned = (direction === "BUY" && trend === "up") || (direction === "SELL" && trend === "down");
        if (aligned) score++;
      } catch { /* timeframe unavailable */ }
    }
    return score;
  } catch { return 0; }
}

// ── TECHNICAL DATA FETCHER ────────────────────────────────────────────────────
// Fetches real OHLCV bars from Alpaca and computes indicators for a list of tickers.
// Used by runTechnicalAnalyst so it reasons on actual numbers, not web-search guesses.
async function fetchTechnicalData(tickers) {
  const results = {};
  await Promise.allSettled(tickers.slice(0, 15).map(async ticker => {
    try {
      const alpaca  = getAlpaca();
      const start   = new Date(Date.now() - 30 * 86400000).toISOString().slice(0, 10);
      const barsGen = await alpacaCall(() => alpaca.getBarsV2(ticker, {
        timeframe: "1Day", start, limit: 20, feed: "iex",
      }));
      const bars = [];
      for await (const bar of barsGen) bars.push(bar);
      if (bars.length < 10) return;

      const closes  = bars.map(b => b.c);
      const volumes = bars.map(b => b.v);
      const highs   = bars.map(b => b.h);
      const lows    = bars.map(b => b.l);
      const last    = closes[closes.length - 1];

      // Simple moving averages
      const sma10 = closes.slice(-10).reduce((a,b) => a+b, 0) / 10;
      const sma20 = closes.reduce((a,b) => a+b, 0) / closes.length;

      // RSI-14
      const gains = [], losses = [];
      for (let i = 1; i < closes.length; i++) {
        const d = closes[i] - closes[i-1];
        gains.push(d > 0 ? d : 0);
        losses.push(d < 0 ? -d : 0);
      }
      const avgGain = gains.slice(-14).reduce((a,b) => a+b, 0) / 14;
      const avgLoss = losses.slice(-14).reduce((a,b) => a+b, 0) / 14;
      const rsi = avgLoss === 0 ? 100 : Math.round(100 - (100 / (1 + avgGain / avgLoss)));

      // Volume surge vs 10-day avg
      const avgVol10  = volumes.slice(-11, -1).reduce((a,b) => a+b, 0) / 10;
      const volSurge  = avgVol10 > 0 ? Math.round((volumes[volumes.length-1] / avgVol10) * 100) / 100 : 1;

      // 20-day high/low breakout proximity
      const high20       = Math.max(...highs);
      const low20        = Math.min(...lows);
      const nearBreakout  = last >= high20 * 0.98;
      const nearBreakdown = last <= low20  * 1.02;

      // 5-day price change %
      const priceChange5d = closes.length >= 6
        ? Math.round((last / closes[closes.length - 6] - 1) * 1000) / 10
        : 0;

      results[ticker] = {
        last: Math.round(last * 100) / 100,
        sma10: Math.round(sma10 * 100) / 100,
        sma20: Math.round(sma20 * 100) / 100,
        aboveSma10: last > sma10,
        aboveSma20: last > sma20,
        rsi,
        volSurge,
        nearBreakout,
        nearBreakdown,
        priceChange5d,
      };
    } catch { /* skip — don't crash the scan cycle */ }
  }));
  return results;
}

// ── SPECIALIST ANALYST AGENTS ─────────────────────────────────────────────────
// parseSignals replaced by parseAndValidateSignals from lib/validators.js (Grok fix #2)
// Old regex+try/catch chain removed — now uses structured validation with clear error reporting

// Appended to analyst prompts in bear/high-vol regimes to unlock short selling
function shortNote(regime) {
  return (regime === "bear" || regime === "high-vol")
    ? `\nREGIME NOTE: In ${regime} conditions you may also use action "SHORT" for strongly bearish setups (negative catalyst + weak technicals + sector headwinds). SHORT = open a short position. Use sparingly — require high conviction (≥80%).`
    : "";
}

async function runNewsAnalyst(marketStatus, regime, polyData, memCtx) {
  const system = `You are a News Sentiment Analyst for US equity markets. Regime: ${regime} | Market: ${marketStatus}
Focus ONLY on: earnings surprises, analyst upgrades/downgrades, M&A, FDA approvals, CEO changes.
IGNORE: India, crypto, FX. Sources: Bloomberg, Reuters, WSJ, CNBC, SEC filings.${memCtx}${shortNote(regime)}
Return ONLY valid JSON: {"signals":[{"ticker":"SYM","action":"BUY"|"SELL"|"SHORT"|"WATCH","confidence":0-100,"reasoning":"1 sentence","source":"source"}]} Max 3 signals.`;
  const text = await callClaudeWithSearch(system, `Time: ${etTimeString()} | Search US stock news NOW. Polymarket: ${polyData.slice(0,3).map(m=>m.question).join("; ")}`);
  logDecision("news-analyst", `regime:${regime}`, text);
  return parseAndValidateSignals(text, "news-analyst");
}

async function runTechnicalAnalyst(marketStatus, regime, memCtx) {
  // Combine watchlist with current holdings so we always monitor open positions
  const tickers  = [...new Set([...TECH_WATCHLIST, ...(state.positions || []).map(p => p.symbol)])];
  const techData = await fetchTechnicalData(tickers);
  const dataStr  = Object.entries(techData).map(([tk, d]) =>
    `${tk}: $${d.last} | RSI=${d.rsi} | vol=${d.volSurge}x | SMA10${d.aboveSma10 ? ">" : "<"}SMA20` +
    ` | 5d=${d.priceChange5d > 0 ? "+" : ""}${d.priceChange5d}%` +
    (d.nearBreakout  ? " | NEAR-BREAKOUT"  : "") +
    (d.nearBreakdown ? " | NEAR-BREAKDOWN" : "")
  ).join("\n");

  if (!dataStr) return [];

  const system = `You are a Technical Analysis Specialist for US equity markets. Regime: ${regime} | Market: ${marketStatus}
Analyze the REAL computed technical data below. Rules:
- RSI < 30 = oversold (bullish setup), RSI > 70 = overbought (bearish)
- Volume surge > 1.5x = institutional participation — strong signal
- NEAR-BREAKOUT = price within 2% of 20-day high — high breakout probability
- NEAR-BREAKDOWN = price within 2% of 20-day low — avoid or SHORT in bear regime
- SMA10>SMA20 = bullish cross; SMA10<SMA20 = bearish${memCtx}${shortNote(regime)}
Return ONLY valid JSON: {"signals":[{"ticker":"SYM","action":"BUY"|"SELL"|"SHORT"|"WATCH","confidence":0-100,"reasoning":"specific technical pattern observed","pattern":"pattern name"}]} Max 3 signals.

REAL TECHNICAL DATA (computed from Alpaca bars):
${dataStr}`;

  try {
    const resp = await claudeCall({
      model: "claude-sonnet-4-6", max_tokens: 600, temperature: 0,
      system,
      messages: [{ role: "user", content: `Identify the 3 strongest technical trading opportunities in a ${regime} market from the data above.` }],
    });
    const text = resp.content.filter(b => b.type === "text").map(b => b.text).join("");
    logDecision("technical-analyst", `regime:${regime} tickers:${Object.keys(techData).length}`, text);
    return parseAndValidateSignals(text, "technical-analyst");
  } catch (e) {
    log(`Technical analyst error: ${e.message}`, "error");
    return [];
  }
}

async function runFundamentalAnalyst(marketStatus, regime, memCtx) {
  const system = `You are a Fundamental Analysis Specialist for US equity markets. Regime: ${regime} | Market: ${marketStatus}
Focus ONLY on: revenue growth, margin expansion, P/E vs peers, FCF, guidance revisions, recent 10-Q/10-K.${memCtx}${shortNote(regime)}
Return ONLY valid JSON: {"signals":[{"ticker":"SYM","action":"BUY"|"SELL"|"SHORT"|"WATCH","confidence":0-100,"reasoning":"fundamental thesis","metric":"key metric"}]} Max 3 signals.`;
  const text = await callClaudeWithSearch(system, `Search for US stocks with strong or deteriorating fundamentals. What earnings or guidance changes happened this week?`);
  logDecision("fundamental-analyst", `regime:${regime}`, text);
  return parseAndValidateSignals(text, "fundamental-analyst");
}

async function runSentimentAnalyst(marketStatus, regime, polyData, memCtx) {
  const system = `You are a Market Sentiment Specialist for US equity markets. Regime: ${regime} | Market: ${marketStatus}
Focus ONLY on: unusual options activity, short interest, retail sentiment shifts, institutional positioning, prediction markets.${memCtx}${shortNote(regime)}
Return ONLY valid JSON: {"signals":[{"ticker":"SYM","action":"BUY"|"SELL"|"SHORT"|"WATCH","confidence":0-100,"reasoning":"sentiment driver","sentimentType":"options|insider|social|polymarket"}]} Max 3 signals.`;
  const text = await callClaudeWithSearch(system, `Polymarket: ${polyData.map(m=>`"${m.question}" ${m.probability?(parseFloat(m.probability)*100).toFixed(0)+"% YES":"N/A"}`).join("; ")}. Search for unusual sentiment signals NOW — large options bets, insider buying, short squeeze setups.`);
  logDecision("sentiment-analyst", `regime:${regime}`, text);
  return parseAndValidateSignals(text, "sentiment-analyst");
}

// ── BULL/BEAR DEBATE ─────────────────────────────────────────────────────────
async function runBullBearDebate(sig, altData, mtfScore, regime) {
  const insider = altData.insider?.recentActivity ? "Insider activity detected." : "No insider activity.";
  const options = altData.options?.optionsSignal   ? "Unusual options detected."  : "No options signals.";
  const tf      = `Multi-timeframe: ${mtfScore}/3 align with ${sig.action}`;
  const system  = `Trading committee debate. Regime: ${regime}. Proposed: ${sig.action} ${sig.ticker} @ ${sig.confidence}%. Thesis: ${sig.reasoning}. Data: ${insider} ${options} ${tf}.
REJECT if: MTF score 0-1, regime contradicts trade, bear clearly outweighs bull.
REDUCE if: one concern but thesis holds (drop 10-15%).
PROCEED otherwise.
Return ONLY JSON: {"bullCase":"1 sentence","bearCase":"1 sentence","verdict":"PROCEED"|"REJECT"|"REDUCE","adjustedConfidence":0-100,"reason":"1 sentence"}`;
  try {
    const resp   = await claudeCall({ model: "claude-sonnet-4-6", max_tokens: 400, temperature: 0, messages: [{ role: "user", content: `Debate: ${sig.action} ${sig.ticker}` }], system });
    const text   = resp.content.filter(b => b.type === "text").map(b => b.text).join("");
    logDecision("bull-bear", `${sig.action} ${sig.ticker}`, text);
    const parsed = parseDebateResponse(text);
    return parsed || { verdict: "PROCEED", adjustedConfidence: sig.confidence, reason: "Debate parse failed" };
  } catch { return { verdict: "PROCEED", adjustedConfidence: sig.confidence, reason: "Debate unavailable" }; }
}

// ── RISK MANAGER AGENT ────────────────────────────────────────────────────────
async function runRiskManagerReview(sig, portfolioVal, positions, buyingPower, regime) {
  const sector        = getSector(sig.ticker);
  const sectorCount   = positions.filter(p => SECTOR_TICKERS[sector]?.has(p.symbol)).length;
  const recentLosses  = (state.memory.losingPatterns || []).filter(p => p.regime === regime && Date.now() - new Date(p.date).getTime() < 7 * 86400000).length;
  const system = `Risk Manager. Portfolio: $${portfolioVal.toFixed(0)} | Buying power: $${buyingPower.toFixed(0)} | Open: ${positions.length} | ${sector} sector positions: ${sectorCount} | Regime: ${regime} | Recent losses this regime: ${recentLosses}.
Proposed: ${sig.action} ${sig.ticker} @ ${sig.adjustedConfidence ?? sig.confidence}%.
REJECT if: confidence<65, or regime choppy/high-vol and confidence<85, or 3+ losses this regime this week, or buying power<$50.
Return ONLY JSON: {"decision":"APPROVE"|"REJECT","reason":"1 sentence"}`;
  try {
    const resp = await claudeCall({ model: "claude-sonnet-4-6", max_tokens: 150, temperature: 0, messages: [{ role: "user", content: `Risk review: ${sig.action} ${sig.ticker}` }], system });
    const text = resp.content.filter(b => b.type === "text").map(b => b.text).join("");
    logDecision("risk-manager", `${sig.action} ${sig.ticker}`, text);
    const parsed = parseRiskResponse(text);
    return parsed || { decision: "APPROVE", reason: "Risk review parse failed" };
  } catch { return { decision: "APPROVE", reason: "Risk review unavailable" }; }
}

// ── SELF-REFLECTION ───────────────────────────────────────────────────────────
// outcome: "loss" | "win" | "stale"
// plAmount: signed P&L (negative for losses)
async function runSelfReflection(ticker, regime, signalTypes, entryReason, plAmount, outcome = "loss") {
  try {
    const isWin   = outcome === "win";
    const isStale = outcome === "stale";
    const plAbs   = Math.abs(plAmount);

    const prompt = isWin
      ? `Post-trade review (WIN): Bought ${ticker} in ${regime} regime. Reason: "${entryReason}". ` +
        `Signals: ${signalTypes?.join(",") || "unknown"}. Profit: +$${plAbs.toFixed(2)}.\n` +
        `Return ONLY JSON: {"lesson":"Repeat... (1 sentence — what worked)","reinforceSignalType":"${(signalTypes||[])[0]||"unknown"}","confidence":${Math.min(100,Math.round(plAbs))}}`
      : isStale
      ? `Post-trade review (STALE EXIT): Held ${ticker} in ${regime} regime for too long. Entry reason: "${entryReason}". ` +
        `Signals: ${signalTypes?.join(",") || "unknown"}. Final P&L: $${plAmount.toFixed(2)}.\n` +
        `Return ONLY JSON: {"lesson":"When holding... (1 sentence)","avoidSignalType":"${(signalTypes||[])[0]||"unknown"}","severity":20}`
      : `Post-mortem (LOSS): Bought ${ticker} in ${regime} regime. Reason: "${entryReason}". ` +
        `Signals: ${signalTypes?.join(",") || "unknown"}. Loss: $${plAbs.toFixed(2)}.\n` +
        `Return ONLY JSON: {"lesson":"Avoid... (1 sentence)","avoidSignalType":"${(signalTypes||[])[0]||"unknown"}","severity":${Math.min(100,Math.round(plAbs))}}`;

    const resp = await claudeCall({
      model: "claude-sonnet-4-6", max_tokens: 300, temperature: 0,
      messages: [{ role: "user", content: prompt }],
    });
    const text = resp.content.filter(b => b.type === "text").map(b => b.text).join("").trim();
    logDecision("self-reflection", `${ticker} ${outcome}`, text);

    let parsed;
    try { parsed = JSON.parse(text.replace(/```json|```/g, "").trim()); }
    catch { parsed = { lesson: text, avoidSignalType: (signalTypes||[])[0] || "unknown", severity: 10 }; }

    // Always record the lesson (wins and losses both)
    state.memory.reflections = [...(state.memory.reflections||[]), {
      date: new Date().toISOString(), ticker, outcome, lesson: parsed.lesson || text,
    }].slice(-20);

    if (!isWin) {
      // Losing patterns — used to penalize similar setups in future prompts
      state.memory.losingPatterns = [...(state.memory.losingPatterns||[]), {
        ticker, regime, signalTypes,
        reason:          entryReason,
        date:            new Date().toISOString(),
        avoidSignalType: parsed.avoidSignalType || "unknown",
        severity:        parsed.severity || 10,
      }].slice(-50);
    } else {
      // Winning patterns — reinforce what works
      state.memory.winningPatterns = [...(state.memory.winningPatterns||[]), {
        ticker, regime, signalTypes,
        reason:               entryReason,
        date:                 new Date().toISOString(),
        reinforceSignalType:  parsed.reinforceSignalType || (signalTypes||[])[0] || "unknown",
        confidence:           parsed.confidence || 50,
      }].slice(-50);
    }

    // Track regime win/loss rates
    if (!state.memory.regimeWinRates[regime]) state.memory.regimeWinRates[regime] = { wins: 0, losses: 0 };
    if (isWin) state.memory.regimeWinRates[regime].wins++;
    else       state.memory.regimeWinRates[regime].losses++;

    persistState();
    log(`🧠 Reflection [${outcome}]: ${parsed.lesson || text}`, "info");
  } catch { /* never crash */ }
}

// ── MEMORY CONTEXT ────────────────────────────────────────────────────────────
function buildMemoryContext() {
  const mem    = state.memory;
  const regime = state.regime;
  if (!mem) return "";
  const parts = [];

  // Recent learned lessons (wins and losses)
  if (mem.reflections?.length > 0) {
    const recent = mem.reflections.slice(-6);
    const wins   = recent.filter(r => r.outcome === "win");
    const losses = recent.filter(r => r.outcome !== "win");
    if (losses.length > 0)
      parts.push(`LESSONS FROM LOSSES:\n${losses.map(r => `- ${r.lesson}`).join("\n")}`);
    if (wins.length > 0)
      parts.push(`PATTERNS THAT WORKED:\n${wins.map(r => `- ${r.lesson}`).join("\n")}`);
  }

  // Winning signal types in the current regime (reinforce what works)
  if (regime && regime !== "unknown") {
    const wp           = mem.winningPatterns || [];
    const recentWins   = wp.filter(p => p.regime === regime &&
      Date.now() - new Date(p.date).getTime() < 14 * 86400000);
    const typeCounts   = {};
    recentWins.forEach(p => {
      if (p.reinforceSignalType) typeCounts[p.reinforceSignalType] = (typeCounts[p.reinforceSignalType]||0) + 1;
    });
    const goodTypes = Object.entries(typeCounts).filter(([,c]) => c >= 2).map(([t]) => t);
    if (goodTypes.length > 0) {
      parts.push(`SIGNAL TYPES WITH RECENT WINS in ${regime}: ${goodTypes.join(", ")} — these patterns have been profitable`);
    }
  }

  // Regime win rate — tell analysts if current regime is historically weak/strong
  if (regime && regime !== "unknown" && mem.regimeWinRates?.[regime]) {
    const rates = mem.regimeWinRates[regime];
    const total = rates.wins + rates.losses;
    if (total >= 3) {
      const wr = Math.round(rates.wins / total * 100);
      const verdict = wr < 40 ? "be very selective — historically weak" :
                      wr > 65 ? "regime is favorable for this system"   : "mixed results";
      parts.push(`WIN RATE in ${regime} regime: ${wr}% (${rates.wins}W/${rates.losses}L) — ${verdict}`);
    }
  }

  // Signal types that consistently lose in the current regime (last 14 days)
  if (regime && regime !== "unknown") {
    const lp          = mem.losingPatterns || [];
    const recentLosses = lp.filter(p => p.regime === regime &&
      Date.now() - new Date(p.date).getTime() < 14 * 86400000);
    const typeCounts  = {};
    recentLosses.forEach(p => {
      if (p.avoidSignalType) typeCounts[p.avoidSignalType] = (typeCounts[p.avoidSignalType]||0) + 1;
    });
    const badTypes = Object.entries(typeCounts).filter(([,c]) => c >= 2).map(([t]) => t);
    if (badTypes.length > 0) {
      parts.push(`AVOID signal types in ${regime} regime (recent losses): ${badTypes.join(", ")} — require higher confidence if using these`);
    }
  }

  // Tickers with recent losses — block re-entry for 7 days
  const lp            = mem.losingPatterns || [];
  const recentLosers  = [...new Set(
    lp.filter(p => Date.now() - new Date(p.date).getTime() < 7 * 86400000).map(p => p.ticker)
  )];
  if (recentLosers.length > 0) {
    parts.push(`RECENT LOSERS — do not generate BUY/SHORT for these within 7 days: ${recentLosers.join(", ")}`);
  }

  return parts.length > 0 ? `\n\n${parts.join("\n")}` : "";
}

// ── ITEM 5: MACRO CALENDAR AWARENESS ─────────────────────────────────────────
// Check if a major macro event is today or tomorrow — FOMC, CPI, NFP.
// If so, raise minimum confidence threshold and warn in prompt.
const MACRO_KEYWORDS = /FOMC|Federal Reserve|rate decision|CPI|inflation report|NFP|nonfarm payroll|jobs report|GDP|unemployment/i;

async function fetchMacroRiskToday() {
  try {
    const res  = await rfetch(
      `https://data.alpaca.markets/v1beta1/news?limit=20&start=${new Date().toISOString().slice(0,10)}`,
      { headers: { "APCA-API-KEY-ID": runtimeConfig.alpacaKey, "APCA-API-SECRET-KEY": runtimeConfig.alpacaSecret } },
      { retries: 2, timeoutMs: 8000, label: "Alpaca-macro" }
    );
    const data = await res.json();
    const news = data?.news || [];
    const hits = news.filter(n => MACRO_KEYWORDS.test(n.headline || ""));
    if (hits.length > 0) {
      log(`⚠️ Macro event detected today: ${hits[0].headline}`, "info");
      return { risk: true, event: hits[0].headline };
    }
    return { risk: false, event: null };
  } catch { return { risk: false, event: null }; }
}

// ── ITEM 1: HOLDINGS CONTEXT FOR ANALYSTS ────────────────────────────────────
// Analysts should know what we already own so they don't suggest stocks
// that would be filtered out anyway at the trade execution level.
function buildHoldingsContext() {
  const pos = state.positions || [];
  if (pos.length === 0) return "";
  const held = pos.map(p => `${p.symbol} (${parseFloat(p.unrealized_plpc||0)*100 > 0 ? "+" : ""}${(parseFloat(p.unrealized_plpc||0)*100).toFixed(1)}%)`).join(", ");
  return `\nCURRENTLY HELD (do not generate BUY for these): ${held}`;
}

// ── ITEM 8: SIGNAL ANOMALY DETECTION ─────────────────────────────────────────
// If analysts produce 0 parseable signals 3 scans in a row, something is wrong.
function trackSignalHealth(signalCount) {
  if (signalCount === 0) {
    state.signalHealth.parseFailStreak++;
    if (state.signalHealth.parseFailStreak >= 3) {
      const lastAlert = state.signalHealth.lastAlertSent;
      const hoursSince = lastAlert ? (Date.now() - new Date(lastAlert).getTime()) / 3600000 : 999;
      if (hoursSince >= 4) {
        state.signalHealth.lastAlertSent = new Date().toISOString();
        log("⚠️ Signal anomaly: 3+ consecutive scans produced no signals — check ANTHROPIC_API_KEY and prompt health", "error");
        sendAlert("⚠️ Nyxis signal anomaly", `${state.signalHealth.parseFailStreak} consecutive scans produced no signals. Check Railway logs.`, "urgent").catch(()=>{});
      }
    }
  } else {
    state.signalHealth.parseFailStreak = 0;
  }
}

// ── ITEM 9: TOTAL COST TRACKER ───────────────────────────────────────────────
// Adds Railway ($5/mo fixed) and Alpaca (free for paper, note for live) to cost display.
function getTotalMonthlyCostEstimate() {
  const railwayCost  = 5.00; // Hobby plan
  // Use weekly spend to project monthly: weeklySpend * ~4.3 weeks/month
  const claudeMonthly = costWeek.usd > 0 ? costWeek.usd * (30 / 7) : costToday.usd * 30;
  return {
    claude:  parseFloat(claudeMonthly.toFixed(2)),
    railway: railwayCost,
    alpaca:  runtimeConfig.paper ? 0 : "varies",
    total:   parseFloat((claudeMonthly + railwayCost).toFixed(2)),
  };
}

// ── MULTI-AGENT SCAN CYCLE ────────────────────────────────────────────────────
async function runScanCycle() {
  return scanMutex.runExclusive(() => _runScanCycleInner());
}

async function _runScanCycleInner() {
  state.cycleCounts.scan++;
  const tier         = getCurrentTier();
  state.scanTier     = tier.label;
  const intervalMin  = Math.round(getScanIntervalMs() / 60000);

  // Auto-engage/disengage night mode based on time (skip if user forced it manually)
  if (!nightModeManual) {
    if (isOffHours() && !nightMode) {
      nightMode = true;
      log("🌙 Night mode auto-engaged — off-hours, running technical analyst only", "info");
    } else if (!isOffHours() && nightMode) {
      nightMode = false;
      log("☀️ Night mode disengaged — market hours approaching, full analyst pipeline", "info");
    }
  }

  const modeLabel = nightMode ? "🌙night" : liteMode ? "⚡lite" : "full";
  log(`── Scan #${state.cycleCounts.scan} · ${tier.label} · ${modeLabel} · next in ${intervalMin}min ──`, "info");

  // Cost kill-switch — skip scan entirely if daily hard limit reached
  resetCostIfNewDay();
  if (costToday.hardKilled) {
    log("🛑 Scan skipped — daily cost hard limit reached. Resumes tomorrow.", "info");
    return;
  }

  try {
  // Night mode: reuse the last known regime (market hasn't moved since close).
  // detectMarketRegime() already caches by day, but skipping the Alpaca bar fetches
  // entirely avoids the cold-start cost on the first overnight scan of a new day.
  const regime       = (nightMode && state.regime && state.regime !== "unknown")
    ? state.regime
    : await detectMarketRegime();
  const marketStatus = isMarketHours() ? "OPEN" : "CLOSED";
  const memCtx       = buildMemoryContext();
  const holdingsCtx  = buildHoldingsContext();           // Item 1

  // Night mode skips expensive alt-data fetches — only technical data matters overnight
  let polyData, macroCtx;
  if (nightMode) {
    polyData = [];
    macroCtx = "";
    log("🌙 Skipping Polymarket/FRED/macro-risk fetches (off-hours)", "info");
  } else {
    polyData = await fetchPolymarketSignals();
    const macroRisk = await fetchMacroRiskToday();       // Item 5
    if (macroRisk.risk) log(`⚠️ Macro event: ${macroRisk.event} — raising thresholds`, "info");
    macroCtx = macroRisk.risk
      ? `\nMACRO EVENT TODAY: "${macroRisk.event}" — reduce all confidence by 15, prefer WATCH`
      : "";
    const fredData = await fetchFredMacro();
    if (fredData) log(`FRED: CPI=${fredData[0]?.latest} UNRATE=${fredData[1]?.latest} DFF=${fredData[2]?.latest}`, "info");
  }

  const ctx = memCtx + holdingsCtx + macroCtx;

  // Step 1: Analysts — night mode = tech only, lite = news+tech, full = all 4
  const safe = fn => fn.catch(e => { log(`Analyst error: ${e.message}`, "error"); return []; });
  let newsS, techS, fundS, sentS;
  if (nightMode) {
    log("🌙 Night mode: running technical analyst only (~$0.01/scan)", "info");
    techS = await safe(runTechnicalAnalyst(marketStatus, regime, ctx));
    newsS = []; fundS = []; sentS = [];
  } else if (liteMode) {
    log("⚡ Lite mode: running 2 analysts (news + technical) to conserve API budget", "info");
    [newsS, techS] = await Promise.all([
      safe(runNewsAnalyst(marketStatus, regime, polyData, ctx)),
      safe(runTechnicalAnalyst(marketStatus, regime, ctx)),
    ]);
    fundS = []; sentS = [];
  } else {
    log("Running 4 specialist analysts...", "info");
    [newsS, techS, fundS, sentS] = await Promise.all([
      safe(runNewsAnalyst(marketStatus, regime, polyData, ctx)),
      safe(runTechnicalAnalyst(marketStatus, regime, ctx)),
      safe(runFundamentalAnalyst(marketStatus, regime, ctx)),
      safe(runSentimentAnalyst(marketStatus, regime, polyData, ctx)),
    ]);
  }
  const modeTag = nightMode ? " (night)" : liteMode ? " (lite)" : "";
  log(`Analysts: News=${newsS.length} Tech=${techS.length} Fund=${fundS.length} Sent=${sentS.length}${modeTag}`, "info");

  // Step 2: Merge — resolve conflicts, then apply conviction boost for agreement
  const allSigs = [...newsS, ...techS, ...fundS, ...sentS];
  const tm = {};
  for (const sig of allSigs) {
    if (!sig.ticker) continue;
    if (!tm[sig.ticker]) tm[sig.ticker] = {
      ...sig, signalTypes: [], analystCount: 0,
      buyVotes: 0, sellVotes: 0, shortVotes: 0, watchVotes: 0,
      buyConfSum: 0, sellConfSum: 0, shortConfSum: 0,
    };
    const t = tm[sig.ticker];
    t.analystCount++;
    if      (sig.action === "BUY")   { t.buyVotes++;   t.buyConfSum   += sig.confidence; }
    else if (sig.action === "SELL")  { t.sellVotes++;  t.sellConfSum  += sig.confidence; }
    else if (sig.action === "SHORT") { t.shortVotes++; t.shortConfSum += sig.confidence; }
    else                             { t.watchVotes++; }
    if (sig.reasoning) t.reasoning = sig.reasoning;
    if      (newsS.includes(sig)) t.signalTypes.push("news");
    else if (techS.includes(sig)) t.signalTypes.push("technical");
    else if (fundS.includes(sig)) t.signalTypes.push("fundamental");
    else                          t.signalTypes.push("sentiment");
  }

  // Resolve action: conflict → penalize; consensus → boost
  const candidates = Object.values(tm).map(t => {
    const hasConflict = (t.buyVotes > 0 || t.shortVotes > 0) && t.sellVotes > 0;

    if (hasConflict) {
      // Mixed signals — dominant side wins at 75% confidence
      const buyTotal   = t.buyVotes + t.shortVotes;
      const sellTotal  = t.sellVotes;
      if (buyTotal > sellTotal) {
        t.action     = t.buyVotes >= t.shortVotes ? "BUY" : "SHORT";
        t.confidence = Math.round((t.buyVotes >= t.shortVotes ? t.buyConfSum / t.buyVotes : t.shortConfSum / t.shortVotes) * 0.75);
        log(`Conflict on ${t.ticker}: ${buyTotal} bullish vs ${sellTotal} SELL — using ${t.action} at reduced confidence`, "info");
      } else if (sellTotal > buyTotal) {
        t.action     = "SELL";
        t.confidence = Math.round(t.sellConfSum / t.sellVotes * 0.75);
        log(`Conflict on ${t.ticker}: ${buyTotal} bullish vs ${sellTotal} SELL — using SELL at reduced confidence`, "info");
      } else {
        t.action     = "WATCH";
        t.confidence = 50;
        log(`Conflict on ${t.ticker}: equal bullish/bearish votes — downgraded to WATCH`, "info");
      }
    } else if (t.buyVotes > 0)   { t.action = "BUY";   t.confidence = Math.round(t.buyConfSum   / t.buyVotes);   }
    else if (t.shortVotes > 0)   { t.action = "SHORT";  t.confidence = Math.round(t.shortConfSum / t.shortVotes); }
    else if (t.sellVotes > 0)    { t.action = "SELL";   t.confidence = Math.round(t.sellConfSum  / t.sellVotes);  }

    // Conviction boost: multiplicative reward for multi-analyst consensus (same side)
    if (!hasConflict) {
      const agreeCount = Math.max(t.buyVotes, t.sellVotes, t.shortVotes);
      if      (agreeCount >= 4) t.confidence = Math.min(98, Math.round(t.confidence * 1.30));
      else if (agreeCount >= 3) t.confidence = Math.min(97, Math.round(t.confidence * 1.20));
      else if (agreeCount >= 2) t.confidence = Math.min(95, Math.round(t.confidence * 1.10));
    }
    return t;
  })
    .sort((a,b) => (b.analystCount*10+b.confidence)-(a.analystCount*10+a.confidence))
    .slice(0, 6);
  log(`${candidates.length} candidates after merge`, "info");

  // Step 3: Debate + alt data + MTF for actionable signals
  // Night mode skips debate entirely — tech signals go straight through with a confidence cap
  let survived;
  if (nightMode) {
    survived = candidates.slice(0, 4).map(sig => ({
      ...sig,
      confidence: Math.min(sig.confidence, 75), // cap confidence — no debate validation
      reasoning: `[night-scan] ${sig.reasoning || "technical signal"}`,
      nightScan: true, // flag: must be superseded by a daytime scan before execution
    }));
    log(`🌙 Night mode: ${survived.length} signals queued (nightScan=true, blocked from execution until market-hours scan)`, "info");
  } else {
    survived = [];
    for (const sig of candidates.slice(0, 4)) {
      if (sig.action === "WATCH") { survived.push(sig); continue; }
      const [insider, optSig] = await Promise.all([fetchInsiderActivity(sig.ticker), fetchOptionsSignals(sig.ticker)]);
      const mtf     = await getMultiTimeframeScore(sig.ticker, sig.action);
      const debate  = await runBullBearDebate(sig, { insider, options: optSig }, mtf, regime);
      log(`Debate ${sig.ticker}: ${debate.verdict} (${debate.adjustedConfidence}%) — ${debate.reason}`, "info");
      if (debate.verdict === "REJECT") continue;
      survived.push({ ...sig, confidence: debate.adjustedConfidence, reasoning: debate.reason,
        bullCase: debate.bullCase, bearCase: debate.bearCase, mtfScore: mtf,
        altData: { insiderActivity: insider.recentActivity, optionsSignal: optSig.optionsSignal } });
    }
    log(`${survived.length} signals survived debate`, "info");
  }

  // Step 4: Merge into state
  const newSignals = survived.map(s => ({ ...s, acted: false, timestamp: new Date().toISOString() }));
  const existing   = state.signals.filter(s => !newSignals.find(n => n.ticker === s.ticker));
  state.signals    = [...newSignals, ...existing].slice(0, 20);
  if (polyData.length > 0) state.polySignals = polyData;
  log(`${regime} · ${newSignals.length} new signals from ${allSigs.length} analyst outputs`, "info");

  // Item 8 — track signal health
  trackSignalHealth(allSigs.length);

  } catch (e) {
    log(`Scan cycle error — scheduler will continue: ${e.message}`, "error");
  }
}

// ── TRADE CYCLE LOCK (Grok fix #3 — replaced boolean flag with mutex) ────────
// Mutex prevents overlapping trade cycles — no race conditions on state mutation.
async function runTradeCycle() {
  return tradeMutex.runExclusive(() => _runTradeCycle());
}

async function _runTradeCycle() {
  if (!isMarketHours()) {
    log("Market closed — skipping trade cycle (scanning continues)", "info");
    state.marketOpen        = false;
    state.hardStop.dayOpenValue = null; // reset for next open
    return;
  }

  state.marketOpen = true;
  state.cycleCounts.trade++;
  log(`── Trade cycle #${state.cycleCounts.trade} ──`, "trade");
  state.nextTrade = new Date(Date.now() + TRADE_INTERVAL_MS).toISOString();

  const alpaca = getAlpaca();
  // Fix 6 — reconcile any pending limit orders from prior cycles
  await reconcileOpenOrders(alpaca);

  await refreshPortfolio();
  await snapshotEquityCurve(); // daily equity curve point

  const portfolio    = state.portfolio;
  const positions    = state.positions;
  const heldSymbols  = positions.map(p => p.symbol);
  const portfolioVal = parseFloat(portfolio?.portfolio_value || 0);
  let   buyingPower  = parseFloat(portfolio?.buying_power   || 0);
  const risk         = RISK_CONFIG[runtimeConfig.riskLevel] || RISK_CONFIG["moderate"];

  if (portfolioVal === 0) {
    log("Portfolio value is 0 — skipping trade (portfolio refresh may have failed)", "error");
    return;
  }

  // ── Signal expiry — type-aware TTL ───────────────────────────────────────────
  const now = Date.now();
  function signalTtl(s) {
    const primary = Array.isArray(s.signalTypes) ? s.signalTypes[0] : null;
    return (primary && SIGNAL_EXPIRY_BY_TYPE[primary]) || SIGNAL_EXPIRY_MS;
  }
  const expiredCount = state.signals.filter(s => now - new Date(s.timestamp).getTime() > signalTtl(s)).length;
  if (expiredCount > 0) {
    state.signals = state.signals.filter(s => now - new Date(s.timestamp).getTime() <= signalTtl(s));
    log(`Expired ${expiredCount} stale signal(s) (type-aware TTL)`, "info");
  }

  // ── Record day open value, check daily drawdown hard stop ────────────────────
  resetDayTracking(portfolioVal);
  if (await checkDailyDrawdown(portfolioVal)) {
    log("Trading halted for the day — daily loss limit breached", "error");
    return;
  }

  // ── Per-position stop losses + profit taking ──────────────────────────────────
  if (positions.length > 0) {
    await checkPositionExits(positions);
    await refreshPortfolio(); // refresh after any exits
  }

  // ── FIX 4: Regime-based trade gate ───────────────────────────────────────────
  // Enforce regime rules at code level — don't rely solely on prompt instructions
  const regimeMinConf = state.regime === "high-vol" ? Math.max(risk.minConf, 85)
                      : state.regime === "bear"     ? Math.max(risk.minConf, 85)
                      : state.regime === "choppy"   ? Math.max(risk.minConf, 90)
                      : risk.minConf; // bull or unknown — use normal threshold

  if (state.regime === "choppy" || state.regime === "high-vol") {
    log(`Regime (${state.regime}): elevated confidence threshold ${regimeMinConf}% required`, "info");
  }

  // ── FIX 2: Signal quality gate — require at least 2 signal types to trade ────
  const MIN_SIGNAL_TYPES = state.regime === "bull" ? 1 : 2;

  const candidates = state.signals
    .filter(s => !s.acted && s.confidence >= regimeMinConf)
    .filter(s => {
      // Block night-scan signals from executing — they need daytime analyst confirmation.
      // A daytime scan replaces the signal for the same ticker (Step 4), clearing nightScan.
      if (s.nightScan) {
        log(`${s.ticker} night-scan signal held — awaiting daytime confirmation`, "info");
        return false;
      }
      return true;
    })
    .filter(s => s.action === "BUY" || s.action === "SELL" ||
      (s.action === "SHORT" && (state.regime === "bear" || state.regime === "high-vol")))
    .filter(s => {
      if (s.action === "BUY")   return !heldSymbols.includes(s.ticker);
      if (s.action === "SELL")  return heldSymbols.includes(s.ticker);
      if (s.action === "SHORT") {
        // Don't short something we hold long — that would just close the long
        const pos = positions.find(p => p.symbol === s.ticker);
        return !pos || parseFloat(pos.qty || 0) < 0; // not held, or already short
      }
      return false;
    })
    .filter(s => {
      const types = Array.isArray(s.signalTypes) ? s.signalTypes.length : 1;
      if (types < MIN_SIGNAL_TYPES) {
        log(`Signal ${s.ticker} filtered — only ${types} signal type(s), need ${MIN_SIGNAL_TYPES}`, "info");
        return false;
      }
      return true;
    })
    .filter(s => {
      // ── FIX 2: Trade cooldown — skip if same ticker traded recently ────────
      if (isOnCooldown(s.ticker)) {
        log(`${s.ticker} is on cooldown — skipping (last traded < 2 hours ago)`, "info");
        return false;
      }
      return true;
    })
    .sort((a, b) => b.confidence - a.confidence);

  if (candidates.length === 0) {
    log("No actionable signals above confidence threshold", "info");
    return;
  }

  // Fix 9 — act on top 2 signals per cycle (if buying power allows both)
  const toAct = candidates.slice(0, 2);

  for (const signal of toAct) {
    log(`Acting on: [${signal.action}] ${signal.ticker} — ${signal.confidence}% confidence (regime: ${state.regime})`, "trade");
    if (signal.reasoning) log(signal.reasoning, "info");

    if (signal.action === "BUY") {
      const allowed = checkConcentrationRisk(signal.ticker, positions, portfolioVal);
      if (!allowed) {
        log(`Skipped ${signal.ticker} — concentration risk limit reached`, "info");
        continue;
      }

      // Fix 1 — PDT protection
      if (wouldTriggerPDT(signal.ticker, portfolioVal)) continue;

      // Fix 4 — block BUY if we just closed this position this cycle
      if (closingPositions.has(signal.ticker)) {
        log(`Skipped BUY ${signal.ticker} — position was just closed this cycle`, "info");
        continue;
      }

      const adjPct = getVolatilityAdjustedPct(signal.ticker, risk.pct);
      const tradeNotional = await calcPositionSize(signal.ticker, portfolioVal, adjPct);

      // Fix 10 — minimum notional guard
      if (!isAboveMinimum(tradeNotional)) continue;

      if (buyingPower < parseFloat(tradeNotional)) {
        log(`Skipped — insufficient buying power for ${signal.ticker}`, "info");
        continue;
      }

      // Fix 7 — liquidity gate: check bid-ask spread + price floor
      const liqCheck = await checkLiquidity(signal.ticker);
      if (!liqCheck.ok) {
        log(`Skipped BUY ${signal.ticker} — ${liqCheck.reason}`, "info");
        continue;
      }

      // Earnings check
      if (await hasUpcomingEarnings(signal.ticker)) {
        log(`Skipped BUY ${signal.ticker} — earnings in next 3 days (gap risk)`, "info");
        continue;
      }

      // Risk manager final veto — context-aware agent review before order
      const riskReview = await runRiskManagerReview(signal, portfolioVal, positions, buyingPower, state.regime);
      if (riskReview.decision === "REJECT") {
        log(`Risk manager rejected ${signal.ticker}: ${riskReview.reason}`, "info");
        continue;
      }
      log(`Risk manager approved ${signal.ticker}: ${riskReview.reason}`, "info");

      // Human veto mode — queue trade for manual approval instead of executing
      if (humanVetoMode) {
        const approvalId = `veto-${Date.now()}-${signal.ticker}`;
        pendingApprovals.push({
          id: approvalId, signal, tradeNotional: parseFloat(tradeNotional),
          timestamp: new Date().toISOString(),
        });
        log(`🛑 Veto mode: ${signal.action} ${signal.ticker} queued for human approval`, "info");
        signal.acted = true; // prevent re-queuing on next cycle
        continue;
      }

      // Limit order at 0.5% above last price
      let limitPrice = null;
      let limitQty   = null;
      try {
        const tradesMap   = await alpacaCall(() => alpaca.getLatestTrades([signal.ticker], { feed: "iex" }));
        const latestTrade = tradesMap?.[signal.ticker] || tradesMap?.get?.(signal.ticker);
        const lastPrice   = parseFloat(latestTrade?.p || latestTrade?.price || 0);
        if (lastPrice > 0) {
          limitPrice = parseFloat((lastPrice * 1.005).toFixed(2));
          limitQty   = Math.floor(parseFloat(tradeNotional) / limitPrice);
        }
      } catch { /* fallback to market */ }

      const orderParams = (limitPrice && limitQty && limitQty >= 1) ? {
        symbol:        signal.ticker,
        qty:           String(limitQty),
        side:          "buy",
        type:          "limit",
        limit_price:   limitPrice.toFixed(2),
        time_in_force: "day",
      } : {
        symbol:        signal.ticker,
        notional:      tradeNotional.toFixed(2),
        side:          "buy",
        type:          "market",
        time_in_force: "day",
      };

      try {
        const order = await alpacaCall(() => alpaca.createOrder(orderParams));
        log(`BUY order placed: ${signal.ticker} ${limitPrice ? `limit @$${limitPrice} (${limitQty} shares)` : `market $${tradeNotional}`}`, "success");

        // Fix 2 — confirm fill for market orders; track pending for limit orders
        if (orderParams.type === "market") {
          const { filled } = await waitForFill(alpaca, order.id, 15000);
          if (filled) {
            recordTrade(signal.ticker, "buy", tradeNotional, state.positions, signal.signalTypes, signal.reasoning);
            log(`BUY confirmed filled: ${signal.ticker}`, "success");
          } else {
            log(`BUY not confirmed filled for ${signal.ticker} — not recording`, "error");
          }
        } else {
          // Limit order — track it for next cycle reconciliation
          state.pendingOrders.push({
            id: order.id, ticker: signal.ticker, side: "buy",
            qty: limitQty, limitPrice, placedAt: new Date().toISOString(),
            signalTypes: signal.signalTypes || [],
            reasoning:   signal.reasoning  || "",
          });
          log(`Limit order queued for ${signal.ticker} — will confirm fill next cycle`, "info");
        }
        setCooldown(signal.ticker);
        buyingPower -= parseFloat(tradeNotional); // deduct so next signal sees accurate power
      } catch (e) {
        log(`BUY failed for ${signal.ticker}: ${e.message}`, "error");
      }

    } else if (signal.action === "SELL") {
      if (humanVetoMode) {
        const approvalId = `veto-${Date.now()}-${signal.ticker}`;
        pendingApprovals.push({ id: approvalId, signal, tradeNotional: 0, timestamp: new Date().toISOString() });
        log(`🛑 Veto mode: SELL ${signal.ticker} queued for human approval`, "info");
        signal.acted = true;
        continue;
      }
      const pos = positions.find(p => p.symbol === signal.ticker);
      try {
        const closeOrder = await alpacaCall(() => alpaca.closePosition(signal.ticker));
        // Wait for fill confirmation — use actual fill price instead of stale market_value
        let saleValue = parseFloat(pos?.market_value || 0);
        if (closeOrder?.id) {
          const { filled, order: fillOrder } = await waitForFill(alpaca, closeOrder.id, 15000);
          if (filled && fillOrder?.filled_avg_price && pos?.qty) {
            saleValue = parseFloat(fillOrder.filled_avg_price) * Math.abs(parseFloat(pos.qty));
          }
        }
        log(`SELL executed: Closed ${signal.ticker}`, "success");
        recordDayTrade(signal.ticker);
        recordTrade(signal.ticker, "sell", saleValue, state.positions, signal.signalTypes, signal.reasoning, "signal");
        setCooldown(signal.ticker);
      } catch (e) {
        log(`SELL failed for ${signal.ticker}: ${e.message}`, "error");
      }

    } else if (signal.action === "SHORT") {
      if (humanVetoMode) {
        const approvalId = `veto-${Date.now()}-${signal.ticker}`;
        pendingApprovals.push({ id: approvalId, signal, tradeNotional: 0, timestamp: new Date().toISOString() });
        log(`🛑 Veto mode: SHORT ${signal.ticker} queued for human approval`, "info");
        signal.acted = true;
        continue;
      }
      // Short selling — only in bear/high-vol regimes (already gated above)
      const allowed = checkConcentrationRisk(signal.ticker, positions, portfolioVal);
      if (!allowed) { log(`Skipped SHORT ${signal.ticker} — concentration limit`, "info"); continue; }
      if (wouldTriggerPDT(signal.ticker, portfolioVal)) continue;

      // Shorts use 70% of normal position size — more conservative
      const adjShortPct = getVolatilityAdjustedPct(signal.ticker, risk.pct * 0.7);
      const shortNotional = await calcPositionSize(signal.ticker, portfolioVal, adjShortPct);
      if (!isAboveMinimum(shortNotional)) continue;
      if (buyingPower < shortNotional) {
        log(`Skipped SHORT ${signal.ticker} — insufficient buying power`, "info");
        continue;
      }

      // Liquidity gate + get current price to calculate share qty
      const shortLiq = await checkLiquidity(signal.ticker);
      if (!shortLiq.ok) { log(`Skipped SHORT ${signal.ticker} — ${shortLiq.reason}`, "info"); continue; }
      let shortPrice = 0;
      try {
        const tmap  = await alpacaCall(() => alpaca.getLatestTrades([signal.ticker], { feed: "iex" }));
        const lt    = tmap?.[signal.ticker] || tmap?.get?.(signal.ticker);
        shortPrice  = parseFloat(lt?.p || lt?.price || 0);
      } catch {}
      if (shortPrice <= 0) { log(`Skipped SHORT ${signal.ticker} — could not get price`, "info"); continue; }

      const shortQty = Math.floor(shortNotional / shortPrice);
      if (shortQty < 1) { log(`Skipped SHORT ${signal.ticker} — qty < 1`, "info"); continue; }

      const riskReview = await runRiskManagerReview(signal, portfolioVal, positions, buyingPower, state.regime);
      if (riskReview.decision === "REJECT") {
        log(`Risk manager rejected SHORT ${signal.ticker}: ${riskReview.reason}`, "info");
        continue;
      }

      try {
        const order = await alpacaCall(() => alpaca.createOrder({
          symbol: signal.ticker, qty: String(shortQty),
          side: "sell", type: "market", time_in_force: "day",
        }));
        const { filled } = await waitForFill(alpaca, order.id, 15000);
        if (filled) {
          recordTrade(signal.ticker, "short", shortNotional, state.positions, signal.signalTypes, signal.reasoning);
          log(`SHORT opened: ${signal.ticker} ${shortQty} shares @~$${shortPrice.toFixed(2)} (regime: ${state.regime})`, "success");
          setCooldown(signal.ticker);
          await sendAlert(`📉 Short Opened: ${signal.ticker}`, `Shorted ${shortQty} shares at ~$${shortPrice.toFixed(2)}. Regime: ${state.regime}.`, "default");
        } else {
          log(`SHORT not confirmed filled for ${signal.ticker}`, "error");
        }
      } catch (e) {
        log(`SHORT failed for ${signal.ticker}: ${e.message}`, "error");
      }
    }

    // Mark signal acted
    state.signals = state.signals.map(s =>
      s.ticker === signal.ticker && s.timestamp === signal.timestamp ? { ...s, acted: true } : s
    );
  }

  setTimeout(refreshPortfolio, 4000);
}

// ── AGENT CONTROL ─────────────────────────────────────────────────────────────
// ── FIX 11: WEEKLY PERFORMANCE DIGEST ────────────────────────────────────────
// Sends a Monday morning push summary — P&L, win rate, what the agent is watching.
function scheduleWeeklyDigest() {
  clearTimeout(_weeklyDigestTimer);
  const now = new Date();
  const et  = new Date(now.toLocaleString("en-US", { timeZone: "America/New_York" }));

  // Item 7: Fire Sunday 6pm ET — users can review signals the evening before market opens.
  // Monday 8am gave only 90 minutes before open; Sunday evening removes that race.
  const dayOfWeek = et.getDay(); // 0=Sun
  // If it's Sunday before 6 PM, fire today; otherwise wait until next Sunday
  let daysUntilSunday = dayOfWeek === 0 ? 0 : (7 - dayOfWeek);
  const targetSunday = new Date(et);
  targetSunday.setDate(et.getDate() + daysUntilSunday);
  targetSunday.setHours(18, 0, 0, 0); // 6pm ET
  // If we're past this Sunday's 6 PM, schedule for next week
  if (targetSunday <= et) {
    targetSunday.setDate(targetSunday.getDate() + 7);
  }
  const msUntil = targetSunday - et;

  _weeklyDigestTimer = setTimeout(async () => {
    const perf     = state.performanceCache;
    const pl       = state.taxSummary?.realizedPL || 0;
    const tier     = state.scanTier || "Bootstrapping";
    const watching = state.signals.filter(s => !s.acted).map(s => s.ticker).slice(0, 5).join(", ");
    const costs    = getTotalMonthlyCostEstimate();

    await sendAlert(
      "📊 Nyxis Weekly Digest",
      `Week in review:\n` +
      `Realized P&L: ${pl >= 0 ? "+" : ""}$${pl.toFixed(2)}\n` +
      `Win rate: ${perf?.winRate ?? 0}% (${perf?.wins ?? 0}W / ${perf?.losses ?? 0}L)\n` +
      `Scan tier: ${tier}\n` +
      `On radar: ${watching || "nothing yet"}\n` +
      `Est. monthly cost: $${costs.total} (AI $${costs.claude} + Railway $${costs.railway})`,
      "default"
    );

    scheduleWeeklyDigest(); // reschedule for next Sunday
  }, msUntil);
}

async function startAgent() {
  if (state.running) return;
  if (!ANTHROPIC_API_KEY) {
    log("Cannot start — ANTHROPIC_API_KEY is not set. Add it in Railway → Variables.", "error");
    return;
  }
  state.running = true;
  log("Agent started — scanning 24/7, trading during market hours", "success");
  scheduleDailyReset();
  scheduleWeeklyDigest(); // Fix 11

  // ── Railway keepalive — ping own /health every 25 min to prevent container sleep
  // Railway free tier sleeps after 30 min of inactivity — this keeps it awake
  if (!startAgent._keepaliveTimer) {
    startAgent._keepaliveTimer = setInterval(async () => {
      try {
        await fetch(`http://localhost:${PORT}/health`);
      } catch {} // silently ignore — server is already running
    }, 25 * 60 * 1000);
  }

  await sendAlert(
    "⚡ Nyxis Started",
    `Agent is live. Risk: ${runtimeConfig.riskLevel}. Mode: ${runtimeConfig.paper ? "Paper" : "Live"}.`,
    "default"
  );

  await runScanCycle();
  await runTradeCycle();

  // Adaptive scan scheduler — reschedules itself after each scan
  // using the interval appropriate for the current time of day
  async function scheduleScan() {
    if (!state.running) return;
    const interval = getScanIntervalMs();
    state.nextScan = new Date(Date.now() + interval).toISOString();
    scanTimer = setTimeout(async () => {
      await runScanCycle();
      scheduleScan(); // reschedule with fresh interval
    }, interval);
  }
  scheduleScan();

  tradeTimer = setInterval(runTradeCycle, TRADE_INTERVAL_MS);
}

function stopAgent() {
  clearTimeout(scanTimer);  // scan uses setTimeout (adaptive scheduler)
  clearInterval(tradeTimer);
  clearTimeout(_dailyResetTimer);
  clearTimeout(_weeklyDigestTimer);
  _dailyResetTimer  = null;
  _weeklyDigestTimer = null;
  if (startAgent._keepaliveTimer) {
    clearInterval(startAgent._keepaliveTimer);
    startAgent._keepaliveTimer = null;
  }
  state.running = false;
  log("Agent stopped", "info");
}

// ── API ROUTES ────────────────────────────────────────────────────────────────

// Health check — public, no auth
app.get("/health", (req, res) => res.json({ ok: true, time: new Date().toISOString() }));

// Service worker — served from backend so browsers get a proper same-origin JS file
app.get("/nyxis-sw.js", (req, res) => {
  res.setHeader("Content-Type", "application/javascript");
  res.setHeader("Service-Worker-Allowed", "/");
  res.send(`
self.addEventListener("push", (event) => {
  if (!event.data) return;
  let data = {};
  try { data = event.data.json(); } catch { data = { title: "Nyxis", message: event.data.text() }; }
  const title    = data.title   || "Nyxis";
  const message  = data.message || "";
  const priority = data.priority || "default";
  event.waitUntil(
    self.registration.showNotification(title, {
      body:                message,
      icon:                "/favicon.ico",
      badge:               "/favicon.ico",
      tag:                 "nyxis-alert",
      vibrate:             priority === "urgent" ? [200,100,200,100,200] : [100],
      requireInteraction:  priority === "urgent",
      data:                { url: self.location.origin },
    })
  );
});
self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const target = event.notification.data?.url || "/";
  event.waitUntil(
    clients.matchAll({ type: "window", includeUncontrolled: true }).then((list) => {
      for (const client of list) {
        if (client.url.startsWith(target) && "focus" in client) return client.focus();
      }
      if (clients.openWindow) return clients.openWindow(target);
    })
  );
});
`);
});

// VAPID public key — needed by browser to set up push subscription (public, no auth)
app.get("/vapid-public-key", (req, res) => {
  if (!vapidKeys?.publicKey) {
    return res.status(503).json({ ok: false, error: "Push notifications not available" });
  }
  res.json({ publicKey: vapidKeys.publicKey });
});

// Register a browser push subscription
app.post("/subscribe", requireAuth, (req, res) => {
  const sub = req.body;
  if (!sub?.endpoint) return res.status(400).json({ ok: false, error: "Invalid subscription" });

  // Deduplicate by endpoint
  const exists = pushSubscriptions.some(s => s.endpoint === sub.endpoint);
  if (!exists) {
    pushSubscriptions.push(sub);
    saveSubscriptions();
    log("Browser push subscription registered", "success");
  }
  res.json({ ok: true, total: pushSubscriptions.length });
});

// Unsubscribe (called when user disables notifications)
app.post("/unsubscribe", requireAuth, (req, res) => {
  const { endpoint } = req.body;
  pushSubscriptions = pushSubscriptions.filter(s => s.endpoint !== endpoint);
  saveSubscriptions();
  res.json({ ok: true });
});

// All routes below require the dashboard secret header
app.get("/status", requireAuth, (req, res) => {
  res.json({
    running:      state.running,
    marketOpen:   isMarketHours(),
    anthropicReady: !!ANTHROPIC_API_KEY,   // lets dashboard warn if key is missing
    portfolio:    state.portfolio,
    positions:    state.positions,
    signals:      state.signals,
    polySignals:  state.polySignals || [],
    agentLog:     state.agentLog,
    tradeHistory: (state.taxSummary.trades || []).slice(-50).reverse(),
    cycleCounts:  state.cycleCounts,
    nextScan:     state.nextScan,
    nextTrade:    state.nextTrade,
    lastUpdated:  state.lastUpdated,
    riskLevel:    runtimeConfig.riskLevel,
    paper:        runtimeConfig.paper,
    configured:   !!(runtimeConfig.alpacaKey && runtimeConfig.alpacaSecret),
    regime:       state.regime,
    taxSummary:   state.taxSummary,
    hardStop:     { active: state.hardStop.active, reason: state.hardStop.reason },
    scanTier:     state.scanTier,
    nextTier: (() => {
      const profit = state.taxSummary?.realizedPL || 0;
      const next   = SCAN_TIERS.find(t => t.minProfit > profit);
      return next ? { label: next.label, profitNeeded: next.minProfit - profit } : null;
    })(),
    performance: state.performanceCache || {
      totalTrades: 0, wins: 0, losses: 0, winRate: 0,
      avgGain: 0, avgLoss: 0, bestTrade: 0, worstTrade: 0,
    },
    apiCost: {
      today:       parseFloat(costToday.usd.toFixed(4)),
      calls:       costToday.calls,
      searches:    costToday.searches,
      dailyLimit:  DAILY_COST_LIMIT,
      hardKillAt:  COST_HARD_KILL,
      pctOfLimit:  DAILY_COST_LIMIT > 0 ? Math.round((costToday.usd / DAILY_COST_LIMIT) * 100) : 0,
      hardKilled:  costToday.hardKilled,
      liteMode,
      nightMode,
      nightModeManual,
      scanMode: nightMode ? "night" : liteMode ? "lite" : "full",
      weeklySpend: parseFloat(costWeek.usd.toFixed(4)),
      weeklyLimit: WEEKLY_COST_LIMIT,
      estCostPerScan: nightMode ? 0.01 : liteMode ? 0.04 : 0.10,
      costByMode: {
        full:  parseFloat((costToday.byMode?.full  || 0).toFixed(4)),
        lite:  parseFloat((costToday.byMode?.lite  || 0).toFixed(4)),
        night: parseFloat((costToday.byMode?.night || 0).toFixed(4)),
      },
    },
    vetoMode:         humanVetoMode,
    pendingApprovals: pendingApprovals.length,
    monthlyCost:   getTotalMonthlyCostEstimate(),        // Item 9
    pendingOrders: state.pendingOrders || [],            // Item 10: cancel button in UI
    paperSummary:  state.paperSummary  || null,          // Item 6: pre-live baseline
    userProfile:   state.userProfile   || null,          // Item 12
    signalHealth:  state.signalHealth  || null,          // Item 8
    memory: {                                            // Item 3: surface lessons
      reflectionCount:  (state.memory?.reflections    || []).length,
      lastLesson:       (state.memory?.reflections    || []).slice(-1)[0]?.lesson || null,
      losingPatterns:   (state.memory?.losingPatterns || []).length,
    },
    equityCurve:    state.equityCurve || [],
    analystStats:   computeAnalystStats(),
  });
});

// CSV export of trade history — for taxes and record-keeping
// Pairs BUY/SELL records by ticker (FIFO) to compute per-trade P&L.
app.get("/export-trades", requireAuth, (req, res) => {
  const trades = state.taxSummary?.trades || [];

  // Pair buys and sells FIFO per ticker to compute realised P&L
  const buys = {};   // ticker → [trade, ...]
  const rows = [];

  for (const t of trades) {
    const side = (t.side || "").toLowerCase();
    if (side === "buy") {
      if (!buys[t.ticker]) buys[t.ticker] = [];
      buys[t.ticker].push(t);
      rows.push({ ...t, pl: null, paired: false });
    } else if (side === "sell" || side === "short") {
      const buyQueue = buys[t.ticker] || [];
      const matchedBuy = buyQueue.shift(); // FIFO
      const pl = matchedBuy
        ? (t.notional || 0) - (matchedBuy.notional || 0)
        : null;
      rows.push({ ...t, pl, paired: !!matchedBuy });
    } else {
      rows.push({ ...t, pl: null, paired: false });
    }
  }

  const esc = (s) => `"${String(s || "").replace(/"/g, '""')}"`;
  const header = "Date,Ticker,Side,Notional,RealisedPL,ExitReason,SignalTypes,Reasoning\n";
  const csvRows = rows.map(t =>
    [
      esc(t.date),
      esc(t.ticker),
      esc(t.side),
      (t.notional || 0).toFixed(2),
      t.pl != null ? t.pl.toFixed(2) : "",
      esc(t.exitReason || ""),
      esc((t.signalTypes || []).join(";")),
      esc(t.reasoning || ""),
    ].join(",")
  ).join("\n");

  res.setHeader("Content-Type", "text/csv");
  res.setHeader("Content-Disposition", `attachment; filename="nyxis-trades-${new Date().toISOString().slice(0,10)}.csv"`);
  res.send(header + csvRows);
});

// Fix 6 — manual close position from dashboard
app.post("/close-position", requireAuth, async (req, res) => {
  const { symbol } = req.body;
  if (!symbol) return res.status(400).json({ ok: false, error: "Symbol required" });
  try {
    const alpaca = getAlpaca();
    const pos    = state.positions.find(p => p.symbol === symbol);
    await alpacaCall(() => alpaca.closePosition(symbol));
    log(`Manual close: ${symbol}`, "success");
    if (pos) recordTrade(symbol, "sell", parseFloat(pos.market_value || 0), state.positions, [], "", "manual");
    await sendAlert(`💼 Manual Close: ${symbol}`, `Position in ${symbol} closed manually from dashboard.`, "default");
    setTimeout(refreshPortfolio, 3000);
    res.json({ ok: true });
  } catch (e) {
    log(`Manual close failed for ${symbol}: ${e.message}`, "error");
    res.status(500).json({ ok: false, error: e.message });
  }
});

// Item 10: Cancel all pending limit orders from dashboard
app.post("/cancel-pending-orders", requireAuth, async (req, res) => {
  if (!runtimeConfig.alpacaKey) return res.status(400).json({ ok: false, error: "Keys not configured" });
  try {
    const alpaca   = getAlpaca();
    const cancelled = [];
    for (const pending of state.pendingOrders) {
      try {
        await alpacaCall(() => alpaca.cancelOrder(pending.id));
        cancelled.push(pending.ticker);
        log(`Cancelled pending order: ${pending.ticker} (${pending.id})`, "info");
      } catch (e) {
        log(`Could not cancel order ${pending.id}: ${e.message}`, "error");
      }
    }
    state.pendingOrders = [];
    persistState();
    res.json({ ok: true, cancelled });
  } catch (e) {
    res.status(500).json({ ok: false, error: e.message });
  }
});

// Item 12: Save user financial profile
app.post("/user-profile", requireAuth, (req, res) => {
  const { moneyMeaning, onboarded } = req.body;
  if (moneyMeaning) state.userProfile.moneyMeaning = moneyMeaning;
  if (typeof onboarded === "boolean") state.userProfile.onboarded = onboarded;
  persistState();
  log(`User profile updated: moneyMeaning=${state.userProfile.moneyMeaning}`, "info");
  res.json({ ok: true, userProfile: state.userProfile });
});

// Configure API keys and settings from the UI
app.post("/configure", requireAuth, async (req, res) => {
  if (!req.body) return res.status(400).json({ ok: false, error: "JSON body required" });
  const { alpacaKey, alpacaSecret, riskLevel, paper } = req.body;

  if (!alpacaKey || !alpacaSecret) {
    return res.status(400).json({ ok: false, error: "Alpaca key and secret are required" });
  }
  if (riskLevel && !RISK_CONFIG[riskLevel]) {
    return res.status(400).json({ ok: false, error: "Invalid risk level" });
  }

  // Fix 7 — switching to live mode requires an explicit confirmation header
  const currentlyPaper = runtimeConfig.paper;
  if (paper === false && currentlyPaper === true) {
    const confirmed = req.headers["x-live-mode-confirm"] === "I-understand-this-uses-real-money";
    if (!confirmed) {
      return res.status(400).json({
        ok:    false,
        error: "Switching to live mode requires header: x-live-mode-confirm: I-understand-this-uses-real-money",
        hint:  "Add this header in the Settings panel to confirm you intend to trade with real money.",
      });
    }
    log("⚠️ LIVE MODE ACTIVATED — trading with real money", "error");
    // Item 6: freeze paper trading results as baseline before going live
    if (state.performanceCache && !state.paperSummary) {
      state.paperSummary = {
        capturedAt:  new Date().toISOString(),
        performance: { ...state.performanceCache },
        realizedPL:  state.taxSummary.realizedPL,
        trades:      state.taxSummary.trades.length,
      };
      persistState();
      log("📸 Paper trading summary saved as baseline for live comparison", "info");
    }
  }

  // Stop agent before reconfiguring
  const wasRunning = state.running;
  if (wasRunning) stopAgent();

  runtimeConfig.alpacaKey    = alpacaKey.trim();
  runtimeConfig.alpacaSecret = alpacaSecret.trim();
  if (riskLevel) runtimeConfig.riskLevel = riskLevel;
  if (typeof paper === "boolean") runtimeConfig.paper = paper;

  // Persist keys to disk so they survive Railway restarts
  persistConfig(runtimeConfig);

  // Reset portfolio state on key change
  state.portfolio  = null;
  state.positions  = [];
  state.signals    = [];

  // Verify the keys work
  try {
    const alpaca  = getAlpaca();
    const account = await alpacaCall(() => alpaca.getAccount());
    state.portfolio   = account;
    state.lastUpdated = new Date().toISOString();
    log(`Keys configured — account $${parseFloat(account.portfolio_value).toFixed(2)} (${runtimeConfig.paper ? "paper" : "live"})`, "success");
    if (wasRunning) startAgent();
    res.json({ ok: true, portfolioValue: account.portfolio_value });
  } catch (e) {
    log(`Key configuration failed: ${e.message}`, "error");
    res.status(400).json({ ok: false, error: "Keys rejected by Alpaca — double check them" });
  }
});

app.post("/start", requireAuth, (req, res) => {
  res.json({ ok: true });
  startAgent().catch(e => log(`Agent startup error: ${e.message}`, "error"));
});

app.post("/stop", requireAuth, (req, res) => {
  stopAgent();
  res.json({ ok: true });
});

app.post("/refresh", requireAuth, async (req, res) => {
  await refreshPortfolio();
  res.json({ ok: true, portfolio: state.portfolio, positions: state.positions });
});

// Force an immediate scan + trade cycle (user-triggered from dashboard)
app.post("/force-scan", requireAuth, async (req, res) => {
  if (!state.running) return res.status(400).json({ ok: false, error: "Agent is not running" });
  res.json({ ok: true, message: "Scan triggered" });
  runScanCycle().then(() => runTradeCycle()).catch(e => log(`Force-scan error: ${e.message}`, "error"));
});

// Decision log — last N lines of every Claude call for auditing
app.get("/decisions", requireAuth, (req, res) => {
  try {
    const fs    = require("fs");
    const limit = parseInt(req.query.limit) || 50;
    if (!fs.existsSync(DECISION_LOG_PATH)) return res.json({ ok: true, decisions: [] });
    const lines = fs.readFileSync(DECISION_LOG_PATH, "utf8")
      .split("\n").filter(Boolean).slice(-limit)
      .map(l => { try { return JSON.parse(l); } catch { return null; } })
      .filter(Boolean).reverse();
    res.json({ ok: true, decisions: lines });
  } catch (e) {
    res.status(500).json({ ok: false, error: e.message });
  }
});

// Agent memory — what the agent has learned from past trades
app.get("/memory", requireAuth, (req, res) => {
  res.json({
    ok: true,
    memory: state.memory,
    summary: {
      reflectionCount:    (state.memory.reflections    || []).length,
      losingPatternCount: (state.memory.losingPatterns || []).length,
      lastLesson:         (state.memory.reflections    || []).slice(-1)[0]?.lesson || null,
    },
  });
});

// Audit log — full AI decision trail for compliance
app.get("/audit-log", requireAuth, (req, res) => {
  res.json({ ok: true, entries: auditLog.slice(-100), total: auditLog.length });
});

// Human veto mode — toggle and manage pending approvals
app.get("/pending-approvals", requireAuth, (req, res) => {
  res.json({ ok: true, vetoMode: humanVetoMode, approvals: pendingApprovals });
});

app.post("/veto-mode", requireAuth, (req, res) => {
  const { enabled } = req.body;
  humanVetoMode = !!enabled;
  log(`Human veto mode ${humanVetoMode ? "ENABLED" : "DISABLED"}`, "info");
  res.json({ ok: true, vetoMode: humanVetoMode });
});

app.post("/approve-trade", requireAuth, async (req, res) => {
  const { id, action } = req.body; // action = "approve" | "reject"
  const idx = pendingApprovals.findIndex(a => a.id === id);
  if (idx === -1) return res.status(404).json({ ok: false, error: "Approval not found" });
  const approval = pendingApprovals.splice(idx, 1)[0];
  if (action === "approve") {
    log(`✅ Trade approved by human: ${approval.signal.action} ${approval.signal.ticker}`, "info");
    res.json({ ok: true, status: "approved", message: `${approval.signal.ticker} trade approved — executing now` });

    // Grok fix #5: Execute the trade IMMEDIATELY instead of hoping the next cycle picks it up.
    // The old approach re-injected the signal as unacted, but the signal could have expired
    // or the next cycle might not match it. Now we execute directly in the background.
    (async () => {
      try {
        if (!isMarketHours()) {
          log(`Approved trade for ${approval.signal.ticker} cannot execute now — market closed. Re-queuing for next cycle.`, "info");
          const sig = state.signals.find(s => s.ticker === approval.signal.ticker);
          if (sig) sig.acted = false;
          return;
        }
        await refreshPortfolio();
        const alpaca       = getAlpaca();
        const portfolioVal = parseFloat(state.portfolio?.portfolio_value || 0);
        const buyingPower  = parseFloat(state.portfolio?.buying_power || 0);
        const sig          = approval.signal;

        if (sig.action === "BUY") {
          const risk    = RISK_CONFIG[runtimeConfig.riskLevel] || RISK_CONFIG["moderate"];
          const adjPct  = getVolatilityAdjustedPct(sig.ticker, risk.pct);
          const notional = await calcPositionSize(sig.ticker, portfolioVal, adjPct);
          if (!isAboveMinimum(notional) || buyingPower < notional) {
            log(`Approved BUY ${sig.ticker} skipped — insufficient funds or below minimum`, "info");
            return;
          }
          const order = await alpacaCall(() => alpaca.createOrder({
            symbol: sig.ticker, notional: notional.toFixed(2),
            side: "buy", type: "market", time_in_force: "day",
          }));
          const { filled } = await waitForFill(alpaca, order.id, 15000);
          if (filled) {
            recordTrade(sig.ticker, "buy", notional, state.positions, sig.signalTypes, sig.reasoning);
            log(`✅ Approved BUY ${sig.ticker} executed and filled`, "success");
            await sendAlert(`✅ Approved: BUY ${sig.ticker}`, `Bought $${notional.toFixed(2)} of ${sig.ticker}`, "default");
          }
        } else if (sig.action === "SELL") {
          await alpacaCall(() => alpaca.closePosition(sig.ticker));
          const pos = state.positions.find(p => p.symbol === sig.ticker);
          recordTrade(sig.ticker, "sell", parseFloat(pos?.market_value || 0), state.positions, sig.signalTypes, sig.reasoning, "signal");
          log(`✅ Approved SELL ${sig.ticker} executed`, "success");
        } else if (sig.action === "SHORT") {
          const risk = RISK_CONFIG[runtimeConfig.riskLevel] || RISK_CONFIG["moderate"];
          const notional = await calcPositionSize(sig.ticker, portfolioVal, risk.pct * 0.7);
          let shortPrice = 0;
          try {
            const tmap = await alpacaCall(() => alpaca.getLatestTrades([sig.ticker], { feed: "iex" }));
            const lt   = tmap?.[sig.ticker] || tmap?.get?.(sig.ticker);
            shortPrice = parseFloat(lt?.p || lt?.price || 0);
          } catch {}
          if (shortPrice <= 0) return;
          const qty = Math.floor(notional / shortPrice);
          if (qty < 1) return;
          const order = await alpacaCall(() => alpaca.createOrder({
            symbol: sig.ticker, qty: String(qty),
            side: "sell", type: "market", time_in_force: "day",
          }));
          const { filled } = await waitForFill(alpaca, order.id, 15000);
          if (filled) {
            recordTrade(sig.ticker, "short", notional, state.positions, sig.signalTypes, sig.reasoning);
            log(`✅ Approved SHORT ${sig.ticker} executed`, "success");
          }
        }
        setCooldown(sig.ticker);
        setTimeout(refreshPortfolio, 3000);
      } catch (e) {
        log(`Approved trade execution failed for ${approval.signal.ticker}: ${e.message}`, "error");
      }
    })();
  } else {
    log(`❌ Trade rejected by human: ${approval.signal.action} ${approval.signal.ticker}`, "info");
    res.json({ ok: true, status: "rejected" });
  }
});

// Lite mode toggle — manually override auto-engage
app.post("/lite-mode", requireAuth, (req, res) => {
  const { enabled } = req.body;
  liteMode = !!enabled;
  log(`Lite mode ${liteMode ? "ENABLED" : "DISABLED"} manually`, "info");
  res.json({ ok: true, liteMode });
});

app.post("/night-mode", requireAuth, (req, res) => {
  const { enabled, auto } = req.body;
  if (auto) {
    // Release manual hold — let auto-detect take over again
    nightModeManual = false;
    nightMode = isOffHours();
    log(`🌙 Night mode returned to auto-detect (currently ${nightMode ? "ON" : "OFF"})`, "info");
    return res.json({ ok: true, nightMode, nightModeManual: false });
  }
  nightModeManual = true; // lock out auto-detect
  if (enabled === undefined) {
    nightMode = !nightMode;
  } else {
    nightMode = !!enabled;
  }
  log(`🌙 Night mode ${nightMode ? "ENABLED" : "DISABLED"} manually (auto-detect paused)`, "info");
  res.json({ ok: true, nightMode, nightModeManual: true, note: nightMode
    ? "Tech-only scans, no debate — ~$0.01/scan. Send {auto:true} to resume auto-detect."
    : "Full pipeline forced ON. Send {auto:true} to resume auto-detect." });
});

// ── FIX 5: SIGTERM HANDLER — graceful shutdown on Railway redeploy ────────────
// Railway sends SIGTERM before killing the process. We save state and cancel
// any pending limit orders so they don't remain open untracked on Alpaca.
process.on("SIGTERM", async () => {
  console.log("SIGTERM received — shutting down gracefully");
  stopAgent();
  persistState();

  // Cancel any open limit orders we placed
  if (state.pendingOrders.length > 0 && runtimeConfig.alpacaKey) {
    try {
      const alpaca = getAlpaca();
      for (const pending of state.pendingOrders) {
        try {
          await alpacaCall(() => alpaca.cancelOrder(pending.id));
          console.log(`Cancelled pending order: ${pending.ticker} ${pending.id}`);
        } catch (e) {
          console.warn(`Could not cancel order ${pending.id}: ${e.message}`);
        }
      }
      state.pendingOrders = [];
      persistState();
    } catch (e) {
      console.warn("Could not cancel pending orders on shutdown:", e.message);
    }
  }

  console.log("Graceful shutdown complete");
  process.exit(0);
});

// SIGINT (Ctrl+C in local dev) — same graceful behavior
process.on("SIGINT", () => {
  console.log("SIGINT received — shutting down");
  stopAgent();
  persistState();
  process.exit(0);
});

app.listen(PORT, () => {
  console.log(`Nyxis backend running on port ${PORT}`);
  console.log(`Paper trading: ${PAPER}`);
  console.log(`Risk level: ${RISK_LEVEL}`);

  // Grok fix #6: Reconcile any unfinished trades from a prior crash
  reconcileWAL();

  // Fix 12 — auto-start agent on boot if AUTOSTART=true and keys are configured
  if (AUTOSTART && runtimeConfig.alpacaKey && runtimeConfig.alpacaSecret && ANTHROPIC_API_KEY) {
    console.log("AUTOSTART=true — starting agent automatically");
    startAgent().catch(e => console.error("Autostart failed:", e.message));
  }
});

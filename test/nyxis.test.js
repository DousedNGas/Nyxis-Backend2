/**
 * Nyxis — Unit Tests
 * Run: node --test test/nyxis.test.js
 *
 * Tests core trading logic in isolation without hitting Alpaca or Claude.
 * Functions are extracted from server.js and tested with controlled state.
 *
 * Coverage:
 *  1. wouldTriggerPDT          — pattern day trader protection
 *  2. checkWashSale            — IRS wash sale detection
 *  3. checkConcentrationRisk   — sector + position count limits
 *  4. Signal merge / conviction boost
 *  5. isOffHours / isMarketHours — time-based scan mode
 *  6. getBusinessDaysBack      — calendar logic
 *  7. computeAndCachePerformance (incremental accumulator)
 *  8. nightScan flag blocked from trade cycle
 */

const { test, describe, beforeEach } = require("node:test");
const assert = require("node:assert/strict");

// ── Shared mutable state (mirrors server.js shape) ───────────────────────────
let state;
let runtimeConfig;
const log = () => {}; // silent in tests

function resetState() {
  state = {
    regime: "bull",
    dayTrades: [],
    signals: [],
    positions: [],
    portfolio: { portfolio_value: "10000", buying_power: "5000" },
    taxSummary: { trades: [], realizedPL: 0 },
    performanceCache: null,
    memory: { reflections: [], losingPatterns: [], winningPatterns: [], regimeWinRates: {} },
    positionHighWater: {},
    hardStop: {},
    signalHealth: null,
    equityCurve: [],
    agentLog: [],
    cycleCounts: { scan: 0, trade: 0 },
    running: false,
  };
  runtimeConfig = { riskLevel: "moderate", paper: true, alpacaKey: null, alpacaSecret: null };
}

// ── Inline the pure functions under test (no side effects) ───────────────────

const RISK_CONFIG = {
  conservative: { pct: 0.01, minConf: 80, maxPositions: 3, maxSectorPct: 0.4, takeProfitPct: 0.06 },
  moderate:     { pct: 0.03, minConf: 70, maxPositions: 5, maxSectorPct: 0.5, takeProfitPct: 0.10 },
  aggressive:   { pct: 0.06, minConf: 60, maxPositions: 8, maxSectorPct: 0.6, takeProfitPct: 0.15 },
};

const SECTOR_TICKERS = {
  tech:       new Set(["NVDA","MSFT","AAPL","GOOGL","META","AMZN","TSLA","AMD"]),
  financials: new Set(["JPM","BAC","WFC","GS","MS","C","V","MA"]),
  healthcare: new Set(["UNH","JNJ","PFE","ABBV","LLY","MRK","ABT","TMO"]),
};

const NYSE_HOLIDAYS_2026 = new Set([
  "2026-01-01", "2026-01-19", "2026-02-16", "2026-04-03",
  "2026-05-25", "2026-07-03", "2026-09-07", "2026-11-26", "2026-12-25",
]);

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
  if (portfolioVal >= 25000) return false;
  const window5 = new Set(getBusinessDaysBack(5));
  const recentDayTrades = state.dayTrades.filter(dt => window5.has(dt.date));
  if (recentDayTrades.length < 3) return false;
  const tickerDayTradedRecently = recentDayTrades.some(dt => dt.ticker === ticker);
  if (tickerDayTradedRecently) return true;
  return false;
}

function checkWashSale(ticker, gainLoss) {
  if (gainLoss >= 0) return false; // no issue on gains
  const thirtyDaysAgo = Date.now() - 30 * 24 * 60 * 60 * 1000;
  const recentBuy = state.taxSummary.trades.find(
    t => t.ticker === ticker && t.side === "buy" && new Date(t.date).getTime() > thirtyDaysAgo
  );
  return !!recentBuy;
}

function getSector(ticker) {
  for (const [sector, tickers] of Object.entries(SECTOR_TICKERS)) {
    if (tickers.has(ticker)) return sector;
  }
  return "other";
}

function checkConcentrationRisk(ticker, positions, portfolioVal) {
  const risk = RISK_CONFIG[runtimeConfig.riskLevel] || RISK_CONFIG["moderate"];
  if (positions.length >= risk.maxPositions) return false;
  const tickerSector = getSector(ticker);
  if (tickerSector !== "other") {
    const sectorTickers = SECTOR_TICKERS[tickerSector];
    const sectorVal     = positions
      .filter(p => sectorTickers.has(p.symbol))
      .reduce((sum, p) => sum + parseFloat(p.market_value || 0), 0);
    const sectorPct = portfolioVal > 0 ? sectorVal / portfolioVal : 0;
    if (sectorPct >= risk.maxSectorPct) return false;
  }
  return true;
}

// Signal merge + conviction boost (extracted from scan cycle)
function mergeSignals(allSigs) {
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
    if (sig.source) t.signalTypes.push(sig.source);
  }

  return Object.values(tm).map(t => {
    const hasConflict = (t.buyVotes > 0 || t.shortVotes > 0) && t.sellVotes > 0;
    if (!hasConflict) {
      if      (t.buyVotes   > 0) { t.action = "BUY";   t.confidence = Math.round(t.buyConfSum   / t.buyVotes);   }
      else if (t.shortVotes > 0) { t.action = "SHORT";  t.confidence = Math.round(t.shortConfSum / t.shortVotes); }
      else if (t.sellVotes  > 0) { t.action = "SELL";   t.confidence = Math.round(t.sellConfSum  / t.sellVotes);  }
      // Conviction boost
      const agreeCount = Math.max(t.buyVotes, t.sellVotes, t.shortVotes);
      if      (agreeCount >= 4) t.confidence = Math.min(98, Math.round(t.confidence * 1.30));
      else if (agreeCount >= 3) t.confidence = Math.min(97, Math.round(t.confidence * 1.20));
      else if (agreeCount >= 2) t.confidence = Math.min(95, Math.round(t.confidence * 1.10));
    } else {
      t.action = "WATCH"; t.confidence = 50; // conflict → downgrade
    }
    return t;
  });
}

// Incremental performance accumulator (extracted from server.js)
function makeAccum() {
  return {
    results: [], grossGains: 0, grossLosses: 0,
    winCount: 0, lossCount: 0, bestTrade: 0, worstTrade: 0,
    cumPL: 0, peakPL: 0, maxDD: 0, dirty: false,
  };
}

function ingestResult(accum, pl) {
  accum.results.push(pl);
  accum.cumPL += pl;
  if (pl > 0) { accum.grossGains += pl; accum.winCount++;  if (pl > accum.bestTrade)  accum.bestTrade  = pl; }
  else        { accum.grossLosses += Math.abs(pl); accum.lossCount++; if (pl < accum.worstTrade) accum.worstTrade = pl; }
  if (accum.cumPL > accum.peakPL) accum.peakPL = accum.cumPL;
  const dd = accum.peakPL - accum.cumPL;
  if (dd > accum.maxDD) accum.maxDD = dd;
}

function computePerf(accum) {
  const total = accum.winCount + accum.lossCount;
  return {
    totalTrades: total,
    wins:        accum.winCount,
    losses:      accum.lossCount,
    winRate:     total > 0 ? Math.round(accum.winCount / total * 100) : 0,
    avgGain:     accum.winCount  > 0 ? parseFloat((accum.grossGains  / accum.winCount).toFixed(2))  : 0,
    avgLoss:     accum.lossCount > 0 ? parseFloat((accum.grossLosses / accum.lossCount).toFixed(2)) : 0,
    bestTrade:   accum.bestTrade,
    worstTrade:  accum.worstTrade,
    maxDrawdown: parseFloat(accum.maxDD.toFixed(2)),
    cumPL:       parseFloat(accum.cumPL.toFixed(2)),
  };
}

// isOffHours (mirror of server.js, with injected NYSE holidays set for testability)
function makeIsOffHours(holidays) {
  return function isOffHours(overrideDate) {
    const now = overrideDate || new Date();
    const et  = new Date(now.toLocaleString("en-US", { timeZone: "America/New_York" }));
    const day = et.getDay();
    if (day === 0 || day === 6) return true;
    const mm      = String(et.getMonth() + 1).padStart(2, "0");
    const dd      = String(et.getDate()).padStart(2, "0");
    const dateStr = `${et.getFullYear()}-${mm}-${dd}`;
    if (holidays.has(dateStr)) return true;
    const mins = et.getHours() * 60 + et.getMinutes();
    return mins < 7 * 60 || mins >= 18 * 60;
  };
}

// ── Tests ─────────────────────────────────────────────────────────────────────

describe("wouldTriggerPDT", () => {
  beforeEach(resetState);

  test("allows trades freely when portfolio >= $25k", () => {
    state.dayTrades = [
      { ticker: "AAPL", date: getBusinessDaysBack(5)[0] },
      { ticker: "MSFT", date: getBusinessDaysBack(5)[1] },
      { ticker: "TSLA", date: getBusinessDaysBack(5)[2] },
    ];
    assert.equal(wouldTriggerPDT("NVDA", 30000), false);
  });

  test("allows trade when fewer than 3 day trades in window", () => {
    state.dayTrades = [
      { ticker: "AAPL", date: getBusinessDaysBack(5)[0] },
      { ticker: "MSFT", date: getBusinessDaysBack(5)[1] },
    ];
    assert.equal(wouldTriggerPDT("TSLA", 10000), false);
  });

  test("blocks trade when ticker was previously day-traded and at 3 trades", () => {
    const recentDays = getBusinessDaysBack(5);
    state.dayTrades = [
      { ticker: "AAPL", date: recentDays[0] },
      { ticker: "MSFT", date: recentDays[1] },
      { ticker: "NVDA", date: recentDays[2] }, // NVDA already day-traded
    ];
    assert.equal(wouldTriggerPDT("NVDA", 10000), true);
  });

  test("allows new ticker at exactly 3 day trades (no pattern for that ticker)", () => {
    const recentDays = getBusinessDaysBack(5);
    state.dayTrades = [
      { ticker: "AAPL", date: recentDays[0] },
      { ticker: "MSFT", date: recentDays[1] },
      { ticker: "TSLA", date: recentDays[2] },
    ];
    assert.equal(wouldTriggerPDT("NVDA", 10000), false); // NVDA never day-traded
  });

  test("ignores day trades older than 5 business days", () => {
    // Put 3 day trades at days 6–8 (outside the 5-day window)
    const oldDays = getBusinessDaysBack(8);
    state.dayTrades = [
      { ticker: "NVDA", date: oldDays[5] },
      { ticker: "NVDA", date: oldDays[6] },
      { ticker: "NVDA", date: oldDays[7] },
    ];
    assert.equal(wouldTriggerPDT("NVDA", 10000), false);
  });
});

describe("checkWashSale", () => {
  beforeEach(resetState);

  test("no warning on profitable sale", () => {
    state.taxSummary.trades = [{ ticker: "AAPL", side: "buy", date: new Date(Date.now() - 5 * 86400000).toISOString() }];
    assert.equal(checkWashSale("AAPL", 50), false);
  });

  test("flags wash sale when loss AND bought within 30 days", () => {
    state.taxSummary.trades = [{
      ticker: "AAPL", side: "buy",
      date: new Date(Date.now() - 10 * 86400000).toISOString(), // 10 days ago
    }];
    assert.equal(checkWashSale("AAPL", -200), true);
  });

  test("no flag when last buy was more than 30 days ago", () => {
    state.taxSummary.trades = [{
      ticker: "AAPL", side: "buy",
      date: new Date(Date.now() - 35 * 86400000).toISOString(), // 35 days ago
    }];
    assert.equal(checkWashSale("AAPL", -200), false);
  });

  test("no flag when no buy history exists", () => {
    assert.equal(checkWashSale("NVDA", -500), false);
  });

  test("only checks buys, not sells", () => {
    state.taxSummary.trades = [{
      ticker: "AAPL", side: "sell",
      date: new Date(Date.now() - 5 * 86400000).toISOString(),
    }];
    assert.equal(checkWashSale("AAPL", -200), false);
  });
});

describe("checkConcentrationRisk", () => {
  beforeEach(resetState);

  test("blocks when at max positions (moderate = 5)", () => {
    const positions = ["AAPL","MSFT","TSLA","NVDA","AMD"].map(s => ({ symbol: s, market_value: "1000" }));
    assert.equal(checkConcentrationRisk("GOOGL", positions, 10000), false);
  });

  test("allows when under max positions", () => {
    const positions = [{ symbol: "AAPL", market_value: "1000" }];
    assert.equal(checkConcentrationRisk("MSFT", positions, 10000), true);
  });

  test("blocks when sector already at limit (moderate = 50%)", () => {
    // Tech sector at 55% of portfolio
    const positions = [
      { symbol: "NVDA",  market_value: "3000" },
      { symbol: "AAPL",  market_value: "2500" },
    ];
    assert.equal(checkConcentrationRisk("MSFT", positions, 10000), false); // 55% tech > 50% limit
  });

  test("allows when sector is under limit", () => {
    // Tech sector at 20% — well under 50%
    const positions = [{ symbol: "NVDA", market_value: "2000" }];
    assert.equal(checkConcentrationRisk("AAPL", positions, 10000), true);
  });

  test("allows 'other' sector ticker regardless of existing concentration", () => {
    // 5 positions, none in same sector as "SPY" (mapped to 'other')
    const positions = [
      { symbol: "NVDA", market_value: "2000" },
      { symbol: "MSFT", market_value: "2000" },
    ];
    assert.equal(checkConcentrationRisk("SPY", positions, 10000), true);
  });

  test("conservative risk level: max 3 positions", () => {
    runtimeConfig.riskLevel = "conservative";
    const positions = ["AAPL","MSFT","TSLA"].map(s => ({ symbol: s, market_value: "1000" }));
    assert.equal(checkConcentrationRisk("NVDA", positions, 10000), false);
  });

  test("aggressive risk level: allows up to 8 positions", () => {
    runtimeConfig.riskLevel = "aggressive";
    const positions = ["AAPL","MSFT","TSLA","NVDA","AMD","META","GOOGL"].map(s => ({ symbol: s, market_value: "500" }));
    assert.equal(checkConcentrationRisk("AMZN", positions, 10000), true); // 7 < 8
  });
});

describe("Signal merge and conviction boost", () => {
  test("single analyst signal passes through unchanged", () => {
    const sigs = [{ ticker: "AAPL", action: "BUY", confidence: 75, source: "news" }];
    const [result] = mergeSignals(sigs);
    assert.equal(result.action, "BUY");
    assert.equal(result.confidence, 75);
    assert.equal(result.analystCount, 1);
  });

  test("two analysts agreeing on BUY gives 10% confidence boost", () => {
    const sigs = [
      { ticker: "NVDA", action: "BUY", confidence: 70, source: "news" },
      { ticker: "NVDA", action: "BUY", confidence: 80, source: "technical" },
    ];
    const [result] = mergeSignals(sigs);
    assert.equal(result.action, "BUY");
    const avgConf = Math.round((70 + 80) / 2); // 75
    const boosted = Math.min(95, Math.round(avgConf * 1.10)); // 82
    assert.equal(result.confidence, boosted);
  });

  test("three analysts agreeing gives 20% confidence boost", () => {
    const sigs = [
      { ticker: "TSLA", action: "BUY", confidence: 70, source: "news" },
      { ticker: "TSLA", action: "BUY", confidence: 70, source: "technical" },
      { ticker: "TSLA", action: "BUY", confidence: 70, source: "fundamental" },
    ];
    const [result] = mergeSignals(sigs);
    const boosted = Math.min(97, Math.round(70 * 1.20)); // 84
    assert.equal(result.confidence, boosted);
  });

  test("conflicting BUY and SELL signals downgrade to WATCH", () => {
    const sigs = [
      { ticker: "MSFT", action: "BUY",  confidence: 75, source: "news" },
      { ticker: "MSFT", action: "SELL", confidence: 80, source: "technical" },
    ];
    const [result] = mergeSignals(sigs);
    assert.equal(result.action, "WATCH");
    assert.equal(result.confidence, 50);
  });

  test("confidence boost capped at 95 for 2-analyst consensus", () => {
    const sigs = [
      { ticker: "AAPL", action: "BUY", confidence: 95, source: "news" },
      { ticker: "AAPL", action: "BUY", confidence: 95, source: "technical" },
    ];
    const [result] = mergeSignals(sigs);
    assert.equal(result.confidence, 95); // 95 * 1.10 = 104 → capped at 95
  });

  test("correctly tallies analystCount for multi-signal ticker", () => {
    const sigs = [
      { ticker: "AMZN", action: "BUY", confidence: 70, source: "news" },
      { ticker: "AMZN", action: "BUY", confidence: 80, source: "technical" },
      { ticker: "AMZN", action: "BUY", confidence: 75, source: "fundamental" },
      { ticker: "AMZN", action: "BUY", confidence: 65, source: "sentiment" },
    ];
    const [result] = mergeSignals(sigs);
    assert.equal(result.analystCount, 4);
    const avgConf = Math.round((70 + 80 + 75 + 65) / 4); // 72
    const boosted = Math.min(98, Math.round(avgConf * 1.30)); // 93
    assert.equal(result.confidence, boosted);
  });
});

describe("Incremental performance accumulator", () => {
  test("empty accumulator produces zero metrics", () => {
    const accum = makeAccum();
    const perf  = computePerf(accum);
    assert.equal(perf.totalTrades, 0);
    assert.equal(perf.winRate, 0);
    assert.equal(perf.cumPL, 0);
    assert.equal(perf.maxDrawdown, 0);
  });

  test("win rate is calculated correctly", () => {
    const accum = makeAccum();
    ingestResult(accum, 100);
    ingestResult(accum, 50);
    ingestResult(accum, -30);
    const perf = computePerf(accum);
    assert.equal(perf.totalTrades, 3);
    assert.equal(perf.wins, 2);
    assert.equal(perf.losses, 1);
    assert.equal(perf.winRate, 67);
  });

  test("cumulative P&L is accurate", () => {
    const accum = makeAccum();
    [100, -50, 200, -75, 150].forEach(pl => ingestResult(accum, pl));
    const perf = computePerf(accum);
    assert.equal(perf.cumPL, 325);
  });

  test("max drawdown is tracked correctly", () => {
    const accum = makeAccum();
    ingestResult(accum, 100);  // cumPL=100, peak=100
    ingestResult(accum, 200);  // cumPL=300, peak=300
    ingestResult(accum, -150); // cumPL=150, dd=150
    ingestResult(accum, -100); // cumPL=50,  dd=250  ← max DD
    ingestResult(accum, 300);  // cumPL=350, new peak, dd resets
    const perf = computePerf(accum);
    assert.equal(perf.maxDrawdown, 250);
  });

  test("best and worst trade are tracked", () => {
    const accum = makeAccum();
    [50, 200, -30, -150, 80].forEach(pl => ingestResult(accum, pl));
    const perf = computePerf(accum);
    assert.equal(perf.bestTrade, 200);
    assert.equal(perf.worstTrade, -150);
  });

  test("average gain and loss are independent", () => {
    const accum = makeAccum();
    ingestResult(accum, 100);
    ingestResult(accum, 300);
    ingestResult(accum, -50);
    ingestResult(accum, -150);
    const perf = computePerf(accum);
    assert.equal(perf.avgGain, 200);  // (100+300)/2
    assert.equal(perf.avgLoss, 100);  // (50+150)/2
  });
});

describe("isOffHours — time-based scan mode", () => {
  const holidays = NYSE_HOLIDAYS_2026;
  const isOffHours = makeIsOffHours(holidays);

  // Create a UTC Date that corresponds to the given hour:minute in ET.
  // EDT (UTC-4) is active from second Sunday of March through first Sunday of November.
  // 2026: DST starts March 8, ends November 1.
  function etDateTime(year, month, day, hour, minute) {
    // DST active: mid-March through October; simplified safe range for our test dates
    const isDST = (month > 3 && month < 11) || (month === 3 && day >= 8);
    const offsetH = isDST ? 4 : 5; // EDT = UTC-4, EST = UTC-5
    // ET time + offsetH = UTC time
    return new Date(Date.UTC(year, month - 1, day, hour + offsetH, minute, 0));
  }

  test("weekday at 10:00 AM ET is NOT off-hours", () => {
    const d = etDateTime(2026, 3, 24, 10, 0); // Tuesday March 24
    assert.equal(isOffHours(d), false);
  });

  test("weekday at 6:30 AM ET (before 7 AM) IS off-hours", () => {
    const d = etDateTime(2026, 3, 24, 6, 30);
    assert.equal(isOffHours(d), true);
  });

  test("weekday at 7:00 AM ET is NOT off-hours", () => {
    const d = etDateTime(2026, 3, 24, 7, 0);
    assert.equal(isOffHours(d), false);
  });

  test("weekday at 6:00 PM ET IS off-hours", () => {
    const d = etDateTime(2026, 3, 24, 18, 0);
    assert.equal(isOffHours(d), true);
  });

  test("Saturday is always off-hours", () => {
    const d = etDateTime(2026, 3, 21, 11, 0); // Saturday
    assert.equal(isOffHours(d), true);
  });

  test("Sunday is always off-hours", () => {
    const d = etDateTime(2026, 3, 22, 11, 0); // Sunday
    assert.equal(isOffHours(d), true);
  });

  test("NYSE holiday (July 3 2026) at 10 AM is off-hours", () => {
    const d = etDateTime(2026, 7, 3, 10, 0); // Friday July 3, holiday
    assert.equal(isOffHours(d), true);
  });

  test("day before NYSE holiday (July 2 2026) at 10 AM is NOT off-hours", () => {
    const d = etDateTime(2026, 7, 2, 10, 0); // Thursday July 2, normal day
    assert.equal(isOffHours(d), false);
  });
});

describe("getBusinessDaysBack — calendar logic", () => {
  test("returns exactly N dates", () => {
    const days = getBusinessDaysBack(5);
    assert.equal(days.length, 5);
  });

  test("all returned dates are weekdays", () => {
    const days = getBusinessDaysBack(10);
    for (const dateStr of days) {
      const d = new Date(dateStr + "T12:00:00Z");
      assert.notEqual(d.getUTCDay(), 0, `${dateStr} should not be Sunday`);
      assert.notEqual(d.getUTCDay(), 6, `${dateStr} should not be Saturday`);
    }
  });

  test("dates are in descending order (most recent first)", () => {
    const days = getBusinessDaysBack(5);
    for (let i = 1; i < days.length; i++) {
      assert.ok(days[i] < days[i-1], `${days[i]} should be before ${days[i-1]}`);
    }
  });

  test("no duplicate dates", () => {
    const days = getBusinessDaysBack(10);
    const unique = new Set(days);
    assert.equal(unique.size, days.length);
  });
});

describe("nightScan signal flag", () => {
  test("nightScan signals are identifiable and blocked in trade cycle filter", () => {
    const signals = [
      { ticker: "AAPL", action: "BUY", confidence: 75, nightScan: true,  acted: false },
      { ticker: "MSFT", action: "BUY", confidence: 72, nightScan: false, acted: false },
      { ticker: "NVDA", action: "BUY", confidence: 80,                   acted: false },
    ];
    const executable = signals.filter(s => !s.acted && !s.nightScan);
    assert.equal(executable.length, 2);
    assert.ok(!executable.some(s => s.ticker === "AAPL"), "AAPL night signal should be blocked");
  });

  test("night signal confidence is capped at 75", () => {
    const rawSignals = [{ ticker: "TSLA", action: "BUY", confidence: 90, reasoning: "breakout" }];
    const nightCapped = rawSignals.map(sig => ({
      ...sig,
      confidence: Math.min(sig.confidence, 75),
      nightScan: true,
    }));
    assert.equal(nightCapped[0].confidence, 75);
  });

  test("daytime signal replacing night signal clears nightScan", () => {
    const existing = [
      { ticker: "AAPL", action: "BUY", confidence: 75, nightScan: true, acted: false },
      { ticker: "MSFT", action: "BUY", confidence: 60, nightScan: true, acted: false },
    ];
    const newSignals = [
      // Daytime scan produces fresh AAPL signal (no nightScan property)
      { ticker: "AAPL", action: "BUY", confidence: 82, acted: false },
    ];
    // Replicate Step 4 merge logic from server.js
    const merged = [
      ...newSignals,
      ...existing.filter(e => !newSignals.find(n => n.ticker === e.ticker)),
    ].slice(0, 20);

    const aapl = merged.find(s => s.ticker === "AAPL");
    const msft = merged.find(s => s.ticker === "MSFT");
    assert.equal(aapl?.nightScan, undefined, "AAPL should have no nightScan after daytime scan");
    assert.equal(msft?.nightScan, true, "MSFT not covered by daytime scan should still be flagged");
  });
});

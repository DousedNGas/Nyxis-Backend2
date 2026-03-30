/**
 * Signal validation — structured parsing with clear error reporting.
 * Replaces fragile regex + try/catch JSON.parse chains.
 * Zero dependencies (no Zod needed — just disciplined validation).
 *
 * Usage:
 *   const { parseAndValidateSignals } = require("./lib/validators");
 *   const signals = parseAndValidateSignals(rawText, "news-analyst");
 */

const VALID_ACTIONS  = new Set(["BUY", "SELL", "SHORT", "WATCH"]);

/**
 * Extracts the first valid JSON object from Claude's response text.
 * Handles: raw JSON, markdown-wrapped ```json blocks, nested objects.
 */
function extractJSON(text) {
  if (!text || typeof text !== "string") return null;

  // Strip markdown code fences
  let clean = text.replace(/```json\s*/gi, "").replace(/```\s*/gi, "").trim();

  // 1. Try direct parse (happiest path)
  try {
    const parsed = JSON.parse(clean);
    if (parsed && typeof parsed === "object") return parsed;
  } catch { /* continue */ }

  // 2. Find the outermost { ... } block (handles text before/after JSON)
  let depth = 0, start = -1;
  for (let i = 0; i < clean.length; i++) {
    if (clean[i] === "{") {
      if (depth === 0) start = i;
      depth++;
    } else if (clean[i] === "}") {
      depth--;
      if (depth === 0 && start !== -1) {
        try {
          const candidate = clean.slice(start, i + 1);
          const parsed = JSON.parse(candidate);
          if (parsed && typeof parsed === "object") return parsed;
        } catch { /* try next block */ }
        start = -1;
      }
    }
  }

  return null;
}

/**
 * Validates a single signal object against the expected schema.
 * Returns { valid, signal, errors }.
 */
function validateSignal(raw) {
  const errors = [];

  if (!raw || typeof raw !== "object") {
    return { valid: false, signal: null, errors: ["Not an object"] };
  }

  const signal = {};

  // ticker — required, string, 1-6 uppercase letters
  if (typeof raw.ticker === "string" && /^[A-Z]{1,6}$/.test(raw.ticker.trim().toUpperCase())) {
    signal.ticker = raw.ticker.trim().toUpperCase();
  } else {
    errors.push(`Invalid ticker: ${JSON.stringify(raw.ticker)}`);
  }

  // action — required, must be one of VALID_ACTIONS
  const action = typeof raw.action === "string" ? raw.action.trim().toUpperCase() : "";
  if (VALID_ACTIONS.has(action)) {
    signal.action = action;
  } else {
    errors.push(`Invalid action: ${JSON.stringify(raw.action)} (expected BUY|SELL|SHORT|WATCH)`);
  }

  // confidence — required, number 0–100
  const conf = typeof raw.confidence === "number" ? raw.confidence
             : typeof raw.confidence === "string" ? parseFloat(raw.confidence)
             : NaN;
  if (!isNaN(conf) && conf >= 0 && conf <= 100) {
    signal.confidence = Math.round(conf);
  } else {
    errors.push(`Invalid confidence: ${JSON.stringify(raw.confidence)} (expected 0-100)`);
  }

  // reasoning — optional but encouraged, string
  signal.reasoning = typeof raw.reasoning === "string" ? raw.reasoning.slice(0, 500) : "";

  // Pass through optional fields
  if (raw.source)        signal.source        = String(raw.source).slice(0, 200);
  if (raw.pattern)       signal.pattern       = String(raw.pattern).slice(0, 100);
  if (raw.metric)        signal.metric        = String(raw.metric).slice(0, 100);
  if (raw.sentimentType) signal.sentimentType = String(raw.sentimentType).slice(0, 50);

  // Add metadata
  signal.acted     = false;
  signal.timestamp = new Date().toISOString();

  return { valid: errors.length === 0, signal: errors.length === 0 ? signal : null, errors };
}

/**
 * Main parser — extracts JSON from Claude text, validates each signal.
 * Returns only valid signals. Logs warnings for invalid ones.
 *
 * @param {string} text — raw Claude response text
 * @param {string} analyst — label for logging (e.g. "news-analyst")
 * @returns {Array} validated signal objects
 */
function parseAndValidateSignals(text, analyst = "unknown") {
  if (!text) return [];

  const json = extractJSON(text);
  if (!json) {
    console.warn(`[${analyst}] Could not extract JSON from response (${text.length} chars)`);
    return [];
  }

  const rawSignals = json.signals;
  if (!Array.isArray(rawSignals)) {
    console.warn(`[${analyst}] Response JSON has no "signals" array`);
    return [];
  }

  const valid = [];
  for (let i = 0; i < rawSignals.length; i++) {
    const { valid: isValid, signal, errors } = validateSignal(rawSignals[i]);
    if (isValid) {
      valid.push(signal);
    } else {
      console.warn(`[${analyst}] Signal #${i} invalid: ${errors.join("; ")}`);
    }
  }

  return valid;
}

/**
 * Validates debate/risk review JSON responses.
 * Returns parsed object or a safe fallback.
 */
function parseDebateResponse(text) {
  const json = extractJSON(text);
  if (!json) return null;

  return {
    bullCase:           typeof json.bullCase === "string" ? json.bullCase : "",
    bearCase:           typeof json.bearCase === "string" ? json.bearCase : "",
    verdict:            ["PROCEED", "REJECT", "REDUCE"].includes(json.verdict) ? json.verdict : "PROCEED",
    adjustedConfidence: typeof json.adjustedConfidence === "number" ? Math.round(json.adjustedConfidence) : 70,
    reason:             typeof json.reason === "string" ? json.reason : "Debate parse fallback",
  };
}

function parseRiskResponse(text) {
  const json = extractJSON(text);
  if (!json) return null;

  return {
    decision: ["APPROVE", "REJECT"].includes(json.decision) ? json.decision : "APPROVE",
    reason:   typeof json.reason === "string" ? json.reason : "Risk review parse fallback",
  };
}

module.exports = {
  parseAndValidateSignals,
  parseDebateResponse,
  parseRiskResponse,
  extractJSON,
};

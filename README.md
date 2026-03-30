# Nyxis — AI Trading Agent

An autonomous trading bot powered by Claude AI, with a React dashboard. Runs on [Railway](https://railway.com) (backend) and any static host or locally (frontend).

---

## How it works

Nyxis scans the market on a regular cycle, runs multiple AI "analyst" agents via Claude, and executes trades through your Alpaca brokerage account. It starts in **paper trading mode** (fake money, real prices) so you can watch it perform risk-free before switching to live.

---

## Quick start

### 1. Deploy the backend to Railway

The backend (`server.js`) is a Node.js/Express server that runs 24/7 on Railway.

1. Push this repo to a GitHub repository called `nyxis-backend`
2. Go to [railway.com/new](https://railway.com/new) → **New Project → Deploy from GitHub repo**
3. Select your `nyxis-backend` repo
4. Under **Variables**, add:

| Variable | Required | Description |
|---|---|---|
| `ANTHROPIC_API_KEY` | ✅ | From [console.anthropic.com](https://console.anthropic.com) |
| `DASHBOARD_SECRET` | ✅ | A password you make up — protects the dashboard |
| `ALPACA_KEY` | Optional | Pre-seed your Alpaca paper key (can also set via the dashboard) |
| `ALPACA_SECRET` | Optional | Pre-seed your Alpaca secret |
| `FRED_API_KEY` | Optional | Free at [fred.stlouisfed.org](https://fred.stlouisfed.org/docs/api/api_key.html) — adds macro data (CPI, rates) |
| `PAPER` | Optional | `true` (default) for paper trading, `false` for live |
| `RISK_LEVEL` | Optional | `conservative`, `moderate` (default), or `aggressive` |
| `AUTOSTART` | Optional | `true` to start the agent automatically on boot |
| `DAILY_COST_LIMIT_USD` | Optional | Max Claude API spend per day (default `2.00`) |
| `WEEKLY_COST_LIMIT_USD` | Optional | Max Claude API spend per week (default `10.00`) |
| `DATA_DIR` | Optional | Path for a persistent Railway Volume (recommended — saves trade history across deploys) |

5. Click **Deploy**
6. Go to **Settings → Networking → Generate Domain** to get your public URL

> **Upgrade to Railway Hobby ($5/mo)** under Billing — the free tier sleeps after 30 minutes, which interrupts trading.

---

### 2. Connect the dashboard

Open `index.html` in your browser (or run `npm run dev` for local dev). The setup wizard will walk you through:

- Pasting your Railway URL and dashboard password
- Connecting your Alpaca paper trading keys
- Choosing a risk level

---

### 3. Run locally (optional)

```bash
npm install

# Run backend + frontend in parallel
npm run dev

# Or separately:
npm run dev:server    # Express on :3001
npm run dev:frontend  # Vite on :5173
```

---

## Project structure

| File | Purpose |
|---|---|
| `server.js` | Express backend — trading engine, Claude AI, Alpaca API |
| `nyxis-dashboard.jsx` | React dashboard — setup wizard, live charts, trade feed |
| `main.jsx` | React entry point |
| `index.html` | HTML shell |
| `vite.config.js` | Vite config with dev proxy to backend |
| `railway.json` | Railway deployment config |

---

## Key features

- **Paper & live trading** via Alpaca
- **Multi-analyst AI** — 2–4 Claude agents debate each trade
- **Market regime detection** — adapts strategy to bull/bear/sideways markets
- **Human Veto Mode** — queue trades for manual approve/reject before execution
- **Hard stop / circuit breaker** — auto-halts on large drawdowns
- **Equity curve vs S&P 500** — tracks performance over time
- **Push notifications** — browser alerts for trades and stops
- **Lite Mode** — cuts AI cost ~50% by using 2 analysts instead of 4
- **CSV export** — download full trade history for tax purposes
- **FRED macro data** — optional CPI, unemployment, interest rate signals

---

## Switching to live trading

Only do this after watching paper trading perform well for at least 2 weeks.

1. Create a **live** Alpaca account and generate live API keys
2. In the dashboard → Settings, paste the new keys and toggle **Paper Trading** off
3. Set a spending limit on your Anthropic account to cap AI costs
4. Consider enabling **Human Veto Mode** during the transition

> ⚠️ Pattern Day Trader (PDT) rules apply to accounts under $25,000.

---

## Environment variables reference

See the table in step 1 above. All variables are optional except `ANTHROPIC_API_KEY` and `DASHBOARD_SECRET`.

---

## Disclaimer

Nyxis is experimental software. It uses LLM analysis which can be wrong. Trades execute automatically and you may lose money. This is not financial advice. Use at your own risk.

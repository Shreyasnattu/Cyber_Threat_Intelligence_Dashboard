# 🛡️ Cyber Threat Intelligence Dashboard

Analyse indicators of compromise — **IP addresses, URLs, domains and file
hashes** — across three threat-intelligence sources and get one combined
risk score with a downloadable JSON report.

Built by **Shreyas N** during a cybersecurity internship at Elevate Labs
(Aug–Oct 2025), as a hands-on SOC/threat-intelligence project.

## Features

- **Multi-source lookups**
  - [VirusTotal API v3](https://developers.virustotal.com/reference/overview) — engine consensus for IPs, domains, URLs and files
  - [AbuseIPDB API v2](https://docs.abuseipdb.com/) — IP abuse-confidence score and report history
  - [AlienVault OTX](https://otx.alienvault.com/api) — community pulse presence
- **Automatic IOC detection** — paste an IP, URL, domain or MD5/SHA-1/SHA-256 hash; the type is recognised for you
- **Weighted risk score (0–100)** with a plain-English explanation of how each source contributed
- **JSON report export** for documentation or ticketing
- **Demo mode** — runs with zero configuration; sources without an API key return clearly labelled sample data so the UI can be explored immediately

## Screenshots

<!-- Add screenshots here, e.g. ![Dashboard](docs/screenshot.png) -->
_Coming soon — run it locally to see the dashboard._

## Quick start

```bash
git clone https://github.com/Shreyasnattu/cyber-threat-intelligence-dashboard.git
cd cyber-threat-intelligence-dashboard
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python app.py
# open http://127.0.0.1:5000
```

That already works in demo mode. For live data, add your own free API keys:

```bash
cp .env.example .env   # then fill in the three keys
```

| Variable | Where to get a free key |
|---|---|
| `VIRUSTOTAL_API_KEY` | https://www.virustotal.com/gui/my-apikey |
| `ABUSEIPDB_API_KEY` | https://www.abuseipdb.com/account/api |
| `OTX_API_KEY` | https://otx.alienvault.com/api |

Keys are read **only** from environment variables and are never committed
(`.env` is git-ignored).

## Usage

1. Paste an indicator (e.g. `8.8.8.8`, `https://example.com`, `example.com`,
   or a SHA-256 hash) and click **Analyse**.
2. Read the combined risk score, verdict and per-source breakdown.
3. Click **Download JSON report** to save the full analysis.

API access:

```bash
curl -X POST http://127.0.0.1:5000/api/analyse \
  -H 'Content-Type: application/json' \
  -d '{"indicator": "8.8.8.8"}'
curl http://127.0.0.1:5000/api/health   # which sources are live vs demo
```

## How the risk score works

Each source is mapped to 0–100, then combined with fixed weights —
VirusTotal engine consensus 50%, AbuseIPDB abuse confidence 30%, OTX pulse
presence 20%. Unavailable sources (e.g. AbuseIPDB for a domain) are excluded
and the remaining weights renormalised, so a missing source never silently
lowers the score. Verdicts: Clean <10 · Low <30 · Medium <55 · High <80 ·
Critical ≥80. See `cti/scoring.py` for the exact mapping.

## Architecture

```
app.py                  Flask web layer (UI + JSON API)
cti/
  config.py             Settings from environment variables only
  indicators.py         IOC type detection & validation
  clients.py            VirusTotal / AbuseIPDB / OTX clients (+ demo mode)
  scoring.py            Weighted 0–100 risk scoring
  service.py            Orchestration: one call -> full JSON report
templates/index.html    Dashboard page
static/                 CSS + vanilla JS front-end
tests/                  Offline pytest suite (demo mode, no keys needed)
```

## Tests

```bash
pip install pytest
pytest
```

## Roadmap

- Bulk indicator analysis (CSV upload)
- Historical lookups and trend charts
- MITRE ATT&CK mapping for OTX pulses
- Docker deployment

## License

MIT — see [LICENSE](LICENSE).

"""Flask web layer for the Cyber Threat Intelligence dashboard.

Routes
------
GET  /                Dashboard UI
POST /api/analyse     JSON body {"indicator": "..."} -> JSON report
GET  /api/health      Liveness + which sources are live vs demo
"""

from __future__ import annotations

import json

from flask import Flask, Response, jsonify, render_template, request

from cti.config import Settings
from cti.service import ThreatIntelService

app = Flask(__name__)
settings = Settings.from_env()
service = ThreatIntelService(settings)


@app.get("/")
def index():
    return render_template("index.html", demo_mode=settings.demo_mode)


@app.get("/api/health")
def health():
    return jsonify(
        status="ok",
        sources={
            "virustotal": "live" if settings.virustotal_api_key else "demo",
            "abuseipdb": "live" if settings.abuseipdb_api_key else "demo",
            "otx": "live" if settings.otx_api_key else "demo",
        },
    )


@app.post("/api/analyse")
def analyse():
    payload = request.get_json(silent=True) or {}
    indicator = str(payload.get("indicator", "")).strip()
    if not indicator:
        return jsonify(error="Provide an 'indicator' (IP, URL, domain or hash)."), 400
    try:
        report = service.analyse(indicator)
    except ValueError as exc:
        return jsonify(error=str(exc)), 400

    if request.args.get("download") == "1":
        return Response(
            json.dumps(report, indent=2),
            mimetype="application/json",
            headers={
                "Content-Disposition": "attachment; filename=cti-report.json"
            },
        )
    return jsonify(report)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)

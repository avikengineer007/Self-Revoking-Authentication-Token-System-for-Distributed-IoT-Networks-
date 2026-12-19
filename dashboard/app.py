"""Lightweight FastAPI + HTMX Dashboard for live device trust scores & revocations."""

from __future__ import annotations

import os
from typing import Any

import httpx
from fastapi import FastAPI
from fastapi.responses import HTMLResponse

REGISTRY_URL = os.getenv("REGISTRY_URL", "http://registry:8001")
TRUST_URL = os.getenv("TRUST_ENGINE_URL", "http://trust_engine:8004")
REVOCATION_URL = os.getenv("REVOCATION_URL", "http://revocation:8003")

app = FastAPI(title="IoT Trust Dashboard", version="0.1.0")


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "service": "dashboard"}


@app.get("/", response_class=HTMLResponse)
async def index() -> str:
    return """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8"/>
  <title>IoT Self-Revoking Auth Dashboard</title>
  <script src="https://unpkg.com/htmx.org@1.9.12"></script>
  <style>
    body { font-family: system-ui, sans-serif; background: #0f172a; color: #e2e8f0; margin: 2rem; }
    h1 { color: #38bdf8; }
    table { width: 100%; border-collapse: collapse; margin-top: 1rem; background: #1e293b; }
    th, td { padding: 0.75rem; text-align: left; border-bottom: 1px solid #334155; }
    .NORMAL { color: #4ade80; font-weight: 600; }
    .WATCH { color: #facc15; font-weight: 600; }
    .RESTRICTED { color: #fb923c; font-weight: 600; }
    .REVOKED { color: #f87171; font-weight: 700; }
  </style>
</head>
<body>
  <h1>Self-Revoking IoT Auth — Live Trust Monitor</h1>
  <div id="fleet-table" hx-get="/partials/fleet" hx-trigger="load, every 2s">Loading fleet...</div>
</body>
</html>"""


@app.get("/partials/fleet", response_class=HTMLResponse)
async def fleet_partial() -> str:
    devices: list[dict[str, Any]] = []
    try:
        async with httpx.AsyncClient(timeout=2.0) as client:
            r = await client.get(f"{REGISTRY_URL}/v1/devices")
            if r.status_code == 200:
                devices = r.json()
            rows = []
            for d in devices:
                did = d["device_id"]
                tr = await client.get(f"{TRUST_URL}/v1/trust/{did}")
                tjson = tr.json() if tr.status_code == 200 else {"score": 100, "state": "NORMAL"}
                state = tjson["state"]
                rows.append(
                    f"<tr><td>{did}</td><td>{d['device_type']}</td><td>{d['device_group']}</td>"
                    f"<td>{tjson['score']:.1f}</td><td class='{state}'>{state}</td>"
                    f"<td>{d['status']}</td></tr>"
                )
            body = "".join(rows) or "<tr><td colspan='6'>No devices enrolled yet.</td></tr>"
    except Exception as exc:
        body = f"<tr><td colspan='6'>Control plane unreachable: {exc}</td></tr>"

    return (
        "<table><thead><tr><th>Device ID</th><th>Type</th><th>Group</th>"
        "<th>Trust Score</th><th>Trust State</th><th>Registry Status</th></tr></thead>"
        f"<tbody>{body}</tbody></table>"
    )

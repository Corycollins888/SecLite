"""SecLite server: FastAPI wrapper around the PowerShell audit engine."""

from __future__ import annotations

import os
import secrets
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

import asyncio
import json
import re

from fastapi import Depends, FastAPI, Header, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from server.db import DB_PATH, get_scan, insert_live_sample, insert_scan, init_db, list_scans, get_telemetry
from server.scan import ROOT, run_scan

app = FastAPI(title="SecLite Server", version="1.2.2")

REPORTS_DIR = ROOT / "reports"
REPORTS_DIR.mkdir(parents=True, exist_ok=True)

init_db()

app.mount("/reports", StaticFiles(directory=str(REPORTS_DIR), html=False), name="reports")


# ---------------------------------------------------------------------------
# Auth & rate limiting
# ---------------------------------------------------------------------------

API_KEY = os.environ.get("SECLITE_API_KEY", "").strip()
RATE_LIMIT_PER_MIN = int(os.environ.get("SECLITE_RATE_LIMIT", "5"))

_rate_buckets: dict[str, list[float]] = defaultdict(list)


def _check_api_key(x_api_key: str | None = None) -> None:
    if not API_KEY:
        raise HTTPException(status_code=401, detail="SECLITE_API_KEY is not set")
    if x_api_key is None or not secrets.compare_digest(x_api_key, API_KEY):
        raise HTTPException(status_code=401, detail="invalid or missing API key (X-API-Key)")


def _check_rate_limit(client_ip: str) -> None:
    now = time.time()
    window = now - 60.0
    bucket = [t for t in _rate_buckets[client_ip] if t > window]
    _rate_buckets[client_ip] = bucket
    if len(bucket) >= RATE_LIMIT_PER_MIN:
        raise HTTPException(
            status_code=429,
            detail=f"rate limit exceeded: {RATE_LIMIT_PER_MIN} scans/min per IP",
        )
    _rate_buckets[client_ip].append(now)


def require_auth_and_rate_limit(
    request: Request,
    x_api_key: str | None = Header(None, alias="X-API-Key"),
) -> None:
    _check_api_key(x_api_key)
    _check_rate_limit(request.client.host if request.client else "unknown")


@app.middleware("http")
async def require_api_key_on_reports(request: Request, call_next):
    if request.url.path == "/reports" or request.url.path.startswith("/reports/"):
        if not API_KEY:
            return JSONResponse(status_code=401, content={"detail": "SECLITE_API_KEY is not set"})
        x_api_key = request.headers.get("x-api-key")
        if x_api_key is None or not secrets.compare_digest(x_api_key, API_KEY):
            return JSONResponse(status_code=401, content={"detail": "invalid or missing API key (X-API-Key)"})
    return await call_next(request)


# ---------------------------------------------------------------------------
# REST
# ---------------------------------------------------------------------------

@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/")
async def root() -> dict[str, Any]:
    return {
        "name": "SecLite Server",
        "version": "1.2.2",
        "docs": "/docs",
        "health": "/health",
        "endpoints": ["/scan", "/scans", "/scans/{scan_id}", "/telemetry/{scan_id}", "/report/{scan_id}", "/live", "/reports"],
    }
   

@app.post("/scan", dependencies=[Depends(require_auth_and_rate_limit)])
async def scan(out_dir: str | None = None) -> dict[str, Any]:
    """Trigger a SecLite scan and store the result in history."""
    if out_dir is not None:
        target = Path(out_dir).resolve()
        allowed = REPORTS_DIR.resolve()
        try:
            target.relative_to(allowed)
        except ValueError:
            raise HTTPException(
                status_code=400,
                detail="out_dir must be inside the reports folder",
            )
    payload = run_scan(out_dir=out_dir)
    scan_id = insert_scan(payload)
    return {"scan_id": scan_id, "score": payload.get("score"), "coverage": payload.get("coverage"), "payload": payload}


@app.get("/scans", dependencies=[Depends(require_auth_and_rate_limit)])
async def scans(limit: int = 50) -> list[dict[str, Any]]:
    return list_scans(limit=limit)


@app.get("/scans/{scan_id}", response_model=None, dependencies=[Depends(require_auth_and_rate_limit)])
async def scan_detail(scan_id: int) -> Any:
    row = get_scan(scan_id)
    if row is None:
        return JSONResponse(status_code=404, content={"error": "scan not found"})
    return row


@app.get("/telemetry/{scan_id}", dependencies=[Depends(require_auth_and_rate_limit)])
async def telemetry(scan_id: str, limit: int = 100) -> list[dict[str, Any]]:
    """Return persisted live-feed samples for a scan, newest first."""
    return get_telemetry(scan_id, limit=limit)


@app.get("/report/{scan_id}", response_class=FileResponse, response_model=None, dependencies=[Depends(require_auth_and_rate_limit)])
async def report(scan_id: int) -> str | JSONResponse:
    """Serve the rendered HTML report for a scan."""
    row = get_scan(scan_id)
    if row is None:
        return JSONResponse(status_code=404, content={"error": "scan not found"})
    html_path = row.get("html_path")
    if not html_path:
        return JSONResponse(status_code=404, content={"error": "no HTML report for this scan"})
    path = Path(html_path)
    if not path.exists():
        return JSONResponse(status_code=404, content={"error": "HTML report file missing"})
    return str(path)


# ---------------------------------------------------------------------------
# WebSocket live feed
# ---------------------------------------------------------------------------

_LIVE_JS = REPORTS_DIR / "seclite-live.js"
_PAYLOAD_RE = re.compile(r"window\.SecLiteLive=(.*?);\s*$", re.S)


def _read_live() -> dict[str, Any] | None:
    if not _LIVE_JS.exists():
        return None
    text = _LIVE_JS.read_text(encoding="utf-8")
    m = _PAYLOAD_RE.search(text)
    if not m:
        return None
    try:
        return json.loads(m.group(1))
    except json.JSONDecodeError:
        return None


@app.websocket("/live")
async def live(websocket: WebSocket) -> None:
    x_api_key = websocket.query_params.get("api_key") or websocket.headers.get("x-api-key")
    if not API_KEY or x_api_key is None or not secrets.compare_digest(x_api_key, API_KEY):
        await websocket.close(code=1008)
        return
    await websocket.accept()
    scan_id = websocket.query_params.get("scan_id")
    last_mtime: float | None = None
    try:
        while True:
            if _LIVE_JS.exists():
                mtime = _LIVE_JS.stat().st_mtime
                if last_mtime is None or mtime != last_mtime:
                    last_mtime = mtime
                    data = _read_live()
                    if data is not None:
                        await websocket.send_json(data)
                        if scan_id:
                            try:
                                insert_live_sample(scan_id, data)
                            except Exception:
                                pass
            await asyncio.sleep(1)
    except WebSocketDisconnect:
        pass


@app.on_event("shutdown")
async def _shutdown() -> None:
    pass


if __name__ == "__main__":
    import uvicorn

    host = os.environ.get("SECLITE_HOST", "127.0.0.1")
    port = int(os.environ.get("SECLITE_PORT", "8000"))
    print(f"SecLite server listening on http://{host}:{port}")
    uvicorn.run(app, host=host, port=port)

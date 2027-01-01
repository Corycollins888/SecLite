"""FastAPI TestClient tests for SecLite server."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import os
import tempfile
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

import server.main as mainmod
import server.db as dbmod
from server.main import app
from server.db import insert_scan, get_scan, list_scans, get_telemetry, insert_live_sample


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def temp_db(tmp_path):
    """Point DB_PATH at a temp file and reset module-level rate buckets."""
    orig_db = dbmod.DB_PATH
    tmp_db = tmp_path / "seclite.db"
    dbmod.DB_PATH = tmp_db
    dbmod.init_db()
    mainmod._rate_buckets.clear()
    yield str(tmp_db)
    dbmod.DB_PATH = orig_db
    mainmod._rate_buckets.clear()


@pytest.fixture
def client(temp_db):
    return TestClient(app)


# ---------------------------------------------------------------------------
# Fake scan payload factory (unique scanId per call)
# ---------------------------------------------------------------------------

_scan_counter = [0]


def fake_payload(score=72, scan_id="test-scan", **kwargs):
    _scan_counter[0] += 1
    sid = f"{scan_id}-{_scan_counter[0]}"
    return {
        "tool": "SecLite",
        "schemaVersion": 2,
        "scanId": sid,
        "score": score,
        "coverage": 95,
        "meta": {
            "scanId": sid,
            "Hostname": "TESTHOST",
            "OSCaption": "Microsoft Windows 10 Pro",
            "Build": "19045",
            "ScanTime": "2026-01-01 00:00:00",
            "Duration": 10.5,
            "Context": "standard user",
            "Version": "1.3.0",
            "Accepted": [],
        },
        "findings": [
            {"Id": "OS-001", "Category": "OS & Patching", "Title": "OS still supported", "Severity": "Critical", "Status": "Fail", "Evidence": "", "Why": "", "Fix": ""},
        ],
        "_artefacts": {"json": "C:/tmp/seclite-test.json", "html": "C:/tmp/seclite-test.html"},
    }


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------

def test_health(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


# ---------------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------------

def test_scan_requires_api_key_when_set(client):
    mainmod.API_KEY = "secret-key"
    try:
        with patch("server.main.run_scan", return_value=fake_payload()):
            resp = client.post("/scan")
        assert resp.status_code == 401
        assert "API key" in resp.json()["detail"]
    finally:
        mainmod.API_KEY = ""


def test_scan_with_valid_api_key(client):
    mainmod.API_KEY = "secret-key"
    try:
        with patch("server.main.run_scan", return_value=fake_payload()):
            resp = client.post("/scan", headers={"X-API-Key": "secret-key"})
        assert resp.status_code == 200
        data = resp.json()
        assert data["score"] == 72
        assert data["payload"]["scanId"].startswith("test-scan-")
    finally:
        mainmod.API_KEY = ""


def test_scan_with_wrong_api_key(client):
    mainmod.API_KEY = "secret-key"
    try:
        with patch("server.main.run_scan", return_value=fake_payload()):
            resp = client.post("/scan", headers={"X-API-Key": "wrong-key"})
        assert resp.status_code == 401
    finally:
        mainmod.API_KEY = ""


def test_scan_refuses_when_api_key_unset(client):
    mainmod.API_KEY = ""
    try:
        resp = client.post("/scan")
        assert resp.status_code == 401
        assert "not set" in resp.json()["detail"].lower()
    finally:
        mainmod.API_KEY = ""


def test_scan_refuses_when_api_key_unset_even_with_key_sent(client):
    mainmod.API_KEY = ""
    try:
        resp = client.post("/scan", headers={"X-API-Key": "secret-key"})
        assert resp.status_code == 401
        assert "not set" in resp.json()["detail"].lower()
    finally:
        mainmod.API_KEY = ""


def test_scan_missing_api_key(client):
    mainmod.API_KEY = "secret-key"
    try:
        resp = client.post("/scan")
        assert resp.status_code == 401
        assert "API key" in resp.json()["detail"]
    finally:
        mainmod.API_KEY = ""


def test_scan_wrong_api_key(client):
    mainmod.API_KEY = "secret-key"
    try:
        resp = client.post("/scan", headers={"X-API-Key": "wrong-key"})
        assert resp.status_code == 401
    finally:
        mainmod.API_KEY = ""


def test_scan_out_dir_outside_reports_rejected(client):
    mainmod.API_KEY = "secret-key"
    try:
        with patch("server.main.run_scan", return_value=fake_payload()):
            resp = client.post("/scan?out_dir=C:/tmp/escape", headers={"X-API-Key": "secret-key"})
        assert resp.status_code == 400
        assert "reports folder" in resp.json()["detail"]
    finally:
        mainmod.API_KEY = ""


def test_scan_out_dir_parent_traversal_rejected(client):
    mainmod.API_KEY = "secret-key"
    try:
        with patch("server.main.run_scan", return_value=fake_payload()):
            resp = client.post("/scan?out_dir=../reports_evil", headers={"X-API-Key": "secret-key"})
        assert resp.status_code == 400
        assert "reports folder" in resp.json()["detail"]
    finally:
        mainmod.API_KEY = ""


def test_scan_out_dir_sibling_folder_rejected(client):
    mainmod.API_KEY = "secret-key"
    try:
        with patch("server.main.run_scan", return_value=fake_payload()):
            resp = client.post("/scan?out_dir=reports_evil", headers={"X-API-Key": "secret-key"})
        assert resp.status_code == 400
        assert "reports folder" in resp.json()["detail"]
    finally:
        mainmod.API_KEY = ""


def test_scans_refuses_when_api_key_unset_even_with_key_sent(client):
    mainmod.API_KEY = ""
    try:
        resp = client.get("/scans", headers={"X-API-Key": "secret-key"})
        assert resp.status_code == 401
        assert "not set" in resp.json()["detail"].lower()
    finally:
        mainmod.API_KEY = ""


def test_telemetry_refuses_when_api_key_unset_even_with_key_sent(client):
    mainmod.API_KEY = ""
    try:
        resp = client.get("/telemetry/nonexistent", headers={"X-API-Key": "secret-key"})
        assert resp.status_code == 401
        assert "not set" in resp.json()["detail"].lower()
    finally:
        mainmod.API_KEY = ""


def test_report_refuses_when_api_key_unset_even_with_key_sent(client):
    mainmod.API_KEY = ""
    try:
        resp = client.get("/report/99999", headers={"X-API-Key": "secret-key"})
        assert resp.status_code == 401
        assert "not set" in resp.json()["detail"].lower()
    finally:
        mainmod.API_KEY = ""


def test_reports_static_refuses_when_api_key_unset_even_with_key_sent(client):
    mainmod.API_KEY = ""
    try:
        for path in ("/reports", "/reports/foo.html"):
            resp = client.get(path, headers={"X-API-Key": "secret-key"})
            assert resp.status_code == 401, f"path {path} should be 401, got {resp.status_code}"
            assert "not set" in resp.json()["detail"].lower()
    finally:
        mainmod.API_KEY = ""


def test_live_refuses_when_api_key_unset_even_with_key_sent(client):
    mainmod.API_KEY = ""
    try:
        from starlette.websockets import WebSocketDisconnect
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect("/live", headers={"X-API-Key": "secret-key"}):
                pass
    finally:
        mainmod.API_KEY = ""


def test_fetch_real_file_from_reports_with_valid_key(client, tmp_path):
    mainmod.API_KEY = "secret-key"
    try:
        target = mainmod.REPORTS_DIR / "seclite-test-fetch.txt"
        target.write_text("hello-from-reports", encoding="utf-8")
        try:
            resp = client.get("/reports/seclite-test-fetch.txt", headers={"X-API-Key": "secret-key"})
            assert resp.status_code == 200
            assert resp.text == "hello-from-reports"
        finally:
            target.unlink(missing_ok=True)
    finally:
        mainmod.API_KEY = ""


def test_fetch_real_file_from_reports_with_wrong_key(client, tmp_path):
    mainmod.API_KEY = "secret-key"
    try:
        target = mainmod.REPORTS_DIR / "seclite-test-fetch-wrong.txt"
        target.write_text("should-not-be-seen", encoding="utf-8")
        try:
            resp = client.get("/reports/seclite-test-fetch-wrong.txt", headers={"X-API-Key": "wrong-key"})
            assert resp.status_code == 401
        finally:
            target.unlink(missing_ok=True)
    finally:
        mainmod.API_KEY = ""


def test_fetch_real_file_from_reports_without_key(client, tmp_path):
    mainmod.API_KEY = "secret-key"
    try:
        target = mainmod.REPORTS_DIR / "seclite-test-fetch-none.txt"
        target.write_text("should-not-be-seen", encoding="utf-8")
        try:
            resp = client.get("/reports/seclite-test-fetch-none.txt")
            assert resp.status_code == 401
        finally:
            target.unlink(missing_ok=True)
    finally:
        mainmod.API_KEY = ""


def test_scans_missing_api_key(client):
    mainmod.API_KEY = "secret-key"
    try:
        resp = client.get("/scans")
        assert resp.status_code == 401
        assert "API key" in resp.json()["detail"]
    finally:
        mainmod.API_KEY = ""


def test_scans_wrong_api_key(client):
    mainmod.API_KEY = "secret-key"
    try:
        resp = client.get("/scans", headers={"X-API-Key": "wrong-key"})
        assert resp.status_code == 401
    finally:
        mainmod.API_KEY = ""


def test_scans_valid_api_key(client):
    mainmod.API_KEY = "secret-key"
    try:
        resp = client.get("/scans", headers={"X-API-Key": "secret-key"})
        assert resp.status_code == 200
        assert resp.json() == []
    finally:
        mainmod.API_KEY = ""


def test_report_missing_api_key(client):
    mainmod.API_KEY = "secret-key"
    try:
        resp = client.get("/report/99999")
        assert resp.status_code == 401
    finally:
        mainmod.API_KEY = ""


def test_report_wrong_api_key(client):
    mainmod.API_KEY = "secret-key"
    try:
        resp = client.get("/report/99999", headers={"X-API-Key": "wrong-key"})
        assert resp.status_code == 401
    finally:
        mainmod.API_KEY = ""


def test_report_valid_api_key_not_found(client):
    mainmod.API_KEY = "secret-key"
    try:
        resp = client.get("/report/99999", headers={"X-API-Key": "secret-key"})
        assert resp.status_code == 404
        assert "not found" in resp.json()["error"].lower()
    finally:
        mainmod.API_KEY = ""


def test_reports_static_missing_api_key(client):
    mainmod.API_KEY = "secret-key"
    try:
        for path in ("/reports", "/reports/foo.html", "/reports/sub/bar.json", "/reports/..%2Fetc/passwd"):
            resp = client.get(path)
            assert resp.status_code == 401, f"path {path} should be 401, got {resp.status_code}"
    finally:
        mainmod.API_KEY = ""


def test_reports_static_wrong_api_key(client):
    mainmod.API_KEY = "secret-key"
    try:
        for path in ("/reports", "/reports/foo.html", "/reports/sub/bar.json"):
            resp = client.get(path, headers={"X-API-Key": "wrong-key"})
            assert resp.status_code == 401, f"path {path} should be 401, got {resp.status_code}"
    finally:
        mainmod.API_KEY = ""


def test_telemetry_missing_api_key(client):
    mainmod.API_KEY = "secret-key"
    try:
        resp = client.get("/telemetry/nonexistent")
        assert resp.status_code == 401
    finally:
        mainmod.API_KEY = ""


def test_telemetry_wrong_api_key(client):
    mainmod.API_KEY = "secret-key"
    try:
        resp = client.get("/telemetry/nonexistent", headers={"X-API-Key": "wrong-key"})
        assert resp.status_code == 401
    finally:
        mainmod.API_KEY = ""


def test_telemetry_valid_api_key(client):
    mainmod.API_KEY = "secret-key"
    try:
        resp = client.get("/telemetry/nonexistent", headers={"X-API-Key": "secret-key"})
        assert resp.status_code == 200
        assert resp.json() == []
    finally:
        mainmod.API_KEY = ""


def test_live_missing_api_key(client):
    mainmod.API_KEY = "secret-key"
    try:
        from starlette.websockets import WebSocketDisconnect
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect("/live"):
                pass
    finally:
        mainmod.API_KEY = ""


def test_live_wrong_api_key(client):
    mainmod.API_KEY = "secret-key"
    try:
        from starlette.websockets import WebSocketDisconnect
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect("/live", headers={"X-API-Key": "wrong-key"}):
                pass
    finally:
        mainmod.API_KEY = ""


def test_live_valid_api_key(client):
    mainmod.API_KEY = "secret-key"
    try:
        with client.websocket_connect("/live", headers={"X-API-Key": "secret-key"}):
            pass
    finally:
        mainmod.API_KEY = ""


# ---------------------------------------------------------------------------
# Rate limiting
# ---------------------------------------------------------------------------

def test_rate_limit_exceeded(client):
    mainmod.API_KEY = "secret-key"
    mainmod.RATE_LIMIT_PER_MIN = 2
    try:
        mainmod._rate_buckets.clear()
        with patch("server.main.run_scan", side_effect=fake_payload):
            r1 = client.post("/scan", headers={"X-API-Key": "secret-key"})
            r2 = client.post("/scan", headers={"X-API-Key": "secret-key"})
            r3 = client.post("/scan", headers={"X-API-Key": "secret-key"})
        assert r1.status_code == 200
        assert r2.status_code == 200
        assert r3.status_code == 429
        assert "rate limit" in r3.json()["detail"].lower()
    finally:
        mainmod.RATE_LIMIT_PER_MIN = 5
        mainmod.API_KEY = ""


# ---------------------------------------------------------------------------
# Scans list & detail
# ---------------------------------------------------------------------------

def test_scans_list_empty(client):
    mainmod.API_KEY = "secret-key"
    try:
        resp = client.get("/scans", headers={"X-API-Key": "secret-key"})
        assert resp.status_code == 200
        assert resp.json() == []
    finally:
        mainmod.API_KEY = ""


def test_insert_and_get_scan(temp_db):
    scan_id = insert_scan(fake_payload())
    assert isinstance(scan_id, int) and scan_id > 0

    row = get_scan(scan_id)
    assert row is not None
    assert row["hostname"] == "TESTHOST"
    assert row["score"] == 72
    assert row["coverage"] == 95
    assert row["scan_id"].startswith("test-scan-")


def test_get_scan_not_found(client):
    row = get_scan(99999)
    assert row is None


def test_list_scans(temp_db):
    insert_scan(fake_payload(scan_id="baseline-1"))
    insert_scan(fake_payload(scan_id="baseline-2", score=88))
    rows = list_scans(limit=50)
    assert len(rows) == 2
    assert rows[0]["scan_id"].startswith("baseline-2")
    assert rows[1]["scan_id"].startswith("baseline-1")


# ---------------------------------------------------------------------------
# Telemetry
# ---------------------------------------------------------------------------

def test_telemetry_empty(client):
    mainmod.API_KEY = "secret-key"
    try:
        resp = client.get("/telemetry/nonexistent", headers={"X-API-Key": "secret-key"})
        assert resp.status_code == 200
        assert resp.json() == []
    finally:
        mainmod.API_KEY = ""


def test_insert_and_get_telemetry(temp_db):
    insert_live_sample("scan-abc", {"ts": 1000, "mem": {"usedPct": 40}, "cpu": {"pct": 10}, "net": {"status": {}, "upRate": "1MB/s", "downRate": "2MB/s", "connections": 5}, "volumes": [{"usedPct": 60}], "uptime": "5d"})
    rows = get_telemetry("scan-abc", limit=10)
    assert len(rows) == 1
    assert rows[0]["mem_used_pct"] == 40
    assert rows[0]["cpu_pct"] == 10
    assert rows[0]["disk_used_pct"] == 60


# ---------------------------------------------------------------------------
# Report 404
# ---------------------------------------------------------------------------

def test_report_not_found(client):
    mainmod.API_KEY = "secret-key"
    try:
        resp = client.get("/report/99999", headers={"X-API-Key": "secret-key"})
        assert resp.status_code == 404
        assert "not found" in resp.json()["error"].lower()
    finally:
        mainmod.API_KEY = ""


# ---------------------------------------------------------------------------
# Scan endpoint stores history
# ---------------------------------------------------------------------------

def test_scan_stores_in_history(client, temp_db):
    mainmod.API_KEY = "secret-key"
    try:
        with patch("server.main.run_scan", return_value=fake_payload()):
            resp = client.post("/scan", headers={"X-API-Key": "secret-key"})
        assert resp.status_code == 200
        data = resp.json()
        assert data["score"] == 72
        assert data["payload"]["scanId"].startswith("test-scan-")

        rows = list_scans(limit=10)
        assert len(rows) == 1
        assert rows[0]["score"] == 72
        assert rows[0]["hostname"] == "TESTHOST"
    finally:
        mainmod.API_KEY = ""

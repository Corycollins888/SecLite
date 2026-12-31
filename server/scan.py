"""Scan wrapper: invoke SecLite.ps1 and parse its JSON output."""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SECLITE_PS1 = ROOT / "SecLite.ps1"
REPORTS_DIR = ROOT / "reports"


def run_scan(out_dir: str | None = None, generate_html: bool = True) -> dict[str, Any]:
    """Run SecLite.ps1 once and return the parsed JSON payload.

    When ``generate_html`` is true the HTML report is produced and copied into
    ``reports/`` under a stable name derived from the scan GUID so the server
    can serve it later via ``GET /report/{scan_id}``.
    """
    if not SECLITE_PS1.exists():
        raise FileNotFoundError(f"SecLite.ps1 not found at {SECLITE_PS1}")

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    tmp = Path(out_dir) if out_dir else Path(tempfile.mkdtemp(prefix="seclite-scan-"))
    tmp.mkdir(parents=True, exist_ok=True)

    args = [
        "powershell.exe",
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        str(SECLITE_PS1),
        "-OutDir",
        str(tmp),
        "-NoRemediation",
        "-Quiet",
    ]
    if not generate_html:
        args.append("-NoHtml")

    completed = subprocess.run(
        args,
        capture_output=True,
        text=True,
        timeout=300,
    )

    if completed.returncode not in (0, 2):
        raise RuntimeError(
            f"SecLite scan failed (exit {completed.returncode}):\n"
            f"stdout: {completed.stdout}\nstderr: {completed.stderr}"
        )

    json_files = sorted(tmp.glob("seclite-*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
    if not json_files:
        raise RuntimeError("No JSON artefact produced by SecLite scan")

    payload = json.loads(json_files[0].read_text(encoding="utf-8"))
    artefacts: dict[str, str] = {"json": str(json_files[0])}

    scan_id = payload.get("scanId")
    html_files = sorted(tmp.glob("seclite-*.html"), key=lambda p: p.stat().st_mtime, reverse=True)
    if generate_html and html_files and scan_id:
        stable_html = REPORTS_DIR / f"seclite-{scan_id}.html"
        shutil.copy2(html_files[0], stable_html)
        artefacts["html"] = str(stable_html)

    payload["_artefacts"] = artefacts
    return payload

# Contributing to SecLite

Thanks for helping. This doc gets a contributor from clone → test → build without guesswork.
SecLite is a read-only Windows security baseline auditor. Please keep changes focused and
match the existing style.

## What this is

- `SecLite.ps1` — the audit engine (collectors, 40 checks, scoring, CLI).
- `Report.ps1` — HTML report renderer (dot-sourced by the engine).
- `Schedule-Scan.ps1` — registers a daily scheduled scan + Event Log source.
- `release/` — build tooling: `Build-Release.ps1` (portable ZIPs, setup EXE, checksums, site,
  PDF), `Build-Site.ps1`, `Build-Report.ps1`, `Sign-Release.ps1`, `installer/`.
- `server/` — optional FastAPI wrapper (`main.py`, `scan.py`, `db.py`) with its own tests.
- `tests/SecLite.Tests.ps1` — Pester suite (Pester 3.4.0).
- `site/` — generated static download site (regenerate, don't hand-edit).

## Prerequisites

- **Windows** (the engine is Windows-only; PowerShell 5.1 recommended, 4.0+ minimum).
- **PowerShell** with **Pester 3.4.0** (the suite pins this version).
- **Python 3.12** and the server deps:
  `py -3.12 -m pip install -r server\requirements.txt` (fastapi, uvicorn, pytest, httpx).
- For building the **setup EXE**, the .NET Framework compiler (present on Windows) is used by
  `Build-Release.ps1`. Signing additionally needs `signtool.exe` + a certificate (optional;
  the public build is unsigned).

## Get the code

```powershell
git clone https://github.com/Corycollins888/SecLite.git
cd SecLite
```

(The repository is public. If you have write access you can branch and open PRs; otherwise
fork and open a pull request.)

## Run the tests

PowerShell (Pester 3.4.0):

```powershell
Invoke-Pester -Script .\tests\SecLite.Tests.ps1
```

Server (Python):

```powershell
py -3.12 -m pip install -r server\requirements.txt
Push-Location .\server
pytest tests/test_server.py -q
Pop-Location
```

CI runs both on every push/pull request, so a green PR should keep them green.

## Build the release (optional, for packaging)

```powershell
.\release\Build-Release.ps1 -Version 1.3.0
```

This writes portable ZIPs, a setup EXE (unsigned unless you pass a certificate thumbprint),
`SHA256SUMS.txt`, regenerates `site/version.json` + the site + the PDF project report, and refuses
to overwrite an existing version. Output lands in `dist\` (gitignored).

Notes for packagers:
- The setup EXE is **unsigned** by default; SmartScreen may warn. Verify SHA-256 before running.
- The engine targets Windows; the ARM32 portable is best-effort on Windows RT.
- Windows 11 validation is in progress; treat 1.3.0 as a Beta.

## Optional server

```powershell
$env:SECLITE_API_KEY = 'a-long-random-key'
py -3.12 -m server.main
```

Keep it on `127.0.0.1` and protected; do not expose it without TLS/reverse proxy. The key is
read from the environment — never commit it.

## Behavioral notes (so changes don't surprise users)

- The engine is **read-only**; only the generated `-remediation.ps1` changes a PC, and only with
  `-Apply`. There is **no undo** — preserve that boundary.
- Checks that can't read a value must report `Unknown`, not guess `Pass`.
- Unlisted client builds below build 19041 grade unsupported (`Fail`); newer unlisted builds are
  `Unknown`; server SKUs are `Info`. Keep the support table edition-aware.
- Do not add framework mappings (NIST/CIS/MITRE/CVE) that aren't real — `frameworks.json` is
  empty and mappings must be verifiable, not invented.
- Keep the public claims accurate: no fabricated hashes/scan-timings/live-deploy numbers in the
  project report; use `SHA256SUMS.txt` and CI as the evidence.

## Pull requests

- Keep PRs focused; run the Pester and server suites locally before pushing.
- Update `CHANGELOG.md` for user-facing changes and bump the version in `SecLite.ps1`
  (`$script:Version`) if you're cutting a release (build reads it).
- Do not commit secrets; the server key comes from the environment.
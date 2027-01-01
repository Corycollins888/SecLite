# SecLite

**A free, read-only Windows security baseline auditor.** SecLite checks your PC's
security settings, gives you a 0–100 score with a plain-English verdict, and produces
a self-contained case-file report you can read or share. It needs no account, has no
telemetry, and makes no network calls.

![SecLite overview report](assets/screenshots/report-overview.png)

- **Free** for personal and internal business use on Windows 10 and 11 (x64, x86, ARM64),
  with a best-effort ARM32 portable build.
- **Read-only by default.** It only reads and grades. It never changes your PC unless you
  explicitly run the generated remediation script with `-Apply`.
- **40 controls** across six areas: OS & Patching, Accounts & Logon, Malware Protection,
  Network Exposure, System Hardening, and Capacity.
- Every control is always reported. If a check can't be read, it shows **Unknown** rather
  than silently passing, so scores stay comparable between runs.

Version **1.3.0 — Beta**. Created and maintained by **CoryTech**. Windows 11 validation and a
code-signed build are not yet complete.

---

## Quick start (5 minutes)

1. **Download** the build for your PC (see [Download](#download)).
2. **Verify** it (see [Verify the download](#verify-the-download)) — recommended, especially
   because the setup is unsigned and Windows may warn.
3. **Install or extract.**
   - **Setup EXE:** run `SecLite-Setup-1.3.0.exe`, approve UAC, then launch **SecLite** from
     the Start Menu or desktop.
   - **Portable ZIP:** extract the ZIP anywhere and run `Run.cmd`. Nothing is installed.
4. **Scan.** The window opens. Click **Scan** (or run the engine directly). The HTML report
   opens automatically.
5. **Read your score** (see [Reading the score](#reading-the-score)). Decide what to fix.

Reports are saved to `Documents\SecLite Reports` by default (or wherever you point `-OutDir`).

---

## Download

> **Beta.** SecLite 1.3.0 is a Beta release. Windows 11 validation and a code-signed build are
> not yet complete. Use it, and report issues via the issue template.

Downloads are published on **GitHub Releases**. Pick the package that matches your PC; the
project site also selects the right architecture automatically.

| Package | Use it when | Direct link |
|---|---|---|
| `SecLite-Setup-1.3.0.exe` | You want a normal installed app with Start Menu/desktop shortcuts and an uninstaller. One file works on x64, x86, and ARM64. | [Download](https://github.com/Corycollins888/SecLite/releases/download/v1.3.0/SecLite-Setup-1.3.0.exe) |
| `SecLite-1.3.0-x64-portable.zip` | Standard 64-bit Windows; run from any folder, no install. | [Download](https://github.com/Corycollins888/SecLite/releases/download/v1.3.0/SecLite-1.3.0-x64-portable.zip) |
| `SecLite-1.3.0-x86-portable.zip` | 32-bit Windows 10. | [Download](https://github.com/Corycollins888/SecLite/releases/download/v1.3.0/SecLite-1.3.0-x86-portable.zip) |
| `SecLite-1.3.0-ARM64-portable.zip` | Windows on ARM64 (Snapdragon X, Surface Pro X, etc.). | [Download](https://github.com/Corycollins888/SecLite/releases/download/v1.3.0/SecLite-1.3.0-ARM64-portable.zip) |
| `SecLite-1.3.0-ARM32-portable.zip` | Best-effort for Windows RT / legacy 32-bit ARM. Portable only. | [Download](https://github.com/Corycollins888/SecLite/releases/download/v1.3.0/SecLite-1.3.0-ARM32-portable.zip) |

All artifacts: [Releases page](https://github.com/Corycollins888/SecLite/releases/tag/v1.3.0)

Windows 10 and 11 **desktops and laptops** only. No macOS, Linux, phone, or tablet builds.
Stock Windows RT cannot run installers and ships an old browser, so the ARM32 package is for
advanced/IoT use rather than a normal RT install.

---

## Verify the download

Before running an installer, verify it matches the published SHA-256. In PowerShell, from the
folder containing the file:

```powershell
Get-FileHash .\SecLite-Setup-1.3.0.exe -Algorithm SHA256
```

Compare it with the value on the download page / in `SHA256SUMS.txt`. The setup is **unsigned**
until a code-signing certificate is configured, so Windows SmartScreen may warn. Verify the
hash first, then choose **More info → Run anyway** if it matches.

Because the package is unsigned, the same warning can appear on first run. The SHA-256 is the
trust check in place of a signature.

---

## First run

- **Installed app:** launch **SecLite** from the Start Menu or desktop, or run
  `C:\Program Files\SecLite\Run.cmd`.
- **Portable:** extract the ZIP and run `Run.cmd` in the extracted folder.

`Run.cmd` asks for administrator access (UAC) on launch. That unlocks full diagnostics so more
checks can evaluate. If you decline UAC, the scan still completes as a standard user with
reduced coverage (some checks show **Unknown**).

Reports are written to `Documents\SecLite Reports` by default. The HTML report is self-contained
(the logo is embedded), so it opens offline and can be emailed or archived as a single file.

---

## Administrator vs standard user

| | Administrator (elevated) | Standard user |
|---|---|---|
| What you get | Full diagnostics; most checks evaluate | Reduced coverage; some checks show `Unknown` |
| Extra coverage | `AV-008` Defender exclusions; `HRD-004` BitLocker/encryption | Those two typically `Unknown` |
| Remediation script `-Apply` | Allowed | Usually blocked by permissions — run elevated |

To skip the UAC prompt for scheduled tasks or a restricted desktop, set `SECLITE_NO_ELEVATE=1`
before launching, or call the engine directly. Keep SecLite in a folder only you and
administrators can modify — elevation runs with the permissions of the folder it sits in.

Example (skip elevation, run as the current user):

```powershell
$env:SECLITE_NO_ELEVATE = 1
.\Run.cmd
```

---

## Reading the score

Failures are weighted by severity: **Critical 25, High 10, Medium 4, Low 1.** A partial pass
(`Warn`) earns half credit. `Unknown` and `Info` are excluded. A scan that measures nothing
scores 0, not 100. The report also shows a **coverage** figure so a high score with low coverage
is visibly suspect.

| Score | Verdict |
|---|---|
| 90–100 | Excellent |
| 75–89 | Good |
| 55–74 | At risk |
| 35–54 | Poor |
| 0–34 | Critical |

The **control ledger** shows all 40 checks with marks: Fail (solid), Partial/Warn (corner wedge),
Pass (pale green), Unknown (dotted), Info (neutral). Click any mark or exposure-chain link to
filter the findings to that control and jump to its evidence. Use the search box or the filter
buttons (`All`, `Actionable`, `Critical`, `High`, `Medium`, `Low`, `Passing`) to narrow the list.

---

## What it changes on a PC

**Scanning (the normal run):** reads local configuration — OS build/edition and support status,
patch recency, pending reboot, firmware age; accounts and logon policy; Defender/ASR/security
health; firewall/RDP/SMB/LLMNR/media sharing; UAC/Secure Boot/VBS/disk encryption/TPM/NTLM/
unquoted paths/PowerShell logging/SmartScreen/startup items; free disk and memory. It writes
three files per run:

- `seclite-<host>-<timestamp>.html` — the case-file report (opens in your browser).
- `seclite-<host>-<timestamp>.json` — the machine-readable record.
- `seclite-<host>-<timestamp>-remediation.ps1` — a **dry-run** remediation script (see below).
- `seclite-live.js` — a placeholder/sample feed when no live feed is running.

**Remediation (only if you run it):** the generated `-remediation.ps1` is **dry-run by default**.
It deduplicates shared fixes and skips advisory-only findings. Read it before applying. To apply
changes (needs administrator):

```powershell
.\reports\seclite-<host>-<timestamp>-remediation.ps1 -Apply -LogPath C:\audits\remediation.log
```

Policy changes alter behaviour and usually need a reboot. Re-run SecLite afterward to confirm the
score moved. Every step is intended to be non-destructive, but **there is no undo** — review the
script before applying. Re-running SecLite does not auto-apply anything.

The auditor itself never mutates the system. Mutation lives only in the generated script behind `-Apply`.

---

## Privacy and redaction

- **No network, no telemetry, no account.** SecLite does not phone home.
- **Reports contain local details** — hostname, username, device/hardware info, and findings.
  Treat a report like any internal document and review it before sharing.
- **`-Redact`** replaces the hostname, username, IP addresses, MAC addresses, and user-profile
  paths with placeholders (`[redacted]` etc.) in the generated report/JSON, for sharing.
- Redaction is applied to what SecLite writes; it is not a substitute for reviewing a report
  before you send it to an outside party.

---

## Scheduled scans and alerts

Schedule a daily scan and get regression alerts:

```powershell
.\Schedule-Scan.ps1 -Time '03:00'
```

This registers a daily scheduled task ("SecLite Daily Scan") that runs the engine with `-Quiet`.
When run elevated it also registers the `SecLite` Event Log source. Run it elevated if you want
the Event Log alerts.

When running with `-Quiet` (e.g. via the scheduled task), SecLite compares the current scan to
the most recent prior report in the reports folder. If any control regressed, it writes an alert
to `reports\seclite-alerts.log`. Toast notifications are attempted via the Windows 10/11
notification API (**visual display is unverified**). Event Log alerts require the `SecLite`
event source, which elevated `Schedule-Scan.ps1` registers.

Exit codes (for scheduled tasks/CI): `0` = scan completed; `2` = completed but score is below
`-MinimumScore`.

```powershell
.\SecLite.ps1 -Csv -MinimumScore 90     # exits 2 if the score is below 90
```

---

## Uninstall

- **Installed app:** Settings → Apps → SecLite → Uninstall, or run
  `C:\Program Files\SecLite\Uninstall.cmd` (administrator). This removes the program, shortcuts,
  and the registry uninstall entry. **Your reports are kept** in `Documents\SecLite Reports`.
- **Portable:** just delete the extracted folder. Nothing was installed.

---

## Troubleshooting

- **"Windows protected your PC" / SmartScreen:** the package is unsigned. Verify the SHA-256
  (see [Verify the download](#verify-the-download)), then **More info → Run anyway**.
- **Many checks show `Unknown`:** you likely ran as a standard user. Re-run elevated for full
  coverage. `Unknown` means the check couldn't read the value — it is not a failure.
- **Scan is slow:** the checks take roughly 25s; the dashboard snapshot adds about 10s. Close
  heavy apps if you want a faster sample. Use `-Quiet` for less output.
- **Report won't open / shows a blank pane:** open it in a current browser (Edge or Chrome). The
  report is offline; if the live-feed file is missing it shows the scan snapshot instead of an error.
- **Live dashboard not updating:** start the feed with `Live.cmd` (or `SecLite.ps1 -Live -Open`)
  and keep its console open. If the console is closed, the feed stops and the report shows the
  last sample labelled as such.
- **Password-policy checks show `Unknown` on a non-English Windows:** password policy is read from
  the WinNT ADSI provider first, falling back to English `net accounts`; on localized systems that
  fallback can degrade to `Unknown`.
- **No undo:** remediation has no undo path. Review and back up before applying `-Apply`.

---

## License

SecLite is free to download and use for personal and internal business purposes. You may not
sell, rent, sublicense, or redistribute modified copies without written permission from CoryTech;
you may share the original, unmodified package in its complete form. It is provided "as is",
without warranty, and reports are informational — not a substitute for a vulnerability scan,
penetration test, or professional security assessment. See [LICENSE.txt](LICENSE.txt) for the full
terms. In plain words: **free to use and share as-is, not free to modify-and-redistribute or
sell, no warranty.**

---

## The server (optional, advanced)

`server/main.py` is an optional FastAPI wrapper that exposes the audit engine over HTTP for
advanced/automated use. It requires an API key on every data/scan route. This section is for
developers and integrators; most users do not need it.

- `POST /scan` — trigger a scan and store it; `GET /scans` — list past scans;
  `GET /scans/{id}` — detail; `GET /telemetry/{id}` — live samples; `GET /report/{id}` — serve
  the HTML report; `WebSocket /live` — live telemetry; `GET /health` — public health check.
- **Auth:** every route and WebSocket exposing scan data or triggering scans (including static
  `/reports` files) requires `SECLITE_API_KEY` set and a matching `X-API-Key` header. If the key
  is unset/blank, protected requests return `401` even if a key is sent. Keys are compared with
  `secrets.compare_digest` and never logged. Rate limit: `SECLITE_RATE_LIMIT` per minute per IP
  (default 5).
- Run it with the key set, e.g.:
  ```powershell
  $env:SECLITE_API_KEY = "your-long-random-key"
  python -m server.main
  ```
  It listens on `127.0.0.1:8000` by default (`SECLITE_HOST`/`SECLITE_PORT` override). Do not
  expose it to the public internet without a reverse proxy and TLS.
- **Browser limitation:** browsers can't set custom headers on a WebSocket handshake, and a direct
  `/reports/` file link can't carry an auth header, so `/live` and `/reports/` aren't reachable
  directly from a browser. Use a reverse proxy that injects `X-API-Key` (and authenticates users
  itself) — SecLite trusts whatever header arrives. There is no bundled browser client for these.

---

## Untested / not yet verified

- Windows 11 hosts (the public validation so far is Windows 10).
- Toast notifications: attempted, visual display unverified.
- Every generated remediation fix applied (`-Apply`) across all categories; there is no `-Undo`.
- ESU enrollment is not detected; Windows 10 22H2 is treated as unsupported unless you upgrade or
  consciously accept it.
- Code signing: requires `signtool.exe`/a certificate; the public build is unsigned.
- Win32-only: the engine targets Windows PowerShell 5.1 / PowerShell 4.0+; the ARM32 portable is
  best-effort on Windows RT.

Known limitations in behavior: the OS support table covers specific Windows 10/11 builds by
edition (unlisted builds below 19041 are graded unsupported; newer unlisted builds are `Unknown`);
password-policy localization can degrade to `Unknown`; per-app network throughput isn't available
on Windows (the network card shows connections and adapter totals); installed-program sizes are
registry estimates; updates are manual (SecLite does not self-update).

---

## For developers (files)

See [CONTRIBUTING.md](CONTRIBUTING.md) for setup, tests, and build steps so contributors can
develop without guesswork.

```
SecLite.ps1                     engine, collectors, checks, scoring, CLI
Report.ps1                      HTML report renderer (dot-sourced)
Run.cmd / Live.cmd              launchers (Run requests admin)
Schedule-Scan.ps1               registers a daily scheduled scan + Event Log source
seclite.config.example.json     sample policy overrides
LICENSE.txt                     free-use terms
release/
  Build-Release.ps1             builds portable ZIPs, setup EXE, checksums, site, PDF
  Build-Site.ps1                rebuilds site/ from existing dist artifacts
  Build-Report.ps1              renders/publishes the PDF project report
  Sign-Release.ps1              optional signing helper (signtool)
  installer/                    Install.ps1/.cmd, Uninstall.ps1/.cmd
docs/                           project report (HTML + PDF)
site/                           generated static download site
tests/SecLite.Tests.ps1         Pester test suite (Pester 3.4.0)
server/                         optional FastAPI wrapper + tests
```

Run the test suite (Pester 3.4.0):

```powershell
Invoke-Pester -Script .\tests\SecLite.Tests.ps1
```

Configure the engine with `seclite.config.example.json` copied to `seclite.config.json` (or
`-ConfigPath`). All keys are optional; `acceptedFindings` lists control IDs to treat as `Info`
(knowingly accepted, excluded from scoring).

---

© 2026 CoryTech. All rights reserved. SecLite is created and maintained by **CoryTech**.
# SecLite

A lightweight Windows security baseline auditor. The portable build is one folder with no dependencies and no network calls; the free public build adds a normal per-machine installer.

Run it against a workstation and it will:

- read 40 security controls from the local configuration (read-only — it never changes anything)
- score the machine 0–100 with severity weighting
- print a colour-coded action list to the console
- write a self-contained case-file HTML report you can hand to a client or an auditor
- show a device dashboard: hardware specifications, memory and CPU load, network activity, and storage use
- keep that dashboard updating every second with `Live.cmd`, even while the report page is closed
- show a live connection card with Wi-Fi signal strength, graded colours, and a sparkline of recent shifts
- scroll a live wire ticker under the title bar with score, CPU, memory, network, and disk
- optionally export JSON/CSV and `remediation.ps1` — a dry-run-by-default script that fixes what can be fixed

Version 1.2.2. Created and maintained by **CoryTech**. The public build is free for Windows 10 and 11 desktops and laptops on x64, x86, and ARM64, with a best-effort ARM32 portable package. Every control is always reported: when a data source is unavailable the control appears as `Unknown` instead of disappearing, so scores stay comparable between runs and machines.

## Quick start

From the public download, run the setup EXE and launch SecLite from the Start Menu. From source or the portable ZIP, double-click **`Run.cmd`**. Either way, SecLite asks for administrator access through UAC so the audit can read the full device diagnostics. If the prompt is declined, SecLite continues with a limited standard-user scan rather than failing.

You can also launch the engine directly:

```powershell
powershell -ExecutionPolicy Bypass -File .\SecLite.ps1
```

Reports land in `.\reports\` in the source build. An installed public build writes them to `%USERPROFILE%\Documents\SecLite Reports\` instead, so a standard user can open them without touching Program Files. Open the `.html` one.

For a dashboard that keeps updating after the scan, double-click **`Live.cmd`** instead. It runs the audit, opens the report, and leaves a small live-feed console running. Keep that console window open; close it or press `Ctrl+C` to stop the feed.

### Public build

The free public package is built from the same source but installed per machine under `C:\Program Files\SecLite`. One architecture-neutral setup covers x64, x86, and ARM64 Windows; Windows on ARM uses its native PowerShell runtime. Portable ZIPs are labeled per architecture, including a best-effort ARM32 build. The engine needs Windows PowerShell 4.0 or newer, so an ARM32 Windows RT 8.1 device can attempt the portable package even though stock RT blocks third-party installers and the report renderer targets modern browsers.

- **Setup** — `dist\SecLite-Setup-1.2.2.exe`. Approve UAC, then launch SecLite from the Start Menu or desktop shortcut. The setup registers an uninstaller and leaves your reports in Documents.
- **Portable** — `dist\SecLite-1.2.2-<arch>-portable.zip` where `<arch>` is `x64`, `x86`, `ARM64`, or `ARM32`. Extract anywhere and run `Run.cmd`; reports stay beside the app.
- **Website** — `site\` is a self-contained static download page. Upload it to any HTTPS static host. It has no external fonts, scripts, or trackers.

Build a fresh release after changing the version in `SecLite.ps1`:

```powershell
.\release\Build-Release.ps1
```

The build validates the PowerShell files, writes the setup EXE plus four architecture-labeled portable ZIPs, generates SHA-256 checksums, and refreshes the site. If the setup EXE and portable ZIPs are already built and only the page changed, regenerate the site without touching the binaries:

```powershell
.\release\Build-Site.ps1
```

Both scripts also render `docs\project-report.html` to PDF with headless Edge and publish it as `downloads\SecLite-Project-Report.pdf` (linked from the site footer), so the report always matches the build. Re-render it alone with `.\release\Build-Report.ps1`.

The setup EXE is unsigned by default and may trigger SmartScreen. To sign it, supply an installed code-signing certificate thumbprint (requires `signtool.exe` from the Windows SDK):

```powershell
.\release\Build-Release.ps1 -CertificateThumbprint <thumbprint>
```

The build never touches `reports\`, `seclite.config.json`, or an existing installation. Build output is refused if the same version already exists; choose a new version or output folder rather than deleting it.

### Options

| Flag | Effect |
|---|---|
| `-Open` | Open the HTML report when done |
| `-Live` | Keep a one-second telemetry feed running after the scan; the HTML report polls it |
| `-OutDir <path>` | Write reports somewhere else |
| `-Quiet` | One score line plus failing/warning items only |
| `-Csv` | Also write a CSV export for spreadsheets/fleet tracking |
| `-ConfigPath <path>` | Load JSON policy overrides (defaults to `.\seclite.config.json` if present) |
| `-MinimumScore <n>` | Exit with code 2 when the score is below `n` (for scheduled tasks/CI) |
| `-NoHtml` / `-NoJson` / `-NoRemediation` | Skip an artefact |
| `-ListChecks` | Print the full control catalogue |

Set the `SECLITE_REPORTS` environment variable to redirect the default report folder in any build. An explicit `-OutDir` still wins.

```powershell
.\SecLite.ps1 -Open
.\SecLite.ps1 -Live -Open
.\SecLite.ps1 -OutDir C:\audits\client-042 -Quiet
.\SecLite.ps1 -Csv -MinimumScore 75
```

## What it checks

40 controls across six categories. Each has a severity, an evidence line, a plain-English explanation, and a fix command.

**OS & Patching** — support status (build and edition aware), patch recency, pending reboot, firmware age
**Accounts & Logon** — Guest, built-in Administrator, lockout policy, password length, autologon, passwordless accounts, admin group size
**Malware Protection** — real-time protection, tamper protection, signature age, full-scan history, PUA blocking, cloud level, ASR rules, risky exclusions, AV inventory
**Network Exposure** — firewall profiles, RDP, SMBv1, SMB signing, SMB encryption, high-risk listening ports, media sharing, LLMNR
**System Hardening** — UAC, Secure Boot, VBS/HVCI, disk encryption, TPM, NTLMv1, unquoted service paths, PowerShell logging, SmartScreen, startup items
**Capacity** — free disk, free memory

## Dashboard

The HTML report opens with a device dashboard, collected locally and rendered offline:

- **Device specifications** — make/model, PC type, CPU and core/thread count, RAM size and module layout, GPU, physical drives, motherboard, BIOS version and date, OS build, install date, uptime.
- **Memory** — used/free/total with a utilisation bar, plus the top eight programs by working set (grouped per process name).
- **CPU** — utilisation from a one-second per-process sample, plus the busiest programs. The auditor's own process and idle time are excluded.
- **Network** — adapter sent/received totals since boot, current upload/download rates, and established TCP connections grouped by owning process.
- **Connection watch** — a live card at the top of the dashboard with a signal-bars icon, a colour-graded Wi-Fi state, the SSID, adapter, link speed, radio/channel, throughput, and connection count. Signal bands are **Strong** at 80% or more (green), **Good** at 60–79% (amber), **Fair** at 40–59% (orange), and **Weak** below 40% (red). The icon switches to a plug for a wired link and a struck-through badge when the device is offline. A 30-sample sparkline and a last-shift line make even a one-percent signal change visible, and the card pulses when the state changes.
- **Storage** — per-volume usage bars and the ten largest installed programs.

The dashboard is informational, not scored. Windows exposes no per-process bandwidth counter, so the network card reports **connections**, not throughput per app. Installed-program sizes come from uninstall-registry estimates (`EstimatedSize`), not from scanning the disk, which keeps the scan fast.

Without a feed, the figures are the scan-time sample. Run `Live.cmd` (or `SecLite.ps1 -Live -Open`) to turn the dashboard into a live view.

Live percentages are colour-graded by pressure: below 60% is safe, 60–79% is watch, 80–89% is act-now, and 90% or more is critical. Coverage uses the inverse scale, where higher is better.

### Real-time telemetry

`Live.cmd` starts a lightweight collector after the scan. It rewrites `reports\seclite-live.js` once a second with memory, CPU, process, network, Wi-Fi signal, and volume figures. The report loads that sibling file through a cache-busted `<script>` tag, so updates work from `file://` with no local server and no network traffic.

- **Independent of the page.** The feed keeps sampling while the report is closed or minimised. Reopen the report and it picks up the latest sample immediately.
- **Fast enough to see changes.** Memory, CPU, process counts, and the top-process lists refresh every second; adapter totals and connection groups every two seconds; volumes every five seconds. Starting or stopping a heavy program moves the figures within a sample or two.
- **Visible state.** The bar at the top of the dashboard reads **Live** with the sample time, or **Feed paused** after five seconds without a new sample. If the feed is stopped, the last figures stay visible but are labelled as the last sample.
- **Live wire ticker.** Directly below the title bar, a scrolling strip repeats the host, score, fail/partial/pass counts, coverage, CPU, memory, process count, network rate, connections, signal state, first-volume usage, uptime, and sample clock. It pauses on hover, keeps moving in snapshot mode, and its leading label switches between **Snapshot**, **Live wire**, and **Paused** with the feed state. Under `prefers-reduced-motion` it becomes a static scrollable strip instead of an animation.
- **Connection watcher.** Wi-Fi signal is sampled through `netsh wlan show interfaces` on the same two-second network cadence. It is only queried while a wireless adapter is up, so a wired-only machine pays almost nothing. The card compares every sample with the previous one and reports the exact delta, so a one-percent rise or drop is shown rather than hidden behind a moving average.
- **Low overhead.** The collector is one PowerShell loop with a one-second sleep. It uses delta samples for CPU and keeps network and volume queries on slower cadences.
- **One feed at a time.** A local mutex stops a second collector from writing to the same feed. Close the live console or press `Ctrl+C` to stop it.

When the HTML is generated without a running feed, SecLite writes a `seclite-live.js` placeholder so the page shows the scan snapshot instead of logging a missing-file error.

## Case file report

The report is framed as a security case file, not a generic dashboard:

- **Wax-seal verdict** — the score, verdict, and case number are stamped into a serrated wax seal. The wax colour moves with the score, and the seal is fully vector and offline.
- **Case number and read-only stamp** — the title bar carries the case number; wide windows also show a **READ-ONLY EXAMINATION** stamp in the hero.
- **Control ledger** — all 40 checks in one grid, grouped by category. Fail is a solid mark, Partial carries a corner wedge, Pass is pale green, Unknown is dotted, and Info is neutral. Each mark is labelled with the last two digits of its control ID and each row's counts reconcile to its total.
- **Exposure chain** — failed and partial controls are mapped to the stage they weaken: Entry, Credentials, Persistence, and Impact. A **Visibility gaps** line lists the detection controls that decide whether the chain would be seen. It is a configuration narrative, not evidence of compromise.
- **Tone-graded badges** — percentage badges and finding chips are coloured by the attention they need: green safe, amber watch, orange act-now, red critical, with blue for low severity and grey for unknown. The same scale labels the live memory, CPU, and volume percentages.
- **Jump to evidence** — click any ledger mark or chain link to filter the findings to that control and scroll to its evidence card. Hovering either one previews the control name in the ledger header and cross-highlights its counterpart.
- **Hover feedback** — findings cards light up around their full perimeter with a severity-tinted ring and halo, plus a soft cursor-tracked spotlight; dashboard panels and exposure stages get the same all-round warm glow, and keyboard focus lights a finding the same way. Ledger rows tint, marks and links raise and outline, and the wax seal tilts slightly. All motion is disabled under `prefers-reduced-motion` and stripped for print.
- Both new modules follow the light and dark themes, keyboard focus, and print styling.

## Using the report

The report is laid out as a desktop workspace with a parchment light theme and an espresso dark theme: a fixed navigation rail, a title bar, and a scrollable content pane. It is built for a Windows desktop window, not a phone.

- **Navigate** with the rail: Overview, Control ledger, Device & telemetry, Findings, About. The active section tracks as you scroll.
- **Watch the live bar** above the dashboard. A pulsing green **Live** state means the feed is current; **Feed paused** means it stopped and the figures are the last sample. The **Live wire** ticker just above the verdict card carries the same state and repeats the headline figures; hover it to pause the scroll, and it is hidden in print.
- **Glance at Connection watch** for the current link. The signal icon and readout change colour from green through amber and orange to red as Wi-Fi degrades; the trend chip shows the exact percentage change from the previous sample, and the sparkline keeps the last 60 seconds in view. Hovering any card still lights it up.
- **Drill into evidence** by clicking a ledger mark or an exposure-chain link. The search box is filled with that control ID, the findings list narrows to it, and the page scrolls to the evidence card.
- **Theme** with the sun/moon button in the title bar, or press `T`. The parchment light theme is the default; the espresso dark theme persists across reloads in the same browser. If local storage is blocked, the toggle still works for the current session.
- **Search** filters by control ID, title, evidence, or fix. Press `/` to focus it and `Esc` to clear.
- **Filter** with the buttons or keys `1`–`7`: All, Actionable, Critical, High, Medium, Low, Passing. The count updates live and empty results get an explicit state.
- The command bar stays pinned while the findings list scrolls; a back-to-top button appears once you are deep in the list.
- Copy buttons confirm with `COPIED`, and every interactive element has visible hover, focus, and pressed states.
- When the window is narrowed, the rail folds into a top navigation bar and the dashboard cards stack; the desktop view is the primary layout.
- The report remains fully offline. The CoryTech icon is embedded as a data URI, so the HTML file is still portable on its own.


## Scoring

Failures are weighted by severity: **Critical 25, High 10, Medium 4, Low 1.**
A partial pass (`Warn`) earns half credit. `Unknown` and `Info` are excluded, and a scan that measures nothing scores 0 rather than 100. The report shows a **coverage** figure so a 100 with low coverage is visibly suspect.

| Score | Verdict |
|---|---|
| 90–100 | Excellent |
| 75–89 | Good |
| 55–74 | At risk |
| 35–54 | Poor |
| 0–34 | Critical |

## Elevation

`Run.cmd` requests administrator access on launch. That unlocks the full diagnostics and lets these controls evaluate instead of returning `Unknown`:

- `AV-008` Defender exclusions
- `HRD-004` BitLocker / encryption state

If UAC is declined, the launcher continues as a standard user, so the scan still completes with reduced coverage. Keep SecLite in a folder only you and administrators can modify: elevation runs the launcher with the permissions of the folder it sits in.

To skip the prompt for scheduled tasks or restricted desktops, set `SECLITE_NO_ELEVATE=1` before launching, or invoke the engine directly:

```powershell
$env:SECLITE_NO_ELEVATE = 1
.\Run.cmd
```

## Configuration

Copy `seclite.config.example.json` to `seclite.config.json` (or pass `-ConfigPath`). All keys are optional:

```json
{
  "minFreeDiskPercent": 15,
  "minFreeMemoryPercent": 20,
  "lockoutThreshold": 10,
  "minPasswordLength": 12,
  "startupItemLimit": 6,
  "firmwareMaxAgeYears": 5,
  "fullScanMaxAgeDays": 90,
  "acceptedFindings": ["NET-005"]
}
```

`acceptedFindings` lists control IDs that are knowingly accepted (for example, an allowed RDP setup). Those findings become `Info` and are excluded from scoring. Unknown IDs produce a warning. The Win10 end-of-support finding is deliberately strict and is not waived by default.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Scan completed |
| 2 | Scan completed but the score is below `-MinimumScore` |

## Remediation script

`reports\*-remediation.ps1` is generated from the findings. It is **dry-run by default**, deduplicates shared fixes, and skips advisory-only findings:

```powershell
# see what it would do
.\reports\seclite-HOST-20261114-0056-remediation.ps1

# actually apply (needs admin), with a transcript
.\reports\seclite-HOST-20261114-0056-remediation.ps1 -Apply -LogPath C:\audits\remediation.log
```

Read it before applying. Every step is non-destructive, but policy changes alter behaviour and a reboot is needed afterwards. Re-run `SecLite.ps1` to confirm the score moved.

## Design notes

- **Read-only by default.** The auditor collects and grades; it never mutates the system. Mutation lives only in the generated remediation script, behind `-Apply`.
- **Collect once.** Checks share one WMI/CIM snapshot in `Get-Context`. Dashboard telemetry (hardware specs, process sample, network, registry app sizes) is collected only when the HTML report will be written, so `-NoHtml` runs stay fast. The checks take roughly 25s; the dashboard snapshot adds about 10s.
- **Live feed is separate from the audit.** The report stays a static, portable file. `-Live` only adds a local collector that rewrites a sibling JS file; nothing is embedded in the report and no server is required.
- **No false confidence.** A check that cannot be evaluated reports `Unknown` rather than guessing a pass — and every control is still counted in the report.
- **Language-neutral where possible.** Password policy comes from the WinNT ADSI provider first, with English `net accounts` output as a fallback.
- **Explain the why.** Every finding says why it matters in operational terms, not just "control not met".

## Files

```
seclite/
  SecLite.ps1                  engine, collectors, checks, scoring, CLI
  Report.ps1                   HTML report renderer (dot-sourced)
  Run.cmd                      double-click launcher (requests administrator access)
  Live.cmd                     launcher for the one-second telemetry feed
  seclite.config.example.json  sample policy overrides
  LICENSE.txt                  free-use terms
  assets/
    corytech-logo.png          source brand logo
    seclite-icon.png           icon embedded in the HTML report and favicon
    seclite.ico                Windows icon for shortcuts
    screenshots/               sanitized report captures used by the site preview
  release/
    Build-Release.ps1          public package, setup EXE, checksums, site build
    Build-Site.ps1             rebuilds site/ from existing dist artifacts only
    Build-Report.ps1           renders and publishes the PDF project report
    site.template.html         source for the static download page
    404.template.html          source for the branded not-found page
    installer/                 per-machine install and uninstall scripts
  docs/                        project report source (HTML) and rendered PDFs
  site/                        generated static download site (host this folder)
  dist/                        generated packages and setup EXE (gitignored)
  reports/                     generated output for the source build (gitignored)
    seclite-live.js            live-feed sample read by the newest report
  README.md
```

To give a Windows shortcut the app icon, set its icon location to `assets\seclite.ico`.

## Known limits

- Password-policy checks fall back to English `net accounts` labels only if the ADSI provider is unavailable; on localized systems that fallback degrades to `Unknown`.
- The OS support table covers Windows 10 2004–22H2 and Windows 11 21H2–25H2 by build and edition. Windows 10 22H2 is treated as unsupported unless the vendor ESU programme covers it; accept that finding consciously or upgrade.
- This grades whether controls are *configured*. It does not detect an active infection, and it is not a substitute for a vulnerability scan or a pentest.
- Without `Live.cmd`, dashboard figures are point-in-time samples. The live feed keeps the browser view current, but it cannot run while its console is closed. Per-app network throughput is not available on Windows; the network card shows established connections and adapter totals and rates instead. Installed-program sizes are registry estimates and can be missing or stale for some applications.
- The connection card reports the Windows Wi-Fi signal percentage for the connected interface, sampled every two seconds. It is not a site survey or a per-app bandwidth measurement. A wired link is shown without a radio signal, and with more than one wireless interface only the first connected one is reported. Signal percentage survives localized Windows labels; SSID, radio, and channel may show as unavailable when `netsh` labels cannot be parsed.
- The public setup EXE is unsigned until a code-signing certificate is configured. SmartScreen may warn on first run; verify the published SHA-256 before choosing **Run anyway**. Signing is a build flag, not a runtime change.
- Updates are manual. SecLite does not check for or download updates in the background; download a newer setup and install it over the old version. Reports in Documents are preserved.
- Windows 10 and 11 desktops and laptops on x64, x86, or ARM64, plus a best-effort ARM32 portable build. No macOS, Linux, phone, or tablet builds. Stock Windows RT cannot run third-party installers and ships an older browser, so the ARM32 package is aimed at IoT/legacy devices and advanced use rather than a normal RT install.

## Scheduled-scan alerts

When running with `-Quiet` (e.g., via a scheduled task), SecLite automatically compares the current scan against the most recent prior report in the reports folder. If any control regressed, an alert is written to `reports\seclite-alerts.log`. Toast notifications are attempted via the Windows 10/11 notification API (visual display is unverified). Event Log alerts require the `SecLite` event source to be registered by an administrator — run `Schedule-Scan.ps1` elevated to register it.

## Untested / not yet verified

The following items are implemented but have not been exercised end-to-end on a real machine:

- Scheduled-task runs that change protections (end-to-end with UAC elevation and `-MinimumScore`).
- Every generated remediation fix applied and undone (`-Apply` / `-Undo`) across all control categories.
- Windows 11 hosts and administrator (elevated) scans.
- Code signing — requires `signtool.exe` from the Windows SDK, which is not installed on the build host; signing infrastructure is present but inactive.
- Winget manifest — validated with warnings only; not submitted.

## Server API

`server/main.py` is a FastAPI wrapper around the PowerShell audit engine. It exposes:

- `POST /scan` — trigger a scan and store it in history
- `GET /scans` — list past scans
- `GET /scans/{scan_id}` — scan detail
- `GET /telemetry/{scan_id}` — live-feed samples for a scan
- `GET /report/{scan_id}` — serve the rendered HTML report
- `WebSocket /live` — live telemetry feed
- `GET /health` — public health check, no auth required

### Authentication

Every route and WebSocket that exposes scan data or triggers scans — including `/reports` static files — requires `SECLITE_API_KEY` to be set and an `X-API-Key` header matching it. If `SECLITE_API_KEY` is unset or blank, all protected requests return `401`, even when a key is sent in the header. Keys are compared with `secrets.compare_digest` and are never logged.

Set the key before starting the server:

```powershell
$env:SECLITE_API_KEY = "your-key"
python -m server.main
```

The server listens on `127.0.0.1:8000` by default. Override with `SECLITE_HOST` and `SECLITE_PORT`. Do not expose the server to the public internet without a reverse proxy and TLS.

### Client limitation — WebSocket and report links

Browsers cannot set custom HTTP headers (such as `X-API-Key`) during a WebSocket handshake, and a direct link to a file under `/reports/` cannot carry an auth header. The `/live` WebSocket endpoint therefore accepts **only** the `X-API-Key` header and cannot be reached directly from a browser. For browser-based clients, use a reverse proxy that injects the header, or sit the server behind authentication on `localhost` only. A reverse proxy that injects `X-API-Key` must authenticate users itself; SecLite trusts whatever header arrives. There is no browser client in this project that calls `/live`, `/reports`, or `/report`.

Rate limiting is `SECLITE_RATE_LIMIT` scans per minute per IP (default 5).

## Roadmap

- `-Baseline` diff mode: compare two machines or two points in time
- Optional HTML "client mode" with your logo and a one-page executive summary
- Fleet ingestion: upload versioned JSON to a serverless endpoint and aggregate scores

---

© 2026 CoryTech. All rights reserved. SecLite is created and maintained by **CoryTech**.

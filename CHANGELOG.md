# Changelog

All notable changes to SecLite are documented here. Format follows "Keep a Changelog"; this
project uses semantic versioning.

## [1.3.0] — 2027-01-01 — BETA

### Added
- Responsive dashboard: narrow screens turn the sidebar into a compact top bar that keeps the
  security score visible; cards/grids stack; no horizontal page scrolling; larger tap targets
  for ledger marks/filters and a 44px back-to-top that does not cover content; comfortable max
  width on large screens; verified in light and dark mode and at 200% browser zoom.
- OS-001: unlisted **client builds below 19041** are graded **Fail** (unsupported), while newer
  unlisted builds remain **Unknown**. Server SKUs still return Info.
- OS-001 support table: added Windows 11 25H2/26H1/26H2 (builds 26200/28000/26300) with
  per-edition dates; Windows 11 LTSC 2024 (build 26100) Enterprise (2029-10-09) and IoT
  Enterprise (2034-10-10); Windows 10 LTSC 2015/2016/2019 (builds 10240/14393/17763) and
  Windows 7 SP1 (7601), Windows 10 1909 (18363) and 1809 (17763) non-LTSC; fixed Windows 10
  20H2 Enterprise (2023-05-09) and 21H2 Enterprise (2024-06-11) dates.
- Consumer ESU note shown only for eligible Windows 10 22H2 Home/Pro/Pro Education/Pro for
  Workstations editions (through 2027-10-12); no ESU-enrollment detection.

### Changed
- README rewritten for non-developers (what it does, requirements, download, SHA-256
  verification, first run, admin vs standard, reading the score, scheduled scans/alerts, what it
  changes, privacy/redaction, limitations, uninstall/troubleshooting/license, optional server).
- Screenshots regenerated from the current build with `-Redact` (no hostname/user/IP).
- Version bumped to 1.3.0 across engine, server, site, winget, and signing helper.

### Fixed
- 360px horizontal page overflow in the dashboard.
- Security score previously hidden on ≤1040px screens.

## [1.2.2] — prior release

- Free Windows security baseline auditor; 40 controls; self-contained HTML case-file report;
  optional live telemetry; auto-baseline; redaction; scheduled-scan alerts; secure optional
  server with API key. See the project report for details.

> Note: the historical `docs/project-report.html` and its PDF describe the 1.2.2 public
> deployment record; the 1.3.0 build artifacts and site are generated fresh and are the
> authoritative downloads for this version.
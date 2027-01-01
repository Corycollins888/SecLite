# Security

## Overview

SecLite is a free, read-only Windows security baseline auditor. This document explains how to
report a vulnerability, what the software does and does not do for privacy/security, and what
"supported" means. It is not a certification or a warranty of security.

## Reporting a vulnerability

Please **do not open a public issue** for a security vulnerability. Instead, contact the
maintainer privately (see the repository's owner contact / the security contact on the project
site) with:

- what SecLite version and build you used (installer or portable, architecture);
- the Windows version/build and whether you ran elevated or as a standard user;
- the steps to reproduce, and the affected control ID (e.g. `OS-001`) or file/route if it is
  in the optional server;
- the observed vs expected behavior, and any logs (redact personal data first).

Please allow reasonable time to investigate before a public disclosure. We aim to acknowledge
reports and to coordinate a fix; we cannot guarantee a specific timeline.

## Security posture

- **Read-only by default.** The engine reads and grades local configuration. It does not modify
  the system. Changes happen only in the generated remediation script, and only when you run it
  with `-Apply`.
- **No network, no telemetry, no account.** The engine and the HTML report make no outbound
  calls. The optional FastAPI server is the only component that listens on a port, and it must
  be bound to localhost and protected with `SECLITE_API_KEY` (see the server section of the
  README).
- **Redaction.** `-Redact` replaces hostname, username, IP/MAC addresses, and user-profile paths
  in outputs with placeholders. Reports otherwise contain local device details; treat them as
  internal documents.
- **Unsigned public build.** The public setup is unsigned unless a code-signing certificate is
  supplied at build time. Verify the published SHA-256 before running. SmartScreen may warn.
- **Defense in depth of the tool itself.** Checks use Windows-native APIs/registry/WMI and are
  written to fail toward `Unknown` rather than guess a pass. Remediation steps are generated
  from findings and should be reviewed before applying; there is no undo.

## Data handling

- Reports and JSON are written locally to a reports folder (default
  `Documents\SecLite Reports`) or a path you choose with `-OutDir`.
- The optional server stores scans in a local SQLite database (`server/db.py`) and serves them
  only with a valid API key. Do not expose it to the internet without TLS and a reverse proxy.
- `-Live` writes a local `seclite-live.js` feed next to the report; it stays on your machine.

## Supported versions

Only the current release line is actively tested against Windows 10. Windows 11 validation is
in progress. Older versions are provided as published; we do not provide security fixes for
end-of-life builds. Please run the latest release.

## Safe use notes

- Review any generated remediation script before applying it, and take a backup / know your
  restore point. There is no undo for remediation.
- Run elevated only when you understand the impact; a standard-user scan has reduced coverage
  (`Unknown` for some checks).
- Keep the install/portable folder writable only by you and administrators if you run elevated.
- If you expose the optional server, authenticate at the reverse proxy too and never trust an
  injected header from an untrusted source.

## Disclosures

Security improvements are tracked in the project changelog. Please report anything suspicious
privately rather than publicly.
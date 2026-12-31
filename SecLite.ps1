<#
.SYNOPSIS
    SecLite - a lightweight Windows workstation security baseline auditor.

.DESCRIPTION
    Reads local configuration (read-only, no changes), scores the machine against
    a weighted baseline of 40 controls, prints a console summary, and writes an
    HTML report plus an optional PowerShell remediation script.

    No installs, no agents, no network calls. The engine can run without admin;
    the launcher requests elevation so the full device diagnostics can be read.
    Elevation only improves coverage: a couple of checks return "Unknown"
    without it. Every control is always reported - unmeasurable ones show as
    Unknown so scores stay comparable between runs and machines.

.PARAMETER OutDir
    Where to write reports. Defaults to .\reports next to this script.

.PARAMETER ConfigPath
    Optional JSON policy overrides. Defaults to .\seclite.config.json when it
    exists. See README for the supported keys.

.PARAMETER Csv
    Also write a CSV export for spreadsheets and fleet tracking.

.PARAMETER MinimumScore
    Exit with code 2 when the score is below this value. Useful in scheduled
    tasks and CI. Disabled unless set.

.PARAMETER NoHtml
    Skip the HTML report.

.PARAMETER NoJson
    Skip the JSON export.

.PARAMETER NoRemediation
    Skip generating remediation.ps1.

.PARAMETER Open
    Open the HTML report when finished.

.PARAMETER Live
    Keep a lightweight telemetry feed running after the scan. The HTML report
    reads reports\seclite-live.js every second and updates memory, CPU,
    network, and volume figures in place. The feed keeps running when the
    report page is closed; reopen the report to pick up the current sample.
    Press Ctrl+C in the console to stop it.

.PARAMETER Quiet
    Only print the score line and failures.

.PARAMETER ListChecks
    Print the control catalogue and exit.

.PARAMETER Baseline
    Path to a previous SecLite JSON report to diff against. Shows which controls
    improved, regressed, or stayed the same since the baseline scan.

.EXAMPLE
    .\SecLite.ps1
    .\SecLite.ps1 -Open
    .\SecLite.ps1 -OutDir C:\audits -Quiet
    .\SecLite.ps1 -Baseline reports\seclite-host-20260101-1200.json

.NOTES
    Created by CoryTech. Copyright (c) 2026 CoryTech. All rights reserved.
#>

#Requires -Version 4.0

[CmdletBinding()]
param(
    [string]$OutDir,
    [string]$ConfigPath,
    [switch]$NoHtml,
    [switch]$NoJson,
    [switch]$NoRemediation,
    [switch]$Csv,
    [int]$MinimumScore = -1,
    [switch]$Open,
    [switch]$Live,
    [switch]$Quiet,
    [switch]$ListChecks,
    [switch]$TryElevate,
    [string]$Baseline,
    [ValidateSet('Home','SmallOffice','Strict')][string]$Profile = 'SmallOffice',
    [switch]$Redact
)

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'

. (Join-Path $PSScriptRoot 'Report.ps1')

# ---------------------------------------------------------------------------
# Identity, configuration, control catalogue
# ---------------------------------------------------------------------------

$script:Version = '1.2.2'
$script:SchemaVersion = 1
$script:ScanId = [guid]::NewGuid().ToString('N')

$script:ConfigDefaults = [ordered]@{
    minFreeDiskPercent   = 15
    minFreeMemoryPercent = 20
    lockoutThreshold     = 10
    minPasswordLength    = 12
    startupItemLimit     = 6
    firmwareMaxAgeYears  = 5
    fullScanMaxAgeDays   = 90
    acceptedFindings     = @()
}

# Single source of truth: every ID below is always emitted exactly once.
$script:Catalogue = @(
    [pscustomobject]@{ Id = 'OS-001'; Severity = 'Critical'; Category = 'OS & Patching'; Title = 'Operating system still supported' }
    [pscustomobject]@{ Id = 'OS-002'; Severity = 'High'; Category = 'OS & Patching'; Title = 'Security updates current' }
    [pscustomobject]@{ Id = 'OS-003'; Severity = 'Low'; Category = 'OS & Patching'; Title = 'No update awaiting reboot' }
    [pscustomobject]@{ Id = 'OS-004'; Severity = 'Medium'; Category = 'OS & Patching'; Title = 'Firmware recently updated' }
    [pscustomobject]@{ Id = 'ACC-001'; Severity = 'High'; Category = 'Accounts & Logon'; Title = 'Guest account disabled' }
    [pscustomobject]@{ Id = 'ACC-002'; Severity = 'Medium'; Category = 'Accounts & Logon'; Title = 'Built-in Administrator disabled' }
    [pscustomobject]@{ Id = 'ACC-003'; Severity = 'High'; Category = 'Accounts & Logon'; Title = 'Account lockout configured' }
    [pscustomobject]@{ Id = 'ACC-004'; Severity = 'Medium'; Category = 'Accounts & Logon'; Title = 'Minimum password length' }
    [pscustomobject]@{ Id = 'ACC-005'; Severity = 'High'; Category = 'Accounts & Logon'; Title = 'Automatic logon disabled' }
    [pscustomobject]@{ Id = 'ACC-006'; Severity = 'High'; Category = 'Accounts & Logon'; Title = 'No passwordless interactive accounts' }
    [pscustomobject]@{ Id = 'ACC-007'; Severity = 'Low'; Category = 'Accounts & Logon'; Title = 'Local admin group is minimal' }
    [pscustomobject]@{ Id = 'AV-001'; Severity = 'Critical'; Category = 'Malware Protection'; Title = 'Real-time protection enabled' }
    [pscustomobject]@{ Id = 'AV-002'; Severity = 'High'; Category = 'Malware Protection'; Title = 'Tamper protection on' }
    [pscustomobject]@{ Id = 'AV-003'; Severity = 'High'; Category = 'Malware Protection'; Title = 'Virus signatures current' }
    [pscustomobject]@{ Id = 'AV-004'; Severity = 'Medium'; Category = 'Malware Protection'; Title = 'Full scan performed' }
    [pscustomobject]@{ Id = 'AV-005'; Severity = 'Medium'; Category = 'Malware Protection'; Title = 'Potentially unwanted app blocking' }
    [pscustomobject]@{ Id = 'AV-006'; Severity = 'Low'; Category = 'Malware Protection'; Title = 'Cloud protection sensitivity' }
    [pscustomobject]@{ Id = 'AV-007'; Severity = 'Medium'; Category = 'Malware Protection'; Title = 'Attack surface reduction rules' }
    [pscustomobject]@{ Id = 'AV-008'; Severity = 'Medium'; Category = 'Malware Protection'; Title = 'No risky antivirus exclusions' }
    [pscustomobject]@{ Id = 'AV-009'; Severity = 'Low'; Category = 'Malware Protection'; Title = 'Antivirus inventory' }
    [pscustomobject]@{ Id = 'NET-001'; Severity = 'High'; Category = 'Network Exposure'; Title = 'Firewall enabled on every profile' }
    [pscustomobject]@{ Id = 'NET-002'; Severity = 'High'; Category = 'Network Exposure'; Title = 'Remote Desktop disabled' }
    [pscustomobject]@{ Id = 'NET-003'; Severity = 'High'; Category = 'Network Exposure'; Title = 'SMBv1 disabled' }
    [pscustomobject]@{ Id = 'NET-004'; Severity = 'Medium'; Category = 'Network Exposure'; Title = 'SMB signing required' }
    [pscustomobject]@{ Id = 'NET-005'; Severity = 'Medium'; Category = 'Network Exposure'; Title = 'SMB encryption on' }
    [pscustomobject]@{ Id = 'NET-006'; Severity = 'Medium'; Category = 'Network Exposure'; Title = 'No high-risk ports listening' }
    [pscustomobject]@{ Id = 'NET-007'; Severity = 'Low'; Category = 'Network Exposure'; Title = 'Media sharing disabled' }
    [pscustomobject]@{ Id = 'NET-008'; Severity = 'Low'; Category = 'Network Exposure'; Title = 'LLMNR disabled' }
    [pscustomobject]@{ Id = 'HRD-001'; Severity = 'High'; Category = 'System Hardening'; Title = 'UAC enabled with secure desktop' }
    [pscustomobject]@{ Id = 'HRD-002'; Severity = 'Medium'; Category = 'System Hardening'; Title = 'Secure Boot enabled' }
    [pscustomobject]@{ Id = 'HRD-003'; Severity = 'Medium'; Category = 'System Hardening'; Title = 'Virtualization-based security running' }
    [pscustomobject]@{ Id = 'HRD-004'; Severity = 'High'; Category = 'System Hardening'; Title = 'System drive encrypted' }
    [pscustomobject]@{ Id = 'HRD-005'; Severity = 'Low'; Category = 'System Hardening'; Title = 'TPM available' }
    [pscustomobject]@{ Id = 'HRD-006'; Severity = 'Medium'; Category = 'System Hardening'; Title = 'NTLMv1 refused' }
    [pscustomobject]@{ Id = 'HRD-007'; Severity = 'Medium'; Category = 'System Hardening'; Title = 'No unquoted service paths' }
    [pscustomobject]@{ Id = 'HRD-008'; Severity = 'Low'; Category = 'System Hardening'; Title = 'PowerShell logging enabled' }
    [pscustomobject]@{ Id = 'HRD-009'; Severity = 'Low'; Category = 'System Hardening'; Title = 'SmartScreen enabled' }
    [pscustomobject]@{ Id = 'HRD-010'; Severity = 'Low'; Category = 'System Hardening'; Title = 'Startup items restrained' }
    [pscustomobject]@{ Id = 'CAP-001'; Severity = 'High'; Category = 'Capacity'; Title = 'System drive has free space' }
    [pscustomobject]@{ Id = 'CAP-002'; Severity = 'Low'; Category = 'Capacity'; Title = 'Memory headroom' }
)
# Optional updatable control library (controls.json overrides the embedded catalogue)
$ctrlLib = Join-Path $PSScriptRoot 'controls.json'
if (Test-Path $ctrlLib) {
    try {
        $loaded = Get-Content $ctrlLib -Raw | ConvertFrom-Json
        if ($loaded -and $loaded.Count -gt 0) { $script:Catalogue = @($loaded) }
    } catch { }
}

function Import-SecLiteConfig {
    param([string]$Path)

    $cfg = @{}
    foreach ($k in $script:ConfigDefaults.Keys) { $cfg[$k] = $script:ConfigDefaults[$k] }
    if (-not $Path) { return $cfg }

    if (-not (Test-Path -LiteralPath $Path)) {
        Write-Warning "Config not found: $Path. Using defaults."
        return $cfg
    }

    try {
        $raw = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    } catch {
        Write-Warning "Config could not be parsed ($Path): $($_.Exception.Message). Using defaults."
        return $cfg
    }

    foreach ($k in $script:ConfigDefaults.Keys) {
        $prop = $raw.PSObject.Properties[$k]
        if ($null -eq $prop -or $null -eq $prop.Value) { continue }
        if ($k -eq 'acceptedFindings') {
            $cfg[$k] = @($prop.Value | ForEach-Object { [string]$_ })
            continue
        }
        $n = 0
        if ([int]::TryParse([string]$prop.Value, [ref]$n)) { $cfg[$k] = $n }
        else { Write-Warning "Config value '$k' is not a number; using default." }
    }

    $known = @{}
    foreach ($e in $script:Catalogue) { $known[$e.Id] = $true }
    foreach ($id in @($cfg.acceptedFindings)) {
        if (-not $known.ContainsKey($id)) { Write-Warning "Config accepts unknown control ID '$id'." }
    }
    return $cfg
}

# ---------------------------------------------------------------------------
# Shared state
# ---------------------------------------------------------------------------

$script:SevWeight = @{ Critical = 25; High = 10; Medium = 4; Low = 1 }
$script:Findings = New-Object System.Collections.ArrayList

$script:IsAdmin = $false
try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $script:IsAdmin = (New-Object Security.Principal.WindowsPrincipal($identity)).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
} catch { }

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

function Get-Val {
    param($Obj, [string]$Name, $Default = $null)
    if ($null -eq $Obj) { return $Default }
    $prop = $Obj.PSObject.Properties[$Name]
    if ($null -ne $prop -and $null -ne $prop.Value) { return $prop.Value }
    return $Default
}

function Get-Reg {
    param([string]$Path, [string]$Name)
    try {
        $item = Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop
        return $item.$Name
    } catch { return $null }
}

function Test-RegKey {
    param([string]$Path)
    try { return (Test-Path -LiteralPath $Path -ErrorAction Stop) } catch { return $false }
}

function Add-Finding {
    param(
        [string]$Id,
        [string]$Category,
        [string]$Title,
        [ValidateSet('Critical', 'High', 'Medium', 'Low')][string]$Severity,
        [ValidateSet('Pass', 'Warn', 'Fail', 'Info', 'Unknown')][string]$Status,
        [string]$Evidence,
        [string]$Why,
        [string]$Fix,
        [string]$Actual,
        [string]$Expected,
        [string]$FixSteps,
        [string]$Undo,
        [ValidateSet('Low', 'Medium', 'High')][string]$Effort = 'Medium'
    )
    if ([string]::IsNullOrWhiteSpace($Actual)) { $Actual = $Evidence }
    if ([string]::IsNullOrWhiteSpace($FixSteps)) { $FixSteps = $Fix }
    [void]$script:Findings.Add([pscustomobject]@{
        Id        = $Id
        Category  = $Category
        Title     = $Title
        Severity  = $Severity
        Status    = $Status
        Evidence  = $Evidence
        Why       = $Why
        Fix       = $Fix
        Actual    = $Actual
        Expected  = $Expected
        FixSteps  = $FixSteps
        Undo      = $Undo
        Effort    = $Effort
    })
}

function Format-Gb {
    param($Bytes)
    if ($null -eq $Bytes) { return '?' }
    return ([math]::Round([double]$Bytes / 1GB, 1)).ToString() + ' GB'
}

function Get-OSSupport {
    param($OS, [string]$Edition)

    if (-not $OS) {
        return @{ State = 'Unknown'; Evidence = 'Operating system information unavailable.'; Why = 'Cannot assess support status.'; Fix = '' }
    }

    $build = 0
    [void][int]::TryParse([string]$OS.BuildNumber, [ref]$build)

    if ($OS.ProductType -in @(2, 3) -or $OS.Caption -match '(?i)Server') {
        return @{
            State    = 'Info'
            Evidence = "$($OS.Caption) build $build (server SKU)"
            Why      = 'Server support lifecycles are tracked separately.'
            Fix      = ''
        }
    }

    if ($build -le 0) {
        return @{ State = 'Unknown'; Evidence = 'OS build number unreadable.'; Why = 'Cannot assess support status.'; Fix = '' }
    }

    # Long-Term Servicing Channel releases use fixed lifecycles. LTSC-capable
    # builds below are keyed in $ltscDates so LTSC/IoT editions get their own
    # end-of-support dates instead of the ordinary GA dates.
    $isLtsc = $Edition -match '(?i)LTSC' -or $OS.Caption -match '(?i)LTSC'
    $isIot = $Edition -match '(?i)IoT' -or $OS.Caption -match '(?i)IoT'

    # End of servicing dates per build and edition. The Pro date applies to
    # Home, Pro, Pro Education and Pro for Workstations; the Ent date applies
    # to Enterprise, Education and Enterprise multi-session (non-LTSC).
    $table = @{
        26300 = @{ Pro = '2028-10-10'; Ent = '2029-10-09'; Name = 'Windows 11 26H2' }
        28000 = @{ Pro = '2028-03-14'; Ent = '2029-03-13'; Name = 'Windows 11 26H1' }
        26200 = @{ Pro = '2027-10-12'; Ent = '2028-10-10'; Name = 'Windows 11 25H2' }
        26100 = @{ Pro = '2026-10-13'; Ent = '2027-10-12'; Name = 'Windows 11 24H2' }
        22631 = @{ Pro = '2025-11-11'; Ent = '2026-11-10'; Name = 'Windows 11 23H2' }
        22621 = @{ Pro = '2024-10-08'; Ent = '2025-10-14'; Name = 'Windows 11 22H2' }
        22000 = @{ Pro = '2023-10-10'; Ent = '2024-10-08'; Name = 'Windows 11 21H2' }
        19045 = @{ Pro = '2025-10-14'; Ent = '2025-10-14'; Name = 'Windows 10 22H2' }
        19044 = @{ Pro = '2023-06-13'; Ent = '2024-06-11'; Name = 'Windows 10 21H2' }
        19043 = @{ Pro = '2022-12-13'; Ent = '2022-12-13'; Name = 'Windows 10 21H1' }
        19042 = @{ Pro = '2022-05-10'; Ent = '2023-05-09'; Name = 'Windows 10 20H2' }
        19041 = @{ Pro = '2021-12-14'; Ent = '2021-12-14'; Name = 'Windows 10 2004' }
        18363 = @{ Pro = '2021-05-11'; Ent = '2022-05-10'; Name = 'Windows 10 1909' }
        17763 = @{ Pro = '2020-11-10'; Ent = '2021-05-11'; Name = 'Windows 10 1809' }
        14393 = @{ Pro = '2018-04-10'; Ent = '2019-04-09'; Name = 'Windows 10 1607' }
        10240 = @{ Pro = '2017-05-09'; Ent = '2017-05-09'; Name = 'Windows 10 1507' }
        7601 = @{ Pro = '2020-01-14'; Ent = '2020-01-14'; Name = 'Windows 7 SP1' }
    }

    # LTSC/LTSB variants of the builds above, keyed by edition.
    $ltscDates = @{
        10240 = @{ Enterprise = '2025-10-14'; IoT = '2025-10-14'; Name = 'Windows 10 Enterprise LTSC 2015' }
        14393 = @{ Enterprise = '2026-10-13'; IoT = '2026-10-13'; Name = 'Windows 10 Enterprise LTSC 2016' }
        17763 = @{ Enterprise = '2029-01-09'; IoT = '2029-01-09'; Name = 'Windows 10 Enterprise LTSC 2019' }
        19044 = @{ Enterprise = '2027-01-12'; IoT = '2032-01-13'; Name = 'Windows 10 Enterprise LTSC 2021' }
        26100 = @{ Enterprise = '2029-10-09'; IoT = '2034-10-10'; Name = 'Windows 11 Enterprise LTSC 2024' }
    }

    if (-not $table.ContainsKey($build)) {
        # Unlisted client builds older than the oldest entry (19041) are known
        # to be long past end of support, so grade them Fail. Newer builds we
        # have not recorded stay Unknown rather than guessing.
        if ($build -lt 19041) {
            return @{
                State    = 'Fail'
                Evidence = "$($OS.Caption) build $build - no longer supported"
                Why      = 'This build has no fix path for new vulnerabilities.'
                Fix      = '# Upgrade to a supported Windows release.'
            }
        }
        return @{
            State    = 'Unknown'
            Evidence = "$($OS.Caption) build $build - support status not recorded"
            Why      = 'This build is not in SecLite support-date table, so it cannot be graded.'
            Fix      = '# Check the Microsoft lifecycle page for this build.'
        }
    }

    $entry = $table[$build]
    $name = $entry.Name
    if ($isLtsc -and $ltscDates.ContainsKey($build)) {
        $ltsc = $ltscDates[$build]
        $eosText = if ($isIot) { $ltsc.IoT } else { $ltsc.Enterprise }
        $name = $ltsc.Name
    }
    else {
        $isEnterprise = $Edition -match '(?i)Enterprise|Education|IoTEnterprise'
        $eosText = if ($isEnterprise) { $entry.Ent } else { $entry.Pro }
    }
    $eos = [datetime]::ParseExact($eosText, 'yyyy-MM-dd', $null)
    $editionText = if ($Edition) { $Edition } else { 'unknown edition' }
    $evidence = "$($OS.Caption) build $build ($name, $editionText) - end of support $eosText"

    # Consumer ESU is available only for Windows 10 22H2 (build 19045) on
    # Home, Pro, Pro Education and Pro for Workstations editions.
    $esuEligible = $build -eq 19045 -and $Edition -and $Edition -notmatch '(?i)Enterprise|Education|IoTEnterprise|LTSC'
    if ($esuEligible) {
        $evidence += ' (consumer Extended Security Updates available through 2027-10-12; enroll in Windows Update)'
    }

    if ((Get-Date) -gt $eos) {
        return @{
            State    = 'Fail'
            Evidence = $evidence
            Why      = 'This release no longer receives security fixes, so new kernel, SMB and browser flaws stay unpatched.'
            Fix      = '# Upgrade to Windows 11, or enrol this device in the vendor ESU programme.'
        }
    }

    return @{
        State    = 'Pass'
        Evidence = $evidence
        Why      = 'This release is inside its security support window.'
        Fix      = ''
    }
}

function Test-PendingReboot {
    if (Test-RegKey 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { return $true }
    if (Test-RegKey 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { return $true }
    $pfr = Get-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'PendingFileRenameOperations'
    if ($pfr) { return $true }
    return $false
}

function Get-PasswordPolicy {
    $pp = @{ MinLength = $null; LockoutThreshold = $null }

    # The WinNT provider is language-neutral; net accounts output is not.
    try {
        $computer = [ADSI]("WinNT://{0},computer" -f $env:COMPUTERNAME)
        $ml = $computer.MinPasswordLength
        if ($null -ne $ml) { $pp.MinLength = [int]$ml }
        $lt = $computer.LockoutThreshold
        if ($null -ne $lt) { $pp.LockoutThreshold = [int]$lt }
    } catch { }

    if ($null -eq $pp.MinLength -or $null -eq $pp.LockoutThreshold) {
        try {
            $netOut = & net accounts 2>$null
            foreach ($line in $netOut) {
                if ($null -eq $pp.LockoutThreshold -and $line -match '(?i)^Lockout threshold:\s*(\S+)') {
                    if ($matches[1] -match '^\d+$') { $pp.LockoutThreshold = [int]$matches[1] }
                    elseif ($matches[1] -match '(?i)never') { $pp.LockoutThreshold = 0 }
                }
                if ($null -eq $pp.MinLength -and $line -match '(?i)^Minimum password length:\s*(\S+)') {
                    if ($matches[1] -match '^\d+$') { $pp.MinLength = [int]$matches[1] }
                }
            }
        } catch { }
    }

    if ($null -eq $pp.MinLength -and $null -eq $pp.LockoutThreshold) { return $null }
    return $pp
}

function Complete-Findings {
    param([hashtable]$Config)

    $existing = @{}
    foreach ($f in $script:Findings) { $existing[$f.Id] = $true }

    foreach ($e in $script:Catalogue) {
        if (-not $existing.ContainsKey($e.Id)) {
            Add-Finding -Id $e.Id -Category $e.Category -Title $e.Title -Severity $e.Severity -Status 'Unknown' `
                -Evidence 'Not measured: the data source for this control was unavailable in this run.' `
                -Why 'Excluded from the score until it can be evaluated. Run elevated, or check the platform requirement for this control.' `
                -Fix ''
        }
    }

    $accepted = @($Config.acceptedFindings)
    if ($accepted.Count -gt 0) {
        foreach ($f in $script:Findings) {
            $match = $null
            foreach ($a in $accepted) {
                if ($a -is [string]) {
                    if ($a -eq $f.Id) { $match = @{ reason = ''; expires = $null } ; break }
                } elseif ($a -is [hashtable] -or $a -is [pscustomobject]) {
                    $aid = if ($a.id) { $a.id } elseif ($a.Id) { $a.Id } else { $null }
                    if ($aid -eq $f.Id) { $match = $a; break }
                }
            }
            if ($match) {
                $expired = $false
                $exp = if ($match.expires) { $match.expires } elseif ($match.Expires) { $match.Expires } else { $null }
                if ($exp) {
                    try { if ([datetime]$exp -lt (Get-Date)) { $expired = $true } } catch { }
                }
                if (-not $expired) {
                    $f.Status = 'Info'
                    $reason = if ($match.reason) { $match.reason } elseif ($match.Reason) { $match.Reason } else { '' }
                    $suffix = ' Accepted by configuration'
                    if ($reason) { $suffix += ': ' + $reason }
                    if ($exp) { $suffix += ' (expires ' + $exp + ')' }
                    $f.Why = ($f.Why + $suffix + '; excluded from scoring.').Trim()
                }
            }
        }
    }
}

function Format-Bytes {
    param($Bytes)
    if ($null -eq $Bytes) { return '0 B' }
    $n = 0.0
    try { $n = [double]$Bytes } catch { return '0 B' }
    if ($n -le 0) { return '0 B' }
    if ($n -ge 1GB) { return ([math]::Round($n / 1GB, 1)).ToString() + ' GB' }
    if ($n -ge 1MB) { return ([math]::Round($n / 1MB, 1)).ToString() + ' MB' }
    if ($n -ge 1KB) { return ([math]::Round($n / 1KB, 0)).ToString() + ' KB' }
    return ([int]$n).ToString() + ' B'
}

function Test-WifiAdapter {
    param($Adapter)
    if ($null -eq $Adapter) { return $false }
    $text = @([string]$Adapter.Name, [string]$Adapter.InterfaceDescription, [string]$Adapter.PhysicalMediaType) -join ' '
    return [bool]($text -match '(?i)Wi-?Fi|Wireless|WLAN|802\.11')
}

function Get-WifiStatus {
    $lines = @()
    try { $lines = @(& netsh wlan show interfaces 2>$null) } catch { return $null }
    if ($lines.Count -eq 0) { return $null }

    $map = @{}
    foreach ($line in $lines) {
        if ([string]$line -match '^\s*([^:]+?)\s*:\s*(.*?)\s*$') {
            $key = $Matches[1].Trim()
            if ($key -and -not $map.ContainsKey($key)) { $map[$key] = $Matches[2].Trim() }
        }
    }
    if ($map.Count -eq 0) { return $null }

    # Signal is the only percentage in the output, so this survives localized labels.
    $signal = $null
    foreach ($value in $map.Values) {
        if ($value -match '^(\d{1,3})%$') { $signal = [int]$Matches[1]; break }
    }
    if ($null -eq $signal) {
        foreach ($line in $lines) {
            if ([string]$line -match ':\s*(\d{1,3})%\s*$') { $signal = [int]$Matches[1]; break }
        }
    }
    if ($null -ne $signal) { $signal = [math]::Max(0, [math]::Min(100, $signal)) }

    $state = ''
    if ($map.ContainsKey('State')) { $state = [string]$map['State'] }
    $ssid = ''
    if ($map.ContainsKey('SSID')) { $ssid = [string]$map['SSID'] }
    if (-not $ssid) {
        foreach ($line in $lines) {
            if ([string]$line -match '^\s*SSID\s*:\s*(.+?)\s*$') { $ssid = $Matches[1]; break }
        }
    }

    $radio = ''
    $radioValue = ''
    if ($map.ContainsKey('Radio type')) { $radioValue = [string]$map['Radio type'] }
    if (-not $radioValue) {
        foreach ($line in $lines) {
            if ([string]$line -match ':\s*(802\.11[^\s]*)\s*$') { $radioValue = $Matches[1]; break }
        }
    }
    if ($radioValue) { $radio = $radioValue }

    $channel = ''
    if ($map.ContainsKey('Channel')) { $channel = [string]$map['Channel'] }
    $name = ''
    if ($map.ContainsKey('Name')) { $name = [string]$map['Name'] }
    $description = ''
    if ($map.ContainsKey('Description')) { $description = [string]$map['Description'] }

    if ($null -eq $signal -and -not $ssid -and -not $state) { return $null }

    $connected = ($state -match '(?i)connected') -or ($null -ne $signal -and $ssid)
    if (-not $connected -and $null -eq $signal) { return $null }

    return [pscustomobject]@{
        name        = $name
        description = $description
        state       = if ($connected) { 'connected' } else { 'disconnected' }
        ssid        = $ssid
        signal      = $signal
        radio       = $radio
        channel     = $channel
    }
}

function Get-ConnectionStatus {
    param($Adapters, $Wifi)

    $allUp = @($Adapters | Where-Object { $_ -and $_.Status -eq 'Up' })
    $physicalUp = @($allUp | Where-Object { $_.Virtual -ne $true })
    $up = if ($physicalUp.Count -gt 0) { $physicalUp } else { $allUp }
    $wifiUp = @($up | Where-Object { Test-WifiAdapter $_ })
    $wiredUp = @($up | Where-Object { -not (Test-WifiAdapter $_) })

    if ($Wifi -and $Wifi.state -eq 'connected') {
        $a = $null
        if ($Wifi.name) { $a = @($up | Where-Object { $_.Name -eq $Wifi.name }) | Select-Object -First 1 }
        if (-not $a -and $wifiUp.Count -gt 0) { $a = $wifiUp[0] }
        if ($a) {
            $sig = $Wifi.signal
            $strength = 'unknown'
            if ($null -ne $sig) {
                if ($sig -ge 80) { $strength = 'excellent' }
                elseif ($sig -ge 60) { $strength = 'good' }
                elseif ($sig -ge 40) { $strength = 'fair' }
                else { $strength = 'weak' }
            }
            return [ordered]@{
                kind     = 'wifi'
                adapter  = [string]$a.Name
                ssid     = [string]$Wifi.ssid
                signal   = $sig
                strength = $strength
                link     = [string]$a.LinkSpeed
                radio    = [string]$Wifi.radio
                channel  = [string]$Wifi.channel
            }
        }
    }

    if ($wiredUp.Count -gt 0) {
        $a = $wiredUp[0]
        return [ordered]@{
            kind     = 'ethernet'
            adapter  = [string]$a.Name
            ssid     = ''
            signal   = $null
            strength = 'wired'
            link     = [string]$a.LinkSpeed
            radio    = ''
            channel  = ''
        }
    }

    if ($up.Count -gt 0) {
        $a = $up[0]
        $kind = if (Test-WifiAdapter $a) { 'wifi' } else { 'ethernet' }
        return [ordered]@{
            kind     = $kind
            adapter  = [string]$a.Name
            ssid     = ''
            signal   = $null
            strength = if ($kind -eq 'wifi') { 'unknown' } else { 'wired' }
            link     = [string]$a.LinkSpeed
            radio    = ''
            channel  = ''
        }
    }

    return [ordered]@{
        kind     = 'offline'
        adapter  = ''
        ssid     = ''
        signal   = $null
        strength = 'offline'
        link     = ''
        radio    = ''
        channel  = ''
    }
}

function Get-Telemetry {
    param([hashtable]$c)

    $t = @{}

    $c.CPU = try { Get-CimInstance Win32_Processor -ErrorAction Stop } catch { $null }
    $c.GPU = try { Get-CimInstance Win32_VideoController -ErrorAction Stop } catch { $null }
    $c.Board = try { Get-CimInstance Win32_BaseBoard -ErrorAction Stop } catch { $null }
    $c.PhysicalMemory = try { Get-CimInstance Win32_PhysicalMemory -ErrorAction Stop } catch { $null }
    $c.DiskDrives = try { Get-CimInstance Win32_DiskDrive -ErrorAction Stop } catch { $null }
    $c.NetAdapters = try { Get-NetAdapter -ErrorAction Stop } catch { $null }
    $c.NetStats = try { Get-NetAdapterStatistics -ErrorAction Stop } catch { $null }
    $c.TcpEstablished = try { Get-NetTCPConnection -State Established -ErrorAction Stop } catch { $null }

    $c.InstalledApps = @()
    try {
        $uninstallKeys = @(
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
            'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
        )
        foreach ($key in $uninstallKeys) {
            $c.InstalledApps += @(Get-ItemProperty -Path $key -ErrorAction SilentlyContinue)
        }
    } catch { }

    $os = $c.OS
    $cs = $c.CS
    $cpus = @($c.CPU)
    $logical = [Environment]::ProcessorCount

    $totalMem = 0.0
    $freeMem = 0.0
    if ($os) {
        $totalMem = [double]$os.TotalVisibleMemorySize * 1KB
        $freeMem = [double]$os.FreePhysicalMemory * 1KB
    }
    $usedMem = [math]::Max(0.0, $totalMem - $freeMem)

    # --- specifications ---
    $deviceName = 'Unknown device'
    if ($cs) {
        $parts = @($cs.Manufacturer, $cs.Model) | Where-Object {
            $_ -and $_ -notmatch '^(System manufacturer|System Product Name|To Be Filled By O\.E\.M\.|Default string)$'
        }
        if ($parts.Count -gt 0) { $deviceName = ($parts -join ' ').Trim() }
    }

    $typeMap = @{ 1 = 'Desktop'; 2 = 'Laptop'; 3 = 'Workstation'; 4 = 'Enterprise server'; 5 = 'SOHO server'; 6 = 'Appliance'; 7 = 'Performance server'; 8 = 'Slate'; 9 = 'Tablet' }
    $deviceType = 'Workstation'
    if ($cs -and $typeMap.ContainsKey([int]$cs.PCSystemType)) { $deviceType = $typeMap[[int]$cs.PCSystemType] }

    $cpuName = 'Unknown CPU'
    $cpuCores = '?'
    $cpuArch = ''
    $archMap = @{ 0 = 'x86'; 1 = 'MIPS'; 5 = 'ARM32'; 9 = 'x64'; 12 = 'ARM64' }
    if ($cpus.Count -gt 0) {
        $cpuNames = @($cpus | Where-Object { $_.Name } | ForEach-Object { $_.Name.Trim() } | Select-Object -Unique)
        if ($cpuNames.Count -gt 0) { $cpuName = $cpuNames -join ' + ' }
        $cores = 0; $threads = 0
        foreach ($cpu in $cpus) {
            $cores += [int]$cpu.NumberOfCores
            $threads += [int]$cpu.NumberOfLogicalProcessors
        }
        if ($cores -gt 0 -and $threads -gt 0) { $cpuCores = "$cores cores / $threads threads" }
        $archCode = 0
        if ([int]::TryParse([string]$cpus[0].Architecture, [ref]$archCode) -and $archMap.ContainsKey($archCode)) {
            $cpuArch = $archMap[$archCode]
        }
    }
    if (-not $cpuArch) {
        $archText = $env:PROCESSOR_ARCHITEW6432
        if (-not $archText) { $archText = $env:PROCESSOR_ARCHITECTURE }
        switch ($archText) {
            'AMD64' { $cpuArch = 'x64' }
            'X86'   { $cpuArch = 'x86' }
            'ARM64' { $cpuArch = 'ARM64' }
            'ARM'   { $cpuArch = 'ARM32' }
            default { $cpuArch = 'Unknown' }
        }
    }

    $gpuText = 'None reported'
    $gpus = @($c.GPU | Where-Object { $_.Name })
    if ($gpus.Count -gt 0) {
        $gpuNames = @($gpus | ForEach-Object { $_.Name.Trim() } | Select-Object -Unique)
        $gpuText = $gpuNames -join ' + '
    }

    $ramModulesText = ''
    $mods = @($c.PhysicalMemory | Where-Object { $_.Capacity })
    if ($mods.Count -gt 0) {
        $firstCap = [math]::Round([double]$mods[0].Capacity / 1GB)
        $speed = 0
        [void][int]::TryParse([string]$mods[0].Speed, [ref]$speed)
        $ramModulesText = "$($mods.Count) x $firstCap GB"
        if ($speed -gt 0) { $ramModulesText += " @ $speed MHz" }
    }

    $driveText = 'None reported'
    $drives = @($c.DiskDrives | Where-Object { $_.Model -and $_.MediaType -notmatch '(?i)removable' })
    if ($drives.Count -gt 0) {
        $driveNames = @($drives | ForEach-Object { "$($_.Model.Trim()) ($(Format-Bytes $_.Size))" })
        $driveText = $driveNames -join ' + '
    }

    $boardText = ''
    if ($c.Board) {
        $boardText = (@($c.Board.Manufacturer, $c.Board.Product) | Where-Object { $_ }) -join ' '
    }
    if (-not $boardText) { $boardText = 'Not reported' }

    $biosText = ''
    if ($c.BIOS) {
        $biosText = [string]$c.BIOS.SMBIOSBIOSVersion
        if ($c.BIOS.ReleaseDate) { $biosText += " ($($c.BIOS.ReleaseDate.ToString('yyyy-MM-dd')))" }
    }
    if (-not $biosText) { $biosText = 'Not reported' }

    $osText = 'Unknown OS'
    $installText = ''
    if ($os) {
        $osText = "$($os.Caption) (build $($os.BuildNumber), $($os.OSArchitecture))"
        if ($os.InstallDate) { $installText = 'Installed ' + $os.InstallDate.ToString('yyyy-MM-dd') }
    }

    $uptimeText = 'Unknown'
    if ($os -and $os.LastBootUpTime) {
        $span = (Get-Date) - $os.LastBootUpTime
        $uptimeText = '{0}d {1}h' -f [int]$span.TotalDays, $span.Hours
    }

    $t.Specs = [ordered]@{
        Device       = $deviceName
        Type         = $deviceType
        CPU          = $cpuName
        Architecture = $cpuArch
        Cores        = $cpuCores
        Memory       = Format-Bytes $totalMem
        MemoryStick  = $ramModulesText
        GPU          = $gpuText
        Storage      = $driveText
        OS           = $osText
        OSInstall    = $installText
        Board        = $boardText
        BIOS         = $biosText
        Uptime       = $uptimeText
    }

    # --- memory and top processes ---
    $memTop = @()
    $memGroups = @(Get-Process -ErrorAction SilentlyContinue | Group-Object ProcessName | ForEach-Object {
        $sum = ($_.Group | Measure-Object WorkingSet64 -Sum).Sum
        if ($sum -gt 0) { [pscustomobject]@{ Name = $_.Name; Bytes = [double]$sum } }
    } | Sort-Object Bytes -Descending | Select-Object -First 8)
    if ($memGroups.Count -gt 0) {
        $largest = [double]$memGroups[0].Bytes
        foreach ($g in $memGroups) {
            $pct = 0
            if ($totalMem -gt 0) { $pct = [int][math]::Round(100.0 * $g.Bytes / $totalMem) }
            $bar = 0
            if ($largest -gt 0) { $bar = [int][math]::Round(100.0 * $g.Bytes / $largest) }
            $memTop += [pscustomobject]@{ Name = $g.Name; Display = (Format-Bytes $g.Bytes); Percent = $pct; BarPercent = $bar }
        }
    }
    $memUsedPct = 0
    if ($totalMem -gt 0) { $memUsedPct = [int][math]::Round(100.0 * $usedMem / $totalMem) }
    $t.Memory = @{
        TotalDisplay = Format-Bytes $totalMem
        UsedDisplay  = Format-Bytes $usedMem
        FreeDisplay  = Format-Bytes $freeMem
        UsedPercent  = $memUsedPct
        Top          = @($memTop)
    }

    # --- CPU: per-process delta over ~1 second, anchored to the OS counter ---
    $cpuTop = @()
    $cpuOverall = 0
    $procSnapshot = @()
    try {
        $p1 = @(Get-Process -ErrorAction SilentlyContinue)
        $first = @{}
        foreach ($p in $p1) {
            if ($p.ProcessName -eq 'Idle') { continue }
            if ($null -eq $p.CPU) { continue }
            try { $first[[int]$p.Id] = [double]$p.CPU } catch { }
        }

        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        Start-Sleep -Milliseconds 900
        $p2 = @(Get-Process -ErrorAction SilentlyContinue)
        $sw.Stop()
        $procSnapshot = $p2
        $elapsed = [math]::Max($sw.Elapsed.TotalSeconds, 0.001)

        $osBusy = -1.0
        try {
            $osPerf = Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -ErrorAction Stop |
                Where-Object { $_.Name -eq '_Total' } | Select-Object -First 1
            if ($osPerf) { $osBusy = [double]$osPerf.PercentProcessorTime }
        } catch { }

        $samples = @()
        foreach ($p in $p2) {
            if ($p.ProcessName -eq 'Idle') { continue }
            $procId = [int]$p.Id
            if ($procId -eq $PID) { continue }
            if ($null -eq $p.CPU) { continue }
            if (-not $first.ContainsKey($procId)) { continue }
            try { $nowCpu = [double]$p.CPU } catch { continue }
            $delta = $nowCpu - $first[$procId]
            if ($delta -le 0) { continue }
            $samples += [pscustomobject]@{
                Name    = $p.ProcessName
                Percent = 100.0 * $delta / ($elapsed * $logical)
            }
        }
        $totalRaw = 0.0
        foreach ($s in $samples) { $totalRaw += $s.Percent }

        $byName = @($samples | Group-Object Name | ForEach-Object {
            [pscustomobject]@{
                Name    = $_.Name
                Percent = [double](($_.Group | Measure-Object Percent -Sum).Sum)
            }
        } | Sort-Object Percent -Descending | Select-Object -First 6)

        $scale = 1.0
        if ($osBusy -ge 0 -and $osBusy -le 100) {
            if ($totalRaw -gt 0) { $scale = $osBusy / $totalRaw }
            $cpuOverall = [int][math]::Round($osBusy)
        } else {
            $cpuOverall = [int][math]::Min(100, [math]::Round($totalRaw))
        }

        $adjusted = @()
        foreach ($row in $byName) {
            $adjusted += [pscustomobject]@{
                Name    = $row.Name
                Percent = [math]::Min(100.0, $row.Percent * $scale)
            }
        }
        $largestCpu = 0.0
        foreach ($row in $adjusted) {
            if ($row.Percent -gt $largestCpu) { $largestCpu = $row.Percent }
        }
        foreach ($row in $adjusted) {
            $bar = 0
            if ($largestCpu -gt 0) { $bar = [int][math]::Round(100.0 * $row.Percent / $largestCpu) }
            $cpuTop += [pscustomobject]@{
                Name       = $row.Name
                Display    = ([math]::Round($row.Percent, 1)).ToString() + '%'
                Percent    = [int][math]::Round($row.Percent)
                BarPercent = $bar
            }
        }
    } catch { }
    $t.Cpu = @{ Percent = $cpuOverall; Top = @($cpuTop); Logical = $logical }

    # --- network ---
    $adapterRows = @()
    $sent = 0.0
    $received = 0.0
    foreach ($a in @($c.NetAdapters)) {
        $stat = @($c.NetStats | Where-Object { $_.Name -eq $a.Name }) | Select-Object -First 1
        $sBytes = 0.0; $rBytes = 0.0
        if ($stat) { $sBytes = [double]$stat.SentBytes; $rBytes = [double]$stat.ReceivedBytes }
        $sent += $sBytes
        $received += $rBytes
        if ($a.Status -eq 'Up') {
            $adapterRows += [pscustomobject]@{
                Name    = [string]$a.Name
                Link    = [string]$a.LinkSpeed
                Sent    = Format-Bytes $sBytes
                Receive = Format-Bytes $rBytes
            }
        }
    }
    $wifiStatus = $null
    $hasWifiUp = @($c.NetAdapters | Where-Object { $_ -and $_.Status -eq 'Up' -and (Test-WifiAdapter $_) }).Count -gt 0
    if ($hasWifiUp) { $wifiStatus = Get-WifiStatus }
    $connection = Get-ConnectionStatus -Adapters @($c.NetAdapters) -Wifi $wifiStatus
    $est = @($c.TcpEstablished)
    $pidNames = @{}
    if ($procSnapshot.Count -eq 0) { $procSnapshot = @(Get-Process -ErrorAction SilentlyContinue) }
    foreach ($p in $procSnapshot) {
        $pidNames[[int]$p.Id] = $p.ProcessName
    }
    $connRows = @()
    foreach ($g in @($est | Group-Object OwningProcess)) {
        $procId = 0
        [void][int]::TryParse([string]$g.Name, [ref]$procId)
        $name = 'System'
        if ($procId -gt 0 -and $pidNames.ContainsKey($procId)) { $name = $pidNames[$procId] }
        $connRows += [pscustomobject]@{ Name = $name; Count = [int]$g.Count }
    }
    $connTop = @()
    $connGroups = @($connRows | Group-Object Name | ForEach-Object {
        [pscustomobject]@{ Name = $_.Name; Count = [int](($_.Group | Measure-Object Count -Sum).Sum) }
    } | Sort-Object Count -Descending | Select-Object -First 8)
    if ($connGroups.Count -gt 0) {
        $largestConn = [int]$connGroups[0].Count
        foreach ($g in $connGroups) {
            $bar = 0
            if ($largestConn -gt 0) { $bar = [int][math]::Round(100.0 * $g.Count / $largestConn) }
            $connTop += [pscustomobject]@{
                Name       = $g.Name
                Count      = $g.Count
                Display    = "$($g.Count) active"
                BarPercent = $bar
            }
        }
    }
    $t.Network = @{
        SentDisplay     = Format-Bytes $sent
        ReceivedDisplay = Format-Bytes $received
        Connections     = $est.Count
        Adapters        = @($adapterRows)
        Top             = @($connTop)
        Status          = $connection
    }

    # --- storage ---
    $volumes = @()
    foreach ($d in @($c.Disks)) {
        if (-not $d -or [double]$d.Size -le 0) { continue }
        $size = [double]$d.Size
        $free = [double]$d.FreeSpace
        $usedPct = [int][math]::Round(100.0 * ($size - $free) / $size)
        $volumes += [pscustomobject]@{
            Name        = [string]$d.DeviceID
            UsedPercent = $usedPct
            Display     = "$(Format-Bytes $free) free of $(Format-Bytes $size)"
        }
    }

    $appRows = @()
    $seenApps = @{}
    foreach ($a in @($c.InstalledApps)) {
        if (-not $a -or -not $a.DisplayName -or $null -eq $a.EstimatedSize) { continue }
        $name = [string]$a.DisplayName
        $key = $name.Trim().ToLowerInvariant()
        if ($seenApps.ContainsKey($key)) { continue }
        $seenApps[$key] = $true
        $sizeBytes = [double]$a.EstimatedSize * 1KB
        if ($sizeBytes -le 0) { continue }
        $appRows += [pscustomobject]@{
            Name      = $name
            Publisher = [string]$a.Publisher
            Bytes     = $sizeBytes
        }
    }
    $appRows = @($appRows | Sort-Object Bytes -Descending | Select-Object -First 10)
    $appTop = @()
    if ($appRows.Count -gt 0) {
        $largestApp = [double]$appRows[0].Bytes
        foreach ($a in $appRows) {
            $bar = 0
            if ($largestApp -gt 0) { $bar = [int][math]::Round(100.0 * $a.Bytes / $largestApp) }
            $appTop += [pscustomobject]@{
                Name       = $a.Name
                Publisher  = $a.Publisher
                Display    = Format-Bytes $a.Bytes
                BarPercent = $bar
            }
        }
    }
    $t.Storage = @{ Volumes = @($volumes); Apps = @($appTop) }

    return $t
}

function Get-LiveSnapshot {
    param([hashtable]$State)

    $now = Get-Date
    if (-not $State.ContainsKey('Tick')) { $State.Tick = 0 }
    if (-not $State.ContainsKey('ProcCpu')) { $State.ProcCpu = @{} }
    if (-not $State.ContainsKey('ProcTime')) { $State.ProcTime = $now }
    $State.Tick++

    $logical = [Environment]::ProcessorCount
    $procs = @(Get-Process -ErrorAction SilentlyContinue)

    # --- memory ---
    $totalMem = 0.0
    $freeMem = 0.0
    try {
        $os = Get-CimInstance Win32_OperatingSystem -Property TotalVisibleMemorySize, FreePhysicalMemory, LastBootUpTime -ErrorAction Stop
        if ($os) {
            $totalMem = [double]$os.TotalVisibleMemorySize * 1KB
            $freeMem = [double]$os.FreePhysicalMemory * 1KB
            if ($os.LastBootUpTime) { $State.BootTime = $os.LastBootUpTime }
        }
    } catch {
        if ($State.ContainsKey('TotalMem')) { $totalMem = [double]$State.TotalMem }
        if ($State.ContainsKey('FreeMem')) { $freeMem = [double]$State.FreeMem }
    }
    $State.TotalMem = $totalMem
    $State.FreeMem = $freeMem
    if (-not $State.ContainsKey('BootTime')) {
        try { $State.BootTime = $now.AddMilliseconds(-[double][Environment]::TickCount64) } catch { }
    }

    $usedMem = [math]::Max(0.0, $totalMem - $freeMem)
    $memPct = 0
    if ($totalMem -gt 0) { $memPct = [int][math]::Round(100.0 * $usedMem / $totalMem) }

    $memTop = @()
    $memGroups = @($procs | Group-Object ProcessName | ForEach-Object {
        $sum = ($_.Group | Measure-Object WorkingSet64 -Sum).Sum
        if ($sum -gt 0) { [pscustomobject]@{ Name = $_.Name; Bytes = [double]$sum } }
    } | Sort-Object Bytes -Descending | Select-Object -First 8)
    if ($memGroups.Count -gt 0) {
        $largestMem = [double]$memGroups[0].Bytes
        foreach ($g in $memGroups) {
            $pct = 0
            if ($totalMem -gt 0) { $pct = [int][math]::Round(100.0 * $g.Bytes / $totalMem) }
            $bar = 0
            if ($largestMem -gt 0) { $bar = [int][math]::Round(100.0 * $g.Bytes / $largestMem) }
            $memTop += [pscustomobject]@{ name = $g.Name; display = (Format-Bytes $g.Bytes); pct = $pct; bar = $bar }
        }
    }

    # --- CPU: deltas against the previous live sample ---
    $currentCpu = @{}
    foreach ($p in $procs) {
        if ($p.ProcessName -eq 'Idle') { continue }
        if ($null -eq $p.CPU) { continue }
        try { $currentCpu[[int]$p.Id] = [double]$p.CPU } catch { }
    }

    $elapsed = ($now - $State.ProcTime).TotalSeconds
    if ($elapsed -lt 0.2) { $elapsed = 0.2 }
    $samples = @()
    foreach ($p in $procs) {
        if ($p.ProcessName -eq 'Idle') { continue }
        $procId = [int]$p.Id
        if ($procId -eq $PID) { continue }
        if ($null -eq $p.CPU) { continue }
        if (-not $State.ProcCpu.ContainsKey($procId)) { continue }
        try { $delta = [double]$p.CPU - [double]$State.ProcCpu[$procId] } catch { continue }
        if ($delta -le 0) { continue }
        $samples += [pscustomobject]@{
            Name    = $p.ProcessName
            Percent = 100.0 * $delta / ($elapsed * $logical)
        }
    }

    $totalRaw = 0.0
    foreach ($s in $samples) { $totalRaw += $s.Percent }
    $cpuPct = [int][math]::Min(100, [math]::Round($totalRaw))

    $cpuTop = @()
    $byName = @($samples | Group-Object Name | ForEach-Object {
        [pscustomobject]@{
            Name    = $_.Name
            Percent = [double](($_.Group | Measure-Object Percent -Sum).Sum)
        }
    } | Sort-Object Percent -Descending | Select-Object -First 6)
    $largestCpu = 0.0
    foreach ($row in $byName) {
        if ($row.Percent -gt $largestCpu) { $largestCpu = $row.Percent }
    }
    foreach ($row in $byName) {
        $bar = 0
        if ($largestCpu -gt 0) { $bar = [int][math]::Round(100.0 * $row.Percent / $largestCpu) }
        $cpuTop += [pscustomobject]@{
            name    = $row.Name
            display = ([math]::Round($row.Percent, 1)).ToString() + '%'
            pct     = [int][math]::Round($row.Percent)
            bar     = $bar
        }
    }

    $State.ProcCpu = $currentCpu
    $State.ProcTime = $now

    # --- network: refresh every other tick ---
    if (-not $State.ContainsKey('LastNet') -or ($State.Tick % 2) -eq 0) {
        try {
            $adapters = @(Get-NetAdapter -ErrorAction SilentlyContinue)
            $stats = @(Get-NetAdapterStatistics -ErrorAction SilentlyContinue)
            $est = @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue)

            $prevBytes = $State.NetBytes
            $prevTime = $State.NetTime
            $netElapsed = 0.0
            if ($prevTime) { $netElapsed = ($now - $prevTime).TotalSeconds }
            $newBytes = @{}
            $adapterRows = @()
            $sentTotal = 0.0
            $recvTotal = 0.0
            $upTotal = 0.0
            $downTotal = 0.0

            foreach ($a in $adapters) {
                $stat = @($stats | Where-Object { $_.Name -eq $a.Name }) | Select-Object -First 1
                $sBytes = 0.0; $rBytes = 0.0
                if ($stat) { $sBytes = [double]$stat.SentBytes; $rBytes = [double]$stat.ReceivedBytes }
                $newBytes[$a.Name] = @{ Sent = $sBytes; Recv = $rBytes }

                $upRate = 0.0
                $downRate = 0.0
                if ($prevBytes -and $prevBytes.ContainsKey($a.Name) -and $netElapsed -gt 0) {
                    $upRate = [math]::Max(0.0, ($sBytes - [double]$prevBytes[$a.Name].Sent) / $netElapsed)
                    $downRate = [math]::Max(0.0, ($rBytes - [double]$prevBytes[$a.Name].Recv) / $netElapsed)
                }

                if ($a.Status -eq 'Up') {
                    $sentTotal += $sBytes
                    $recvTotal += $rBytes
                    $upTotal += $upRate
                    $downTotal += $downRate
                    $adapterRows += [pscustomobject]@{
                        name     = [string]$a.Name
                        link     = [string]$a.LinkSpeed
                        sent     = (Format-Bytes $sBytes)
                        recv     = (Format-Bytes $rBytes)
                        upRate   = ((Format-Bytes $upRate) + '/s')
                        downRate = ((Format-Bytes $downRate) + '/s')
                    }
                }
            }

            $pidNames = @{}
            $wifi = $null
            $hasWifiUp = @($adapters | Where-Object { $_ -and $_.Status -eq 'Up' -and (Test-WifiAdapter $_) }).Count -gt 0
            if ($hasWifiUp) { $wifi = Get-WifiStatus }
            $connection = Get-ConnectionStatus -Adapters $adapters -Wifi $wifi
            foreach ($p in $procs) { $pidNames[[int]$p.Id] = $p.ProcessName }
            $connRows = @()
            foreach ($g in @($est | Group-Object OwningProcess)) {
                $procId = 0
                [void][int]::TryParse([string]$g.Name, [ref]$procId)
                $name = 'System'
                if ($procId -gt 0 -and $pidNames.ContainsKey($procId)) { $name = $pidNames[$procId] }
                $connRows += [pscustomobject]@{ Name = $name; Count = [int]$g.Count }
            }
            $connTop = @()
            $connGroups = @($connRows | Group-Object Name | ForEach-Object {
                [pscustomobject]@{ Name = $_.Name; Count = [int](($_.Group | Measure-Object Count -Sum).Sum) }
            } | Sort-Object Count -Descending | Select-Object -First 8)
            if ($connGroups.Count -gt 0) {
                $largestConn = [int]$connGroups[0].Count
                foreach ($g in $connGroups) {
                    $bar = 0
                    if ($largestConn -gt 0) { $bar = [int][math]::Round(100.0 * $g.Count / $largestConn) }
                    $connTop += [pscustomobject]@{
                        name    = $g.Name
                        display = "$($g.Count) active"
                        count   = $g.Count
                        bar     = $bar
                    }
                }
            }

            $State.NetBytes = $newBytes
            $State.NetTime = $now
            $State.LastNet = @{
                sentDisplay     = (Format-Bytes $sentTotal)
                receivedDisplay = (Format-Bytes $recvTotal)
                connections     = $est.Count
                upRate          = ((Format-Bytes $upTotal) + '/s')
                downRate        = ((Format-Bytes $downTotal) + '/s')
                adapters        = @($adapterRows)
                top             = @($connTop)
                status          = $connection
            }
        } catch { }
    }
    if (-not $State.ContainsKey('LastNet')) {
        $State.LastNet = @{
            sentDisplay = '0 B'; receivedDisplay = '0 B'; connections = 0
            upRate = '0 B/s'; downRate = '0 B/s'; adapters = @(); top = @()
            status = [ordered]@{ kind = 'unknown'; adapter = ''; ssid = ''; signal = $null; strength = 'unknown'; link = ''; radio = ''; channel = '' }
        }
    }

    # --- storage: refresh every five ticks ---
    if (-not $State.ContainsKey('LastVolumes') -or ($State.Tick % 5) -eq 0) {
        $vols = @()
        try {
            foreach ($d in [System.IO.DriveInfo]::GetDrives()) {
                try {
                    if ($d.DriveType -ne [System.IO.DriveType]::Fixed -or -not $d.IsReady) { continue }
                    $size = [double]$d.TotalSize
                    $free = [double]$d.AvailableFreeSpace
                    if ($size -le 0) { continue }
                    $usedPct = [int][math]::Round(100.0 * ($size - $free) / $size)
                    $vols += [pscustomobject]@{
                        name     = $d.Name.TrimEnd('\')
                        usedPct  = $usedPct
                        display  = "$(Format-Bytes $free) free of $(Format-Bytes $size)"
                    }
                } catch { }
            }
        } catch { }
        if ($vols.Count -gt 0 -or -not $State.ContainsKey('LastVolumes')) {
            $State.LastVolumes = @($vols)
        }
    }

    $uptimeText = 'Unknown'
    if ($State.BootTime) {
        $span = $now - $State.BootTime
        if ($span.TotalSeconds -ge 0) { $uptimeText = '{0}d {1}h' -f [int]$span.TotalDays, $span.Hours }
    }

    return [ordered]@{
        seq       = [int]$State.Tick
        ts        = [DateTimeOffset]::Now.ToUnixTimeMilliseconds()
        uptime    = $uptimeText
        processes = [int]$procs.Count
        mem       = [ordered]@{
            usedPct = $memPct
            used    = (Format-Bytes $usedMem)
            total   = (Format-Bytes $totalMem)
            free    = (Format-Bytes $freeMem)
            top     = @($memTop)
        }
        cpu       = [ordered]@{ pct = $cpuPct; logical = $logical; top = @($cpuTop) }
        net       = $State.LastNet
        volumes   = @($State.LastVolumes)
    }
}

function Test-LiveFeedRunning {
    try {
        $mutex = [System.Threading.Mutex]::OpenExisting('Local\SecLiteLiveFeed')
        $mutex.Dispose()
        return $true
    } catch {
        return $false
    }
}

function Start-LiveFeed {
    param([string]$OutDir)

    $feedPath = Join-Path $OutDir 'seclite-live.js'

    $mutex = New-Object System.Threading.Mutex($false, 'Local\SecLiteLiveFeed')
    $owned = $false
    try { $owned = $mutex.WaitOne(0) } catch { $owned = $false }
    if (-not $owned) {
        Write-Host '  A live feed is already running. Close that window before starting another.' -ForegroundColor Yellow
        Write-Host ''
        $mutex.Dispose()
        return
    }

    $utf8 = New-Object System.Text.UTF8Encoding($false)
    $state = @{ Tick = 0; ProcCpu = @{}; ProcTime = (Get-Date) }
    try {
        try { [void](Get-LiveSnapshot -State $state) } catch { }
        Start-Sleep -Milliseconds 700

        Write-Host ''
        Write-Host '  LIVE FEED - device telemetry updates every second.' -ForegroundColor Green
        Write-Host ('   ' + $feedPath) -ForegroundColor DarkYellow
        Write-Host '   The feed keeps running while the report page is closed.'
        Write-Host '   Press Ctrl+C to stop.' -ForegroundColor DarkYellow
        Write-Host ''

        while ($true) {
            try {
                $snap = Get-LiveSnapshot -State $state
                $json = $snap | ConvertTo-Json -Depth 8 -Compress
                $tmp = $feedPath + '.tmp'
                [System.IO.File]::WriteAllText($tmp, 'window.SecLiteLive=' + $json + ';', $utf8)
                Move-Item -LiteralPath $tmp -Destination $feedPath -Force -ErrorAction Stop
            } catch { }
            Start-Sleep -Milliseconds 1000
        }
    } finally {
        if ($owned) { try { $mutex.ReleaseMutex() } catch { } }
        $mutex.Dispose()
    }
}

# ---------------------------------------------------------------------------
# Collection - every slow call happens exactly once here
# ---------------------------------------------------------------------------

function Invoke-ElevatedCheck {
    param([scriptblock]$Script, [int]$TimeoutMs = 30000)
    if ($script:IsAdmin) { return & $Script }
    $tmpOut = [System.IO.Path]::GetTempFileName()
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = "powershell.exe"
    $psi.Arguments = "-NoProfile -ExecutionPolicy Bypass -Command `"& { $($Script.ToString()) } | Out-File -FilePath '$tmpOut' -Encoding UTF8`""
    $psi.Verb = "RunAs"
    $psi.UseShellExecute = $true
    $psi.WindowStyle = "Hidden"
    try {
        $proc = [System.Diagnostics.Process]::Start($psi)
        if (-not $proc.WaitForExit($TimeoutMs)) { $proc.Kill(); return $null }
        if ($proc.ExitCode -eq 0 -and (Test-Path -LiteralPath $tmpOut)) {
            $raw = Get-Content -LiteralPath $tmpOut -Raw -ErrorAction Stop
            if ($raw) { return $raw.Trim() }
        }
    } catch { }
    finally { Remove-Item -LiteralPath $tmpOut -ErrorAction SilentlyContinue }
    return $null
}

function Get-Context {
    $c = @{}
    $c.Admin = $script:IsAdmin

    $c.OS = try { Get-CimInstance Win32_OperatingSystem -ErrorAction Stop } catch { $null }
    $c.CS = try { Get-CimInstance Win32_ComputerSystem -ErrorAction Stop } catch { $null }
    $c.BIOS = try { Get-CimInstance Win32_BIOS -ErrorAction Stop } catch { $null }
    $c.Disks = try { Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction Stop } catch { $null }
    $c.Edition = $null
    try {
        $c.Edition = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop).EditionID
    } catch { }

    $c.Defender = try { Get-MpComputerStatus -ErrorAction Stop } catch { $null }
    $c.MpPref = try { Get-MpPreference -ErrorAction Stop } catch { $null }
    $c.AV = try { Get-CimInstance -Namespace 'root\SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop } catch { $null }

    $c.Firewall = try { Get-NetFirewallProfile -ErrorAction Stop } catch { $null }

    $c.Users = try { Get-LocalUser -ErrorAction Stop } catch { $null }

    $c.Admins = $null
    try {
        $adminGroup = Get-LocalGroup -SID 'S-1-5-32-544' -ErrorAction Stop
        $c.Admins = Get-LocalGroupMember -Group $adminGroup.Name -ErrorAction Stop
    } catch {
        try { $c.Admins = Get-LocalGroupMember -Group 'Administrators' -ErrorAction Stop } catch { $c.Admins = $null }
    }

    $c.PwPolicy = Get-PasswordPolicy

    $c.SmbServer = try { Get-SmbServerConfiguration -ErrorAction Stop } catch { $null }
    if ($null -eq $c.SmbServer) {
        # Registry fallback for hosts where the SmbShare cmdlets are unavailable.
        $req = Get-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'RequireSecuritySignature'
        $enc = Get-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'EncryptData'
        if ($null -ne $req -or $null -ne $enc) {
            $c.SmbServer = [pscustomobject]@{ RequireSecuritySignature = $req; EncryptData = $enc }
        }
    }

    $c.Smb1Driver = try { Get-Service -Name 'mrxsmb10' -ErrorAction Stop } catch { $null }

    $c.LastUpdateSuccess = Get-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\Results\Install' 'LastSuccessTime'

    $c.Listeners = @()
    $c.ListenersOk = $false
    try {
        $all = Get-NetTCPConnection -State Listen -ErrorAction Stop
        $c.Listeners = @($all | Where-Object {
            $_.LocalAddress -ne '127.0.0.1' -and $_.LocalAddress -ne '::1'
        })
        $c.ListenersOk = $true
    } catch { }

    $c.Hotfix = @()
    try { $c.Hotfix = Get-HotFix -ErrorAction Stop | Sort-Object -Property InstalledOn -Descending } catch { }

    $c.Services = @()
    try { $c.Services = Get-CimInstance Win32_Service -ErrorAction Stop } catch { }

    $c.Startup = @()
    try { $c.Startup = Get-CimInstance Win32_StartupCommand -ErrorAction Stop } catch { }

    $c.SecureBoot = Get-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' 'UEFISecureBootEnabled'

    $c.VBS = try {
        Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard -ErrorAction Stop
    } catch { $null }

    $c.Tpm = $null
    $c.TpmQueryFailed = $false
    try {
        $c.Tpm = Get-CimInstance -Namespace 'root\cimv2\security\microsofttpm' -ClassName Win32_Tpm -ErrorAction Stop
    } catch {
        $c.TpmQueryFailed = $true
    }

    $c.BitLocker = $null
    try {
        $c.BitLocker = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
    } catch {
        try {
            $ev = Get-CimInstance -Namespace 'root\cimv2\security\microsoftvolumeencryption' `
                -ClassName Win32_EncryptableVolume -ErrorAction Stop
            $sysVol = $ev | Where-Object { $_.DriveLetter -eq $env:SystemDrive.TrimEnd(':') }
            if ($sysVol) { $c.BitLocker = [pscustomobject]@{ ProtectionStatus = $sysVol.ProtectionStatus } }
        } catch { }
    }

    # Elevated data collection for admin-requiring checks when not admin.
    if (-not $c.Admin -and $script:TryElevate) {
        $raw = Invoke-ElevatedCheck { (Get-MpPreference | Select-Object ExclusionPath, ExclusionProcess, ExclusionExtension) | ConvertTo-Json -Compress }
        if ($raw) { try { $c.ElevatedMpPref = $raw | ConvertFrom-Json } catch { } }
        if (-not $c.BitLocker) {
            $raw = Invoke-ElevatedCheck { (Get-BitLockerVolume -MountPoint $env:SystemDrive | Select-Object ProtectionStatus, VolumeStatus) | ConvertTo-Json -Compress }
            if ($raw) { try { $c.ElevatedBitLocker = $raw | ConvertFrom-Json } catch { } }
        }
    }

    $c.RdpDeny = Get-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
    $c.Smb1 = Get-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'SMB1'
    $c.Smb1Client = Get-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10' 'Start'
    $c.Uac = try { Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction Stop } catch { $null }
    $c.AutoLogon = Get-Reg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'AutoAdminLogon'
    $c.LmCompat = Get-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'LmCompatibilityLevel'
    $c.Llmnr = Get-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast'
    $c.ScriptBlockLog = Get-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging'
    $c.SmartScreen = Get-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' 'SmartScreenEnabled'
    if (-not $c.SmartScreen) {
        $c.SmartScreen = Get-Reg 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' 'SmartScreenEnabled'
    }
    $c.SmartScreenPolicy = Get-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'EnableSmartScreen'

    $c.PendingReboot = Test-PendingReboot

    return $c
}

# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------

function Invoke-Checks {
    param([hashtable]$c)

    $os = $c.OS

    # ---------------- OS & Patching ----------------

    $support = Get-OSSupport -OS $os -Edition $c.Edition
    Add-Finding 'OS-001' 'OS & Patching' 'Operating system still supported' 'Critical' $support.State `
        $support.Evidence $support.Why $support.Fix

    $newestDate = $null
    $newestText = ''
    foreach ($hf in $c.Hotfix) {
        if ($hf.InstalledOn) {
            $newestDate = $hf.InstalledOn
            $newestText = "Newest update: $($hf.HotFixID) installed $($hf.InstalledOn.ToString('yyyy-MM-dd'))"
            break
        }
    }
    if ($null -eq $newestDate -and $c.LastUpdateSuccess) {
        $parsed = [datetime]::MinValue
        if ([datetime]::TryParse([string]$c.LastUpdateSuccess, [ref]$parsed)) {
            $newestDate = $parsed
            $newestText = "Windows Update last succeeded $($parsed.ToString('yyyy-MM-dd'))"
        }
    }

    if ($newestDate) {
        $ageDays = [int]((Get-Date) - $newestDate).TotalDays
        $ev = "$newestText ($ageDays days ago)"
        if ($ageDays -le 45) {
            Add-Finding 'OS-002' 'OS & Patching' 'Security updates current' 'High' 'Pass' $ev 'Patches are landing within a normal monthly cycle.' ''
        } elseif ($ageDays -le 90) {
            Add-Finding 'OS-002' 'OS & Patching' 'Security updates current' 'High' 'Warn' $ev `
                'More than one monthly patch cycle has been missed. Missing updates is the most exploited weakness on Windows.' `
                'Start-Process ms-settings:windowsupdate'
        } else {
            Add-Finding 'OS-002' 'OS & Patching' 'Security updates current' 'High' 'Fail' $ev `
                'No security update in over three months. Most ransomware crews enter through a patched-but-unapplied hole.' `
                'Start-Process ms-settings:windowsupdate'
        }
    } else {
        Add-Finding 'OS-002' 'OS & Patching' 'Security updates current' 'High' 'Unknown' `
            'Could not read installed hotfix history or a Windows Update success timestamp.' 'Patch state cannot be verified.' 'Get-HotFix'
    }

    if ($c.PendingReboot) {
        Add-Finding 'OS-003' 'OS & Patching' 'No update awaiting reboot' 'Low' 'Warn' `
            'A servicing operation is pending a restart (RebootPending / RebootRequired key present).' `
            'Applied patches are not active until the machine reboots, so the protection you think you have is not running yet.' `
            'Restart-Computer -Force'
    } else {
        Add-Finding 'OS-003' 'OS & Patching' 'No update awaiting reboot' 'Low' 'Pass' `
            'No pending reboot flags found.' 'Nothing is waiting on a restart.' ''
    }

    $biosDate = $null
    if ($c.BIOS -and $c.BIOS.ReleaseDate) { $biosDate = $c.BIOS.ReleaseDate }
    if ($biosDate) {
        $years = [math]::Round(((Get-Date) - $biosDate).TotalDays / 365.25, 1)
        $ev = "Firmware $($c.BIOS.SMBIOSBIOSVersion) released $($biosDate.ToString('yyyy-MM-dd')) ($years years ago)"
        if ($years -gt [int]$script:Config.firmwareMaxAgeYears) {
            Add-Finding 'OS-004' 'OS & Patching' 'Firmware recently updated' 'Medium' 'Warn' $ev `
                'Old firmware means unfixed UEFI/bootloader flaws and stale CPU microcode. On hardware this old, the vendor has usually stopped shipping updates entirely.' `
            '# Check the vendor support page for this model. If no BIOS update exists, plan a hardware refresh.'
        } else {
            Add-Finding 'OS-004' 'OS & Patching' 'Firmware recently updated' 'Medium' 'Pass' $ev 'Firmware is within a reasonable age.' ''
        }
    } else {
        Add-Finding 'OS-004' 'OS & Patching' 'Firmware recently updated' 'Medium' 'Unknown' `
            'Firmware release date unavailable.' 'Cannot assess firmware age.' ''
    }

    # ---------------- Accounts & Logon ----------------

    $guest = $null
    $rid500 = $null
    if ($c.Users) {
        $guest = $c.Users | Where-Object { $_.SID.Value -like '*-501' } | Select-Object -First 1
        $rid500 = $c.Users | Where-Object { $_.SID.Value -like '*-500' } | Select-Object -First 1
    }

    if ($guest) {
        if ($guest.Enabled) {
            Add-Finding 'ACC-001' 'Accounts & Logon' 'Guest account disabled' 'High' 'Fail' `
                'Guest account is ENABLED.' `
                'An enabled Guest account is an anonymous foothold: no password, no audit trail, and it is one of the first things an intruder checks.' `
                'net user Guest /active:no'
        } else {
            Add-Finding 'ACC-001' 'Accounts & Logon' 'Guest account disabled' 'High' 'Pass' `
                'Guest account is disabled.' 'No anonymous local logon path.' ''
        }
    } else {
        Add-Finding 'ACC-001' 'Accounts & Logon' 'Guest account disabled' 'High' 'Unknown' `
            'Guest account not found or unreadable.' 'Could not confirm.' ''
    }

    if ($rid500) {
        if ($rid500.Enabled) {
            Add-Finding 'ACC-002' 'Accounts & Logon' 'Built-in Administrator disabled' 'Medium' 'Fail' `
                'Built-in Administrator (RID 500) is ENABLED.' `
                'This account is a known, unrenamable-by-SID target that often bypasses UAC prompts.' `
                'net user Administrator /active:no'
        } else {
            Add-Finding 'ACC-002' 'Accounts & Logon' 'Built-in Administrator disabled' 'Medium' 'Pass' `
                'Built-in Administrator is disabled.' 'No dormant all-powerful account to find.' ''
        }
    }

    if ($c.PwPolicy) {
        $lt = $c.PwPolicy.LockoutThreshold
        if ($null -eq $lt) {
            Add-Finding 'ACC-003' 'Accounts & Logon' 'Account lockout configured' 'High' 'Unknown' `
                'Lockout threshold not readable (non-English policy output?).' 'Cannot confirm brute-force protection.' ''
        } elseif ($lt -eq 0) {
            Add-Finding 'ACC-003' 'Accounts & Logon' 'Account lockout configured' 'High' 'Fail' `
                'Lockout threshold: Never - unlimited password guesses.' `
                'Without lockout, anyone at the keyboard can try passwords until one works, and remote RDP-style guessing is never throttled.' `
                ("net accounts /lockoutthreshold:" + $script:Config.lockoutThreshold)
        } elseif ($lt -le [int]$script:Config.lockoutThreshold) {
            Add-Finding 'ACC-003' 'Accounts & Logon' 'Account lockout configured' 'High' 'Pass' `
                "Lockout threshold: $lt attempts." 'Guessing is throttled.' ''
        } else {
            Add-Finding 'ACC-003' 'Accounts & Logon' 'Account lockout configured' 'High' 'Warn' `
                "Lockout threshold: $lt attempts (high)." `
                'A very high threshold gives an attacker too many attempts.' `
                ("net accounts /lockoutthreshold:" + $script:Config.lockoutThreshold)
        }

        $ml = $c.PwPolicy.MinLength
        if ($null -ne $ml) {
            $minLen = [int]$script:Config.minPasswordLength
            if ($ml -ge $minLen) {
                Add-Finding 'ACC-004' 'Accounts & Logon' 'Minimum password length' 'Medium' 'Pass' `
                    "Minimum password length: $ml characters." 'Reasonable length requirement.' ''
            } elseif ($ml -ge 8) {
                Add-Finding 'ACC-004' 'Accounts & Logon' 'Minimum password length' 'Medium' 'Warn' `
                    "Minimum password length: $ml characters." `
                    'Eight characters falls quickly to modern GPU cracking.' `
                    ("net accounts /minpwlen:" + $minLen)
            } else {
                Add-Finding 'ACC-004' 'Accounts & Logon' 'Minimum password length' 'Medium' 'Fail' `
                    "Minimum password length: $ml characters." `
                    'A policy that permits short or empty passwords is effectively no policy.' `
                    ("net accounts /minpwlen:" + $minLen)
            }
        }
    } else {
        Add-Finding 'ACC-003' 'Accounts & Logon' 'Account lockout configured' 'High' 'Unknown' `
            'Password policy could not be parsed (localized "net accounts" output).' `
            'Run on an English-locale machine, or verify manually with: net accounts' ''
    }

    if ($null -ne $c.AutoLogon -and "$($c.AutoLogon)".Trim() -eq '1') {
        Add-Finding 'ACC-005' 'Accounts & Logon' 'Automatic logon disabled' 'High' 'Fail' `
            'AutoAdminLogon = 1 (credentials are stored in the registry).' `
            'Anyone who powers the machine on gets in, and the stored credential is recoverable offline.' `
            'Remove-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" -Name AutoAdminLogon'
    } else {
        Add-Finding 'ACC-005' 'Accounts & Logon' 'Automatic logon disabled' 'High' 'Pass' `
            'AutoAdminLogon is not enabled.' 'Sign-in requires credentials.' ''
    }

    if ($c.Users) {
        $noPw = @($c.Users | Where-Object {
            $_.Enabled -and -not $_.PasswordRequired -and $_.SID.Value -notlike '*-501'
        })
        if ($noPw.Count -gt 0) {
            Add-Finding 'ACC-006' 'Accounts & Logon' 'No passwordless interactive accounts' 'High' 'Warn' `
                ("Accounts that can sign in without a password: " + (($noPw | ForEach-Object { $_.Name }) -join ', ')) `
                'An account with no password requirement is an open door, and it usually means the console is shared.' `
                '# For each account listed: net user <account-name> *   (prompts for a new password)'
        } else {
            Add-Finding 'ACC-006' 'Accounts & Logon' 'No passwordless interactive accounts' 'High' 'Pass' `
                'Every enabled account requires a password.' 'No blank-password path to the desktop.' ''
        }
    }

    if ($c.Admins) {
        $admCount = @($c.Admins).Count
        if ($admCount -le 2) {
            Add-Finding 'ACC-007' 'Accounts & Logon' 'Local admin group is minimal' 'Low' 'Pass' `
                "Local Administrators group has $admCount member(s)." 'Small blast radius.' ''
        } else {
            Add-Finding 'ACC-007' 'Accounts & Logon' 'Local admin group is minimal' 'Low' 'Warn' `
                ("Local Administrators group has $admCount members: " + (($c.Admins | ForEach-Object { $_.Name }) -join ', ')) `
                'Every local admin is another credential that can own the machine.' `
                'Get-LocalGroupMember -Group Administrators'
        }
    }

    # ---------------- Malware Protection ----------------

    $d = $c.Defender
    if ($d) {
        if ($d.RealTimeProtectionEnabled) {
            Add-Finding 'AV-001' 'Malware Protection' 'Real-time protection enabled' 'Critical' 'Pass' `
                'Real-time protection is ON.' 'Files are scanned as they are touched.' ''
        } else {
            Add-Finding 'AV-001' 'Malware Protection' 'Real-time protection enabled' 'Critical' 'Fail' `
                'Real-time protection is OFF.' `
                'Without it, malware runs unopposed. This is the single most common thing an attacker disables first.' `
                'Set-MpPreference -DisableRealtimeMonitoring $false'
        }

        if ($d.IsTamperProtected) {
            Add-Finding 'AV-002' 'Malware Protection' 'Tamper protection on' 'High' 'Pass' `
                'Tamper protection is ON.' 'Malware cannot switch Defender off via registry or policy.' ''
        } else {
            Add-Finding 'AV-002' 'Malware Protection' 'Tamper protection on' 'High' 'Fail' `
                'Tamper protection is OFF.' `
                'Any process running as admin - including malware - can disable Defender silently.' `
                'Start-Process ms-settings:windowsdefender'
        }

        $sigAge = 999
        if ($d.AntivirusSignatureLastUpdated) {
            $sigAge = [int]((Get-Date) - $d.AntivirusSignatureLastUpdated).TotalDays
        }
        $sigEv = "Signature version $($d.AntivirusSignatureVersion), updated $sigAge day(s) ago"
        if ($sigAge -le 3) {
            Add-Finding 'AV-003' 'Malware Protection' 'Virus signatures current' 'High' 'Pass' $sigEv 'Detection content is fresh.' ''
        } elseif ($sigAge -le 14) {
            Add-Finding 'AV-003' 'Malware Protection' 'Virus signatures current' 'High' 'Warn' $sigEv `
                'Stale signatures miss recent variants.' 'Update-MpSignature'
        } else {
            Add-Finding 'AV-003' 'Malware Protection' 'Virus signatures current' 'High' 'Fail' $sigEv `
                'Signatures this old mean the scanner is effectively blind to current malware.' 'Update-MpSignature -UpdateSource MicrosoftUpdateServer'
        }

        $fullAge = $d.FullScanAge
        if ($null -eq $fullAge -or $fullAge -gt 100000) {
            Add-Finding 'AV-004' 'Malware Protection' 'Full scan performed' 'Medium' 'Warn' `
                'No full scan has ever completed on this machine.' `
                'Real-time protection only sees files as they are opened; dormant malware sits untouched.' `
                'Start-MpScan -ScanType FullScan'
        } elseif ($fullAge -le [int]$script:Config.fullScanMaxAgeDays) {
            Add-Finding 'AV-004' 'Malware Protection' 'Full scan performed' 'Medium' 'Pass' `
                "Last full scan: $fullAge day(s) ago." 'The whole disk gets swept periodically.' ''
        } else {
            Add-Finding 'AV-004' 'Malware Protection' 'Full scan performed' 'Medium' 'Warn' `
                "Last full scan: $fullAge day(s) ago." 'Dormant malware can survive for months between sweeps.' `
                'Start-MpScan -ScanType FullScan'
        }
    } else {
        foreach ($pair in @(@('AV-001', 'Real-time protection enabled', 'Critical'), @('AV-002', 'Tamper protection on', 'High'), @('AV-003', 'Virus signatures current', 'High'))) {
            Add-Finding $pair[0] 'Malware Protection' $pair[1] $pair[2] 'Unknown' `
                'Defender status could not be read.' 'Third-party AV may be managing protection instead.' 'Get-MpComputerStatus'
        }
    }

    $pref = $c.MpPref
    if ($pref) {
        $pua = Get-Val $pref 'PUAProtection' 0
        if ($pua -ge 1) {
            Add-Finding 'AV-005' 'Malware Protection' 'Potentially unwanted app blocking' 'Medium' 'Pass' `
                'PUAProtection is enabled.' 'Adware and bundled junk get blocked.' ''
        } else {
            Add-Finding 'AV-005' 'Malware Protection' 'Potentially unwanted app blocking' 'Medium' 'Fail' `
                'PUAProtection is disabled.' `
                'Unwanted-software installers are the usual delivery vehicle for browser hijacks and miners.' `
                'Set-MpPreference -PUAProtection Enabled'
        }

        $cloud = Get-Val $pref 'CloudBlockLevel' 0
        if ($cloud -ge 2) {
            Add-Finding 'AV-006' 'Malware Protection' 'Cloud protection sensitivity' 'Low' 'Pass' `
                "CloudBlockLevel = $cloud." 'Aggressive cloud heuristics are on.' ''
        } else {
            Add-Finding 'AV-006' 'Malware Protection' 'Cloud protection sensitivity' 'Low' 'Warn' `
                "CloudBlockLevel = $cloud (default)." `
                'Raising it catches new malware hours earlier, at the cost of the occasional false positive.' `
                'Set-MpPreference -CloudBlockLevel High'
        }

        $asr = @()
        $asrIds = Get-Val $pref 'AttackSurfaceReductionRules_Ids' @()
        $asrActions = Get-Val $pref 'AttackSurfaceReductionRules_Actions' @()
        if ($asrIds) {
            for ($i = 0; $i -lt $asrIds.Count; $i++) {
                if ($i -lt $asrActions.Count -and $asrActions[$i] -eq 1) { $asr += $asrIds[$i] }
            }
        }
        if ($asr.Count -ge 5) {
            Add-Finding 'AV-007' 'Malware Protection' 'Attack surface reduction rules' 'Medium' 'Pass' `
                "$($asr.Count) ASR rule(s) enforced in block mode." 'Common malware behaviours are blocked outright.' ''
        } elseif ($asr.Count -gt 0) {
            Add-Finding 'AV-007' 'Malware Protection' 'Attack surface reduction rules' 'Medium' 'Warn' `
                "$($asr.Count) ASR rule(s) enforced (recommended: 5+)." `
                'ASR stops script-based attacks, Office macros and credential theft before they execute.' `
                '# Deploy ASR in audit mode first, then block. See Set-MpPreference -AttackSurfaceReductionRules_Ids'
        } else {
            Add-Finding 'AV-007' 'Malware Protection' 'Attack surface reduction rules' 'Medium' 'Fail' `
                'No ASR rules enforced.' `
                'ASR is the highest-value free control on Windows: it blocks the behaviours ransomware and infostealers need.' `
                '# Deploy ASR in audit mode first, then block. See Set-MpPreference -AttackSurfaceReductionRules_Ids'
        }

        $exclPaths = Get-Val $pref 'ExclusionPath' @()
        $exclProcs = Get-Val $pref 'ExclusionProcess' @()
        $exclExts = Get-Val $pref 'ExclusionExtension' @()
        if (-not $c.Admin) {
            Add-Finding 'AV-008' 'Malware Protection' 'No risky antivirus exclusions' 'Medium' 'Unknown' `
                'Exclusion lists require elevation to read.' `
                'Exclusions are a favourite persistence trick: malware adds its own folder to the exclusion list.' `
                'Get-MpPreference | Select-Object ExclusionPath, ExclusionExtension, ExclusionProcess'
        } else {
            $broad = @()
            foreach ($p in @($exclPaths)) {
                if (-not $p) { continue }
                if ($p -match '^[A-Za-z]:\\?$' -or $p -match '(?i)\\Users\\?$' -or $p -match '(?i)\\Temp\\?$' -or $p -match '(?i)\\Downloads\\?$') {
                    $broad += $p
                }
            }
            $totalExcl = @($exclPaths).Count + @($exclProcs).Count + @($exclExts).Count
            if ($broad.Count -gt 0) {
                Add-Finding 'AV-008' 'Malware Protection' 'No risky antivirus exclusions' 'Medium' 'Fail' `
                    ("Broad exclusions: " + ($broad -join ', ')) `
                    'Excluding a whole drive, user profile or download folder disables scanning exactly where malware lands.' `
                    'Remove-MpPreference -ExclusionPath <path>'
            } elseif ($totalExcl -eq 0) {
                Add-Finding 'AV-008' 'Malware Protection' 'No risky antivirus exclusions' 'Medium' 'Pass' `
                    'No exclusions configured.' 'Nothing is carved out of scanning.' ''
            } else {
                Add-Finding 'AV-008' 'Malware Protection' 'No risky antivirus exclusions' 'Medium' 'Info' `
                    "$totalExcl exclusion(s) configured, none obviously broad." 'Review that each exclusion is still justified.' ''
            }
        }
    }

    $thirdParty = @()
    if ($c.AV) {
        $thirdParty = @($c.AV | Where-Object { $_.displayName -notmatch '(?i)Windows Defender' })
    }
    if (-not $c.AV) {
        Add-Finding 'AV-009' 'Malware Protection' 'Antivirus inventory' 'Low' 'Unknown' `
            'Security Center inventory unavailable (server SKU or WMI error).' `
            'Cannot confirm which antivirus products are registered.' `
            'Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct'
    } elseif ($thirdParty.Count -gt 0) {
        Add-Finding 'AV-009' 'Malware Protection' 'Antivirus inventory' 'Low' 'Info' `
            ("Registered AV products: " + (($thirdParty | ForEach-Object { $_.displayName }) -join ', ')) `
            'Multiple real-time scanners can conflict. Know which one is actually doing the work.' ''
    } else {
        Add-Finding 'AV-009' 'Malware Protection' 'Antivirus inventory' 'Low' 'Info' `
            'Windows Defender is the only registered antivirus product.' `
            'No third-party scanner is fighting it for control.' ''
    }

    # ---------------- Network Exposure ----------------

    if ($c.Firewall) {
        $profiles = @($c.Firewall)
        $enabled = @($profiles | Where-Object { $_.Enabled -eq $true })
        if ($enabled.Count -eq $profiles.Count) {
            Add-Finding 'NET-001' 'Network Exposure' 'Firewall enabled on every profile' 'High' 'Pass' `
                ("Enabled profiles: " + (($profiles | ForEach-Object { $_.Name }) -join ', ')) `
                'Inbound connections are filtered on every network type.' ''
        } elseif ($enabled.Count -gt 0) {
            $off = @($profiles | Where-Object { $_.Enabled -ne $true } | ForEach-Object { $_.Name })
            Add-Finding 'NET-001' 'Network Exposure' 'Firewall enabled on every profile' 'High' 'Fail' `
                ("Disabled profiles: " + ($off -join ', ')) `
                'A disabled profile means no inbound filtering whenever the machine lands on that network type.' `
                'Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True'
        } else {
            Add-Finding 'NET-001' 'Network Exposure' 'Firewall enabled on every profile' 'High' 'Fail' `
                'Host firewall is DISABLED on all profiles.' `
                'Every listening service is reachable by anything on the network.' `
                'Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True'
        }
    } else {
        Add-Finding 'NET-001' 'Network Exposure' 'Firewall enabled on every profile' 'High' 'Unknown' `
            'Firewall state could not be read.' 'Cannot confirm inbound filtering.' 'Get-NetFirewallProfile'
    }

    if ($null -ne $c.RdpDeny) {
        if ([int]$c.RdpDeny -eq 1) {
            Add-Finding 'NET-002' 'Network Exposure' 'Remote Desktop disabled' 'High' 'Pass' `
                'RDP is disabled (fDenyTSConnections = 1).' 'No graphical remote login surface.' ''
        } else {
            Add-Finding 'NET-002' 'Network Exposure' 'Remote Desktop disabled' 'High' 'Fail' `
                'RDP is ENABLED.' `
                'Exposed RDP is the most brute-forced port on the internet and the entry point in most ransomware cases.' `
                'Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" -Name fDenyTSConnections -Value 1'
        }
    } else {
        Add-Finding 'NET-002' 'Network Exposure' 'Remote Desktop disabled' 'High' 'Unknown' `
            'RDP state unreadable.' 'Verify manually: Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server"' ''
    }

    $smb1Server = $null
    if ($null -ne $c.Smb1) { $smb1Server = ([int]$c.Smb1 -eq 1) }
    $smb1Client = $null
    if ($null -ne $c.Smb1Client) { $smb1Client = ([int]$c.Smb1Client -ne 4) }

    $smb1On = $false
    $smb1Bits = @()
    if ($smb1Server -eq $true) { $smb1On = $true; $smb1Bits += 'server SMB1=1' }
    elseif ($smb1Server -eq $false) { $smb1Bits += 'server SMB1=0' }
    if ($smb1Client -eq $true) { $smb1On = $true; $smb1Bits += 'client driver enabled' }
    elseif ($smb1Client -eq $false) { $smb1Bits += 'client driver disabled' }
    if ($c.Smb1Driver) {
        $smb1Bits += "mrxsmb10 service $($c.Smb1Driver.Status)/$($c.Smb1Driver.StartType)"
        if ($c.Smb1Driver.StartType -ne 'Disabled') { $smb1On = $true }
    } else {
        $smb1Bits += 'legacy client driver not installed'
    }

    if ($smb1On) {
        Add-Finding 'NET-003' 'Network Exposure' 'SMBv1 disabled' 'High' 'Fail' `
            ("SMBv1 appears enabled (" + ($smb1Bits -join '; ') + ").") `
            'SMBv1 is the protocol behind WannaCry and EternalBlue. It has no legitimate role on a modern machine.' `
            'Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart'
    } else {
        Add-Finding 'NET-003' 'Network Exposure' 'SMBv1 disabled' 'High' 'Pass' `
            ("SMBv1 is disabled (" + ($smb1Bits -join '; ') + ").") `
            'The EternalBlue class of worm has no protocol to ride in on.' ''
    }

    $sig = if ($c.SmbServer) { Get-Val $c.SmbServer 'RequireSecuritySignature' $null } else { $null }
    if ($null -eq $sig) {
        Add-Finding 'NET-004' 'Network Exposure' 'SMB signing required' 'Medium' 'Unknown' `
            'SMB server signing state could not be read.' 'Cannot confirm NTLM relay protection.' `
            'Get-SmbServerConfiguration | Select-Object RequireSecuritySignature'
    } elseif ($sig) {
        Add-Finding 'NET-004' 'Network Exposure' 'SMB signing required' 'Medium' 'Pass' `
            'RequireSecuritySignature = True.' 'SMB relay attacks are blocked.' ''
    } else {
        Add-Finding 'NET-004' 'Network Exposure' 'SMB signing required' 'Medium' 'Fail' `
            'RequireSecuritySignature = False.' `
            'Without signing, an attacker on the LAN can relay your authentication to another server (NTLM relay).' `
            'Set-SmbServerConfiguration -RequireSecuritySignature $true -Force'
    }

    $enc = if ($c.SmbServer) { Get-Val $c.SmbServer 'EncryptData' $null } else { $null }
    if ($null -eq $enc) {
        Add-Finding 'NET-005' 'Network Exposure' 'SMB encryption on' 'Medium' 'Unknown' `
            'SMB server encryption state could not be read.' 'Cannot confirm whether share traffic is encrypted.' `
            'Get-SmbServerConfiguration | Select-Object EncryptData'
    } elseif ($enc) {
        Add-Finding 'NET-005' 'Network Exposure' 'SMB encryption on' 'Medium' 'Pass' `
            'EncryptData = True.' 'File-share traffic is encrypted in transit.' ''
    } else {
        Add-Finding 'NET-005' 'Network Exposure' 'SMB encryption on' 'Medium' 'Warn' `
            'EncryptData = False.' `
            'Share contents cross the network in the clear. On a trusted home LAN this is tolerable; on office Wi-Fi it is not.' `
            'Set-SmbServerConfiguration -EncryptData $true -Force'
    }

    # SMB (445/139) is deliberately excluded: it is normal on Windows and is
    # graded by NET-003/004/005 instead.
    $riskyPorts = @{
        21 = 'FTP'; 23 = 'Telnet'; 1433 = 'MSSQL'; 3306 = 'MySQL'
        3389 = 'RDP'; 5432 = 'PostgreSQL'; 5900 = 'VNC'; 5985 = 'WinRM'; 5986 = 'WinRM-TLS'
        6379 = 'Redis'; 27017 = 'MongoDB'
    }
    $exposed = @()
    foreach ($l in @($c.Listeners)) {
        $port = [int]$l.LocalPort
        if ($riskyPorts.ContainsKey($port)) {
            $exposed += ("$($riskyPorts[$port])/$port on $($l.LocalAddress)")
        }
    }
    $exposed = @($exposed | Select-Object -Unique)
    if (-not $c.ListenersOk) {
        Add-Finding 'NET-006' 'Network Exposure' 'No high-risk ports listening' 'Medium' 'Unknown' `
            'Listener table unavailable (Get-NetTCPConnection failed).' 'Cannot assess network-facing services.' `
            'Get-NetTCPConnection -State Listen'
    } elseif ($exposed.Count -eq 0) {
        Add-Finding 'NET-006' 'Network Exposure' 'No high-risk ports listening' 'Medium' 'Pass' `
            'No database, remote-access or legacy service ports are listening on an external interface.' `
            'Network-facing attack surface is small.' ''
    } else {
        $sev = 'Medium'
        if ($exposed -match 'Telnet|FTP|VNC|Redis|MongoDB') { $sev = 'High' }
        Add-Finding 'NET-006' 'Network Exposure' 'No high-risk ports listening' $sev 'Warn' `
            ("Listening: " + ($exposed -join '; ')) `
            'Each of these is reachable from the network. Databases and remote-control tools should bind to localhost or sit behind the firewall.' `
            '# Identify the owner: Get-NetTCPConnection -State Listen | Where-Object LocalPort -in 3389,445,1433'
    }

    $dlna = @($c.Listeners | Where-Object { $_.LocalPort -in @(2869, 10243, 554) })
    if (-not $c.ListenersOk) {
        Add-Finding 'NET-007' 'Network Exposure' 'Media sharing disabled' 'Low' 'Unknown' `
            'Listener table unavailable (Get-NetTCPConnection failed).' 'Cannot confirm whether media sharing is listening.' `
            'Get-NetTCPConnection -State Listen'
    } elseif ($dlna.Count -gt 0) {
        Add-Finding 'NET-007' 'Network Exposure' 'Media sharing disabled' 'Low' 'Warn' `
            ("DLNA/media streaming ports are listening (554/2869/10243).") `
            'Media sharing is an unauthenticated service that has had repeated remote-code-execution flaws. Almost nobody needs it.' `
            'Stop-Service WMPNetworkSvc; Set-Service WMPNetworkSvc -StartupType Disabled'
    } else {
        Add-Finding 'NET-007' 'Network Exposure' 'Media sharing disabled' 'Low' 'Pass' `
            'No DLNA/media streaming ports listening.' 'One less unauthenticated service.' ''
    }

    if ($null -ne $c.Llmnr -and [int]$c.Llmnr -eq 0) {
        Add-Finding 'NET-008' 'Network Exposure' 'LLMNR disabled' 'Low' 'Pass' `
            'EnableMulticast = 0.' 'Name resolution cannot be poisoned over the LAN.' ''
    } else {
        Add-Finding 'NET-008' 'Network Exposure' 'LLMNR disabled' 'Low' 'Warn' `
            'LLMNR is enabled (Windows default).' `
            'LLMNR broadcasts name queries that anyone on the LAN can answer, harvesting your NTLM hash (Responder attacks).' `
            'New-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" -Name EnableMulticast -Value 0 -PropertyType DWord -Force'
    }

    # ---------------- System Hardening ----------------

    if ($c.Uac) {
        $lua = Get-Val $c.Uac 'EnableLUA' 1
        $desk = Get-Val $c.Uac 'PromptOnSecureDesktop' 1
        if ([int]$lua -eq 1 -and [int]$desk -eq 1) {
            Add-Finding 'HRD-001' 'System Hardening' 'UAC enabled with secure desktop' 'High' 'Pass' `
                "EnableLUA = $lua, PromptOnSecureDesktop = $desk." 'Elevation requires consent on a protected desktop.' ''
        } elseif ([int]$lua -eq 1) {
            Add-Finding 'HRD-001' 'System Hardening' 'UAC enabled with secure desktop' 'High' 'Warn' `
                "EnableLUA = $lua, PromptOnSecureDesktop = $desk." `
                'Without the secure desktop, malware can draw a fake consent prompt or auto-click the real one.' `
                'Set-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name PromptOnSecureDesktop -Value 1'
        } else {
            Add-Finding 'HRD-001' 'System Hardening' 'UAC enabled with secure desktop' 'High' 'Fail' `
                'UAC is DISABLED (EnableLUA = 0).' `
                'Every process runs with full admin rights - the standard precondition for ransomware to encrypt everything.' `
                'Set-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name EnableLUA -Value 1'
        }
    }

    $sbState = $c.SecureBoot
    $firmware = Get-Val $c.BIOS 'BIOSVersion'
    if ($null -ne $sbState) {
        if ([int]$sbState -eq 1) {
            Add-Finding 'HRD-002' 'System Hardening' 'Secure Boot enabled' 'Medium' 'Pass' `
                'UEFISecureBootEnabled = 1.' 'Boot-time code is signature-checked.' ''
        } else {
            Add-Finding 'HRD-002' 'System Hardening' 'Secure Boot enabled' 'Medium' 'Fail' `
                ("UEFISecureBootEnabled = 0" + $(if ($firmware) { " (firmware $firmware)" } else { '' })) `
            'With Secure Boot off, a bootkit can load before Windows and persist through any reinstall.' `
                '# Enable in UEFI setup (may require disabling CSM/Legacy boot first).'
        }
    } else {
        Add-Finding 'HRD-002' 'System Hardening' 'Secure Boot enabled' 'Medium' 'Unknown' `
            'Secure Boot state unavailable - the machine may be booting in legacy BIOS mode.' `
            'Legacy BIOS boot has no chain of trust at all.' ''
    }

    if ($c.VBS) {
        $vbsStatus = Get-Val $c.VBS 'VirtualizationBasedSecurityStatus' 0
        $services = @(Get-Val $c.VBS 'SecurityServicesRunning' @())
        if ($vbsStatus -eq 2) {
            $svcNames = @()
            if ($services -contains 1) { $svcNames += 'Credential Guard' }
            if ($services -contains 2) { $svcNames += 'HVCI' }
            $svcText = if ($svcNames.Count -gt 0) { $svcNames -join ' + ' } else { 'VBS only, no security services running' }
            if ($svcNames.Count -gt 0) {
                Add-Finding 'HRD-003' 'System Hardening' 'Virtualization-based security running' 'Medium' 'Pass' `
                    "VBS running: $svcText." 'Kernel-level protections are active.' ''
            } else {
                Add-Finding 'HRD-003' 'System Hardening' 'Virtualization-based security running' 'Medium' 'Warn' `
                    'VBS is enabled but no services (HVCI / Credential Guard) are running.' `
                    'HVCI blocks vulnerable drivers used to kill antivirus from kernel mode.' `
                    '# Enable Memory Integrity: Windows Security > Device security > Core isolation'
            }
        } else {
            Add-Finding 'HRD-003' 'System Hardening' 'Virtualization-based security running' 'Medium' 'Fail' `
                "VirtualizationBasedSecurityStatus = $vbsStatus (not running)." `
                'Without HVCI, a signed-but-vulnerable driver can disable protections from kernel mode - a routine step in modern ransomware.' `
                '# Requires CPU virtualization support plus Memory Integrity on: Windows Security > Device security > Core isolation'
        }
    } else {
        Add-Finding 'HRD-003' 'System Hardening' 'Virtualization-based security running' 'Medium' 'Unknown' `
            'Device Guard state unreadable.' 'Check Windows Security > Device security.' ''
    }

    if ($c.BitLocker) {
        $prot = Get-Val $c.BitLocker 'ProtectionStatus' 'Unknown'
        $volStatus = Get-Val $c.BitLocker 'VolumeStatus' 'Unknown'
        if ("$prot" -eq 'On' -or "$prot" -eq '1') {
            Add-Finding 'HRD-004' 'System Hardening' 'System drive encrypted' 'High' 'Pass' `
                "BitLocker protection: On ($volStatus)." 'Disk contents are unreadable if the machine is removed.' ''
        } else {
            Add-Finding 'HRD-004' 'System Hardening' 'System drive encrypted' 'High' 'Fail' `
                "BitLocker protection: $prot." `
                'Anyone who takes the disk reads every file offline - no password needed, no audit trail. This is the classic stolen-laptop incident.' `
                'Enable-BitLocker -MountPoint C: -EncryptionMethod XtsAes256 -UsedSpaceOnly -RecoveryPasswordProtector'
        }
    } else {
        Add-Finding 'HRD-004' 'System Hardening' 'System drive encrypted' 'High' 'Unknown' `
            'Encryption state could not be read (requires elevation, and a TPM or startup key).' `
            'Unencrypted disks are readable by anyone who removes the drive.' `
            'manage-bde -status'
    }

    if ($c.TpmQueryFailed) {
        Add-Finding 'HRD-005' 'System Hardening' 'TPM available' 'Low' 'Unknown' `
            'TPM could not be queried (insufficient privileges).' `
            'Run elevated to determine TPM availability.' ''
    } elseif ($c.Tpm) {
        $tpmVer = Get-Val $c.Tpm 'SpecVersion' 'unknown'
        Add-Finding 'HRD-005' 'System Hardening' 'TPM available' 'Low' 'Pass' `
            "TPM present, spec $tpmVer." 'Hardware root of trust for encryption and Secure Boot.' ''
    } else {
        Add-Finding 'HRD-005' 'System Hardening' 'TPM available' 'Low' 'Warn' `
            'No TPM detected.' `
            'Without a TPM you lose BitLocker with pre-boot authentication, Credential Guard, and Windows 11 eligibility.' `
            '# Hardware limitation. Use a USB startup key for BitLocker, or plan a hardware refresh.'
    }

    if ($null -ne $c.LmCompat) {
        $lm = [int]$c.LmCompat
        if ($lm -ge 5) {
            Add-Finding 'HRD-006' 'System Hardening' 'NTLMv1 refused' 'Medium' 'Pass' `
                "LmCompatibilityLevel = $lm (send NTLMv2 only, refuse LM and NTLM)." `
                'NTLMv1 hashes crack in seconds with commodity hardware.' ''
        } elseif ($lm -ge 3) {
            Add-Finding 'HRD-006' 'System Hardening' 'NTLMv1 refused' 'Medium' 'Warn' `
                "LmCompatibilityLevel = $lm." `
                'NTLMv1 responses are still accepted; those hashes crack almost instantly.' `
                'New-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name LmCompatibilityLevel -Value 5 -PropertyType DWord -Force'
        } else {
            Add-Finding 'HRD-006' 'System Hardening' 'NTLMv1 refused' 'Medium' 'Fail' `
                "LmCompatibilityLevel = $lm (LM/NTLMv1 in use)." `
                'Weak authentication protocols are enabled on the network stack.' `
                'New-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name LmCompatibilityLevel -Value 5 -PropertyType DWord -Force'
        }
    } else {
        Add-Finding 'HRD-006' 'System Hardening' 'NTLMv1 refused' 'Medium' 'Warn' `
            'LmCompatibilityLevel is unset (Windows default: NTLMv2 responses, NTLMv1 still accepted).' `
            'The default still permits NTLMv1 on the wire.' `
            'New-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name LmCompatibilityLevel -Value 5 -PropertyType DWord -Force'
    }

    $unquoted = @()
    foreach ($svc in @($c.Services)) {
        $p = Get-Val $svc 'PathName'
        if (-not $p) { continue }
        if ($p -match '^\s*"') { continue }
        if ($p -match '^(?<exe>[A-Za-z]:\\[^"]*?\.exe)(\s|$)') {
            if ($matches['exe'] -match '\s') {
                $unquoted += "$($svc.Name) -> $($matches['exe'])"
            }
        }
    }
    if ($unquoted.Count -gt 0) {
        Add-Finding 'HRD-007' 'System Hardening' 'No unquoted service paths' 'Medium' 'Warn' `
            ("$($unquoted.Count) service(s) with unquoted paths containing spaces, e.g. " + $unquoted[0]) `
            'Windows tries path fragments in order, so a file placed in an earlier folder can run as SYSTEM at boot.' `
            '# Quote the ImagePath for each affected service (HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services).'
    } else {
        Add-Finding 'HRD-007' 'System Hardening' 'No unquoted service paths' 'Medium' 'Pass' `
            'No unquoted service paths with spaces found.' 'Path-hijack escalation route is closed.' ''
    }

    if ($null -ne $c.ScriptBlockLog -and [int]$c.ScriptBlockLog -eq 1) {
        Add-Finding 'HRD-008' 'System Hardening' 'PowerShell logging enabled' 'Low' 'Pass' `
            'Script Block Logging = 1.' 'Malicious PowerShell leaves a trace.' ''
    } else {
        Add-Finding 'HRD-008' 'System Hardening' 'PowerShell logging enabled' 'Low' 'Warn' `
            'Script Block Logging is not enabled.' `
            'PowerShell is the most abused living-off-the-land tool; without logging, an attack leaves nothing to investigate.' `
            'New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Force | Out-Null; New-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Name EnableScriptBlockLogging -Value 1 -PropertyType DWord -Force'
    }

    $ssValue = $null
    if ($c.SmartScreen) { $ssValue = "$($c.SmartScreen)" }
    if ($c.SmartScreenPolicy) { $ssValue = "$($c.SmartScreenPolicy)" }

    if ($ssValue -and $ssValue -match '(?i)^(off|0)$') {
        Add-Finding 'HRD-009' 'System Hardening' 'SmartScreen enabled' 'Low' 'Fail' `
            "SmartScreen is explicitly turned off ($ssValue)." `
            'The reputation check on downloaded executables is disabled, which is the cheapest protection against a mistake click.' `
            'Set-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer" -Name SmartScreenEnabled -Value "Warn"'
    } elseif ($ssValue -and $ssValue -match '(?i)RequireAdmin|Warn|1') {
        Add-Finding 'HRD-009' 'System Hardening' 'SmartScreen enabled' 'Low' 'Pass' `
            "SmartScreen is configured ($ssValue)." 'Downloads are reputation-checked.' ''
    } elseif (-not $ssValue) {
        Add-Finding 'HRD-009' 'System Hardening' 'SmartScreen enabled' 'Low' 'Pass' `
            'Not explicitly configured, so the Windows default (Warn) applies.' `
            'Absent a policy saying otherwise, the reputation check is active.' ''
    } else {
        Add-Finding 'HRD-009' 'System Hardening' 'SmartScreen enabled' 'Low' 'Unknown' `
            "Unrecognised SmartScreen value: $ssValue" 'Check Windows Security > App & browser control.' ''
    }

    $startupCount = @($c.Startup).Count
    if ($startupCount -le [int]$script:Config.startupItemLimit) {
        Add-Finding 'HRD-010' 'System Hardening' 'Startup items restrained' 'Low' 'Pass' `
            "$startupCount startup item(s)." 'A short startup list is easy to review.' ''
    } else {
        Add-Finding 'HRD-010' 'System Hardening' 'Startup items restrained' 'Low' 'Warn' `
            ("$startupCount startup items: " + ((@($c.Startup) | ForEach-Object { $_.Name }) -join ', ')) `
            'Startup entries are the most common persistence location. Each one should be recognisable.' `
            'Get-CimInstance Win32_StartupCommand | Format-Table Name, Command'
    }

    # ---------------- Capacity ----------------

    $sysDisk = $null
    if ($c.Disks) {
        $sysDisk = $c.Disks | Where-Object { $_.DeviceID -eq $env:SystemDrive } | Select-Object -First 1
    }
    if ($sysDisk -and $sysDisk.Size -gt 0) {
        $pct = [math]::Round(100 * $sysDisk.FreeSpace / $sysDisk.Size, 1)
        $ev = "System drive: $(Format-Gb $sysDisk.FreeSpace) free of $(Format-Gb $sysDisk.Size) ($pct% free)"
        if ($pct -ge [int]$script:Config.minFreeDiskPercent) {
            Add-Finding 'CAP-001' 'Capacity' 'System drive has free space' 'High' 'Pass' $ev 'Updates and the page file have room to work.' ''
        } elseif ($pct -ge 10) {
            Add-Finding 'CAP-001' 'Capacity' 'System drive has free space' 'High' 'Warn' $ev `
                ("Below " + $script:Config.minFreeDiskPercent + "% free, Windows Update starts failing silently and fragmentation degrades the drive.") `
                'cleanmgr /sageset:1; cleanmgr /sagerun:1'
        } else {
            Add-Finding 'CAP-001' 'Capacity' 'System drive has free space' 'High' 'Fail' $ev `
                'Under 10% free. Patching cannot complete, the page file fragments, and NTFS corruption risk rises. This is also why the machine is slow.' `
                'cleanmgr /sageset:1; cleanmgr /sagerun:1'
        }
    }

    if ($c.OS -and $c.OS.TotalVisibleMemorySize -gt 0) {
        $mpct = [math]::Round(100 * $c.OS.FreePhysicalMemory / $c.OS.TotalVisibleMemorySize, 1)
        $ev = "Available memory: $(Format-Gb ($c.OS.FreePhysicalMemory * 1KB)) of $(Format-Gb ($c.OS.TotalVisibleMemorySize * 1KB)) ($mpct% free)"
        if ($mpct -ge [int]$script:Config.minFreeMemoryPercent) {
            Add-Finding 'CAP-002' 'Capacity' 'Memory headroom' 'Low' 'Pass' $ev 'Comfortable headroom.' ''
        } elseif ($mpct -ge 8) {
            Add-Finding 'CAP-002' 'Capacity' 'Memory headroom' 'Low' 'Warn' $ev `
                'Low free memory makes full scans thrash the disk and slows every other control.' `
                '# Close background apps, or add RAM.'
        } else {
            Add-Finding 'CAP-002' 'Capacity' 'Memory headroom' 'Low' 'Fail' $ev `
                'Memory is effectively exhausted. The machine is paging constantly, which is both the slowness and why full scans are impractical.' `
                '# Close background apps, or add RAM.'
        }
    }

    return $script:Findings
}

# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------

function Get-Score {
    param([object[]]$Findings)
    $earned = 0.0
    $possible = 0.0
    foreach ($f in $Findings) {
        $w = [double]$script:SevWeight[$f.Severity]
        switch ($f.Status) {
            'Pass' { $earned += $w; $possible += $w }
            'Warn' { $earned += ($w * 0.5); $possible += $w }
            'Fail' { $possible += $w }
        }
    }
    if ($possible -le 0) { return 0 }
    return [int][math]::Round(100.0 * $earned / $possible)
}

# ---------------------------------------------------------------------------
# Redaction (scrubs PII from report text when -Redact is set)
# ---------------------------------------------------------------------------

function Redact-String {
    param([string]$Text, [string]$Ssid = '')
    if ([string]::IsNullOrEmpty($Text)) { return $Text }
    $r = $Text
    if ($env:COMPUTERNAME) { $r = $r -replace [regex]::Escape($env:COMPUTERNAME), '[redacted]' }
    # Redact username only as a path segment (preceded by \ or /) to avoid
    # mangling product names like "User Account Control" or the generic "C:\Users".
    if ($env:USERNAME) { $r = $r -replace ('([\\/])' + [regex]::Escape($env:USERNAME) + '\b'), '$1[redacted]' }
    # Redact IPv4 addresses but not four-part version numbers (preceded by v/version/build).
    $r = $r -replace '(?<!v)(?<!version )(?<!build )\b(?:\d{1,3}\.){3}\d{1,3}\b', '[redacted]'
    # Redact IPv6 addresses (full and compressed forms).
    $r = $r -replace '\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b', '[redacted]'
    $r = $r -replace '\b(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}\b', '[redacted]'
    $r = $r -replace '(?:[0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}', '[redacted]'
    if ($env:USERPROFILE) { $r = $r -replace [regex]::Escape($env:USERPROFILE), '[redacted]' }
    $documents = [Environment]::GetFolderPath('MyDocuments')
    if ($documents) { $r = $r -replace [regex]::Escape($documents), '[redacted]' }
    if ($Ssid) { $r = $r -replace [regex]::Escape($Ssid), '[redacted]' }
    return $r
}

# ---------------------------------------------------------------------------
# Baseline diff
# ---------------------------------------------------------------------------

function Compare-Baseline {
    param(
        [string]$BaselinePath,
        [object[]]$CurrentFindings,
        [int]$CurrentScore
    )

    if (-not (Test-Path -LiteralPath $BaselinePath)) {
        Write-Warning "Baseline file not found: $BaselinePath"
        return $null
    }

    $baselineRaw = try { Get-Content -LiteralPath $BaselinePath -Raw | ConvertFrom-Json -ErrorAction Stop } catch { $null }
    if (-not $baselineRaw -or -not $baselineRaw.findings) {
        Write-Warning "Baseline file is not a valid SecLite JSON report: $BaselinePath"
        return $null
    }

    $baseFindings = @{}
    foreach ($f in $baselineRaw.findings) {
        $baseFindings[$f.Id] = $f.Status
    }

    $diff = @{
        Improved        = @()
        Regressed       = @()
        UnchangedFail   = @()
        UnchangedPass   = @()
        NewUnknown      = @()
        ResolvedUnknown = @()
        ScoreDelta      = $CurrentScore - [int]$baselineRaw.score
        BaselineScore   = [int]$baselineRaw.score
    }

    foreach ($f in $CurrentFindings) {
        $id = $f.Id
        $cur = $f.Status
        if ($baseFindings.Contains($id)) {
            $prev = $baseFindings[$id]
            if ($prev -in @('Fail', 'Warn') -and $cur -eq 'Pass') {
                $diff.Improved += $f
            } elseif ($prev -eq 'Pass' -and $cur -in @('Fail', 'Warn')) {
                $diff.Regressed += $f
            } elseif ($prev -in @('Fail', 'Warn') -and $cur -in @('Fail', 'Warn')) {
                $diff.UnchangedFail += $f
            } elseif ($prev -eq 'Pass' -and $cur -eq 'Pass') {
                $diff.UnchangedPass += $f
            } elseif ($prev -eq 'Unknown' -and $cur -ne 'Unknown') {
                $diff.ResolvedUnknown += $f
            } elseif ($prev -ne 'Unknown' -and $cur -eq 'Unknown') {
                $diff.NewUnknown += $f
            }
        } else {
            if ($cur -eq 'Unknown') { $diff.NewUnknown += $f }
        }
    }

    return $diff
}

# ---------------------------------------------------------------------------
# Find the most recent prior report matching host + privilege level
# ---------------------------------------------------------------------------
function Find-BaselineReport {
    param(
        [string]$OutDir,
        [string]$CurrentHost,
        [string]$CurrentContext
    )

    if (-not (Test-Path -LiteralPath $OutDir)) { return $null }

    $match = $null
    Get-ChildItem -LiteralPath $OutDir -Filter 'seclite-*.json' -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | ForEach-Object {
            if ($match) { return }
            $meta = $null
            try { $meta = (Get-Content -LiteralPath $_.FullName -Raw | ConvertFrom-Json -ErrorAction Stop).meta } catch { }
            if ($meta -and $meta.Hostname -eq $CurrentHost -and $meta.Context -like "*$CurrentContext*") {
                $match = $_
            }
        }
    return $match
}

# ---------------------------------------------------------------------------
# Console output
# ---------------------------------------------------------------------------

function Write-ConsoleReport {
    param(
        [object[]]$Findings,
        [int]$Score,
        [hashtable]$Meta,
        [int]$Coverage = 100,
        [switch]$Quiet,
        [hashtable]$BaselineDiff
    )

    $counts = @{ Pass = 0; Warn = 0; Fail = 0; Info = 0; Unknown = 0 }
    foreach ($f in $Findings) { $counts[$f.Status]++ }

    $verdict = Get-ScoreVerdict -Score $Score

    $color = 'Red'
    if ($Score -ge 75) { $color = 'Green' }
    elseif ($Score -ge 55) { $color = 'Yellow' }
    elseif ($Score -ge 35) { $color = 'DarkYellow' }

    $actionable = @($Findings | Where-Object { $_.Status -in @('Fail', 'Warn') } |
        Sort-Object -Property @{ Expression = { $script:SevWeight[$_.Severity] }; Descending = $true }, @{ Expression = { $_.Id } })

    if ($Quiet) {
        Write-Host ("SecLite {0}/100 ({1}) | {2} fail, {3} warn, {4} unknown | coverage {5}%" -f `
            $Score, $verdict[0], $counts.Fail, $counts.Warn, $counts.Unknown, $Coverage) -ForegroundColor $color
        foreach ($f in $actionable) {
            $sevColor = 'Gray'
            switch ($f.Severity) {
                'Critical' { $sevColor = 'Red' }
                'High' { $sevColor = 'DarkYellow' }
                'Medium' { $sevColor = 'Yellow' }
                'Low' { $sevColor = 'Cyan' }
            }
            Write-Host ("[{0}] {1} {2} {3}" -f $f.Severity.ToUpper(), $f.Id, $f.Status.ToUpper(), $f.Title) -ForegroundColor $sevColor
        }
        return
    }

    $line = '=' * 74
    Write-Host ''
    Write-Host $line -ForegroundColor DarkYellow
    Write-Host '  SecLite  |  Windows Baseline Audit  |  by CoryTech' -ForegroundColor Yellow
    Write-Host $line -ForegroundColor DarkYellow
    Write-Host ("  Host      : " + $Meta.Hostname) -ForegroundColor Gray
    Write-Host ("  OS        : " + $Meta.OSCaption + " (build " + $Meta.Build + ")") -ForegroundColor Gray
    Write-Host ("  Scanned   : " + $Meta.ScanTime + " in " + $Meta.Duration + "s") -ForegroundColor Gray
    Write-Host ("  Context   : " + $Meta.Context) -ForegroundColor Gray
    Write-Host ''

    Write-Host ("  SCORE     : " + $Score + "/100   (" + $verdict[0] + ")") -ForegroundColor $color
    Write-Host ''
    Write-Host ("  Pass " + $counts.Pass + "   Warn " + $counts.Warn + "   Fail " + $counts.Fail + "   Unknown " + $counts.Unknown + "   Total " + $Findings.Count) -ForegroundColor Gray
    Write-Host ("  Coverage  : " + $Coverage + "% of controls measured (" + $counts.Unknown + " Unknown)") -ForegroundColor Gray
    Write-Host ''

    if ($BaselineDiff) {
        Write-Host ('  ' + ('-' * 72)) -ForegroundColor DarkGray
        $delta = [math]::Round($BaselineDiff.ScoreDelta, 1)
        Write-Host ("  BASELINE DIFF (vs $($BaselineDiff.BaselineScore)/100 -> $Score/100, delta $delta)") -ForegroundColor Yellow
        if ($BaselineDiff.Improved.Count -gt 0) {
            $ids = ($BaselineDiff.Improved | ForEach-Object { $_.Id }) -join ', '
            Write-Host ("  IMPROVED: $ids") -ForegroundColor Green
        }
        if ($BaselineDiff.Regressed.Count -gt 0) {
            $ids = ($BaselineDiff.Regressed | ForEach-Object { $_.Id }) -join ', '
            Write-Host ("  REGRESSED: $ids") -ForegroundColor Red
        }
        if ($BaselineDiff.UnchangedFail.Count -gt 0) {
            $ids = ($BaselineDiff.UnchangedFail | ForEach-Object { $_.Id }) -join ', '
            Write-Host ("  STILL FAILING/WARN: $ids") -ForegroundColor DarkYellow
        }
        if ($BaselineDiff.NewUnknown.Count -gt 0) {
            $ids = ($BaselineDiff.NewUnknown | ForEach-Object { $_.Id }) -join ', '
            Write-Host ("  NEW UNKNOWN: $ids") -ForegroundColor Cyan
        }
        if ($BaselineDiff.ResolvedUnknown.Count -gt 0) {
            $ids = ($BaselineDiff.ResolvedUnknown | ForEach-Object { $_.Id }) -join ', '
            Write-Host ("  RESOLVED UNKNOWN: $ids") -ForegroundColor Green
        }
        if ($BaselineDiff.Improved.Count -eq 0 -and $BaselineDiff.Regressed.Count -eq 0 -and $BaselineDiff.NewUnknown.Count -eq 0 -and $BaselineDiff.ResolvedUnknown.Count -eq 0) {
            Write-Host '  No status changes since baseline.' -ForegroundColor Gray
        }
        Write-Host ''
    }

    if ($actionable.Count -eq 0) {
        Write-Host '  Nothing to fix. Clean sheet.' -ForegroundColor Green
    } else {
        Write-Host '  ACTION LIST' -ForegroundColor White
        Write-Host ('  ' + ('-' * 72)) -ForegroundColor DarkGray
        foreach ($f in $actionable) {
            $sevColor = 'Gray'
            switch ($f.Severity) {
                'Critical' { $sevColor = 'Red' }
                'High' { $sevColor = 'DarkYellow' }
                'Medium' { $sevColor = 'Yellow' }
                'Low' { $sevColor = 'Cyan' }
            }
            $tag = $f.Severity.ToUpper().PadRight(8)
            $st = $f.Status.ToUpper().PadRight(5)
            Write-Host ("  [" + $tag + "] " + $st + " " + $f.Id.PadRight(8) + " " + $f.Title) -ForegroundColor $sevColor
        }
    }
    Write-Host ''
}

# ---------------------------------------------------------------------------
# Remediation script
# ---------------------------------------------------------------------------

function New-RemediationScript {
    param([object[]]$Findings, [hashtable]$Meta, [string]$Path)

    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('<#')
    [void]$sb.AppendLine('    SecLite remediation plan')
    [void]$sb.AppendLine('    Created by : CoryTech')
    [void]$sb.AppendLine('    Copyright  : (c) 2026 CoryTech. All rights reserved.')
    [void]$sb.AppendLine('    Generated  : ' + $Meta.ScanTime)
    [void]$sb.AppendLine('    Host       : ' + $Meta.Hostname)
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('    Apply as Administrator: powershell -ExecutionPolicy Bypass -File ' + (Split-Path -Leaf $Path) + ' -Apply')
    [void]$sb.AppendLine('    Dry run (default)    :  prints what it would do')
    [void]$sb.AppendLine('    Apply                :  -Apply')
    [void]$sb.AppendLine('    Log to file          :  -LogPath C:\path\remediation.log')
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('    Read the whole file before using -Apply. Nothing here is destructive,')
    [void]$sb.AppendLine('    but policies change behaviour and a reboot is required afterwards.')
    [void]$sb.AppendLine('#>')
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('[CmdletBinding()]')
    [void]$sb.AppendLine('param([switch]$Apply, [string]$LogPath)')
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('$ErrorActionPreference = "Continue"')
    [void]$sb.AppendLine('$DryRun = -not $Apply')
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('if (-not $DryRun -and -not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {')
    [void]$sb.AppendLine('    Write-Host "Applying changes needs an elevated PowerShell session. Dry-run preview does not." -ForegroundColor Red')
    [void]$sb.AppendLine('    exit 1')
    [void]$sb.AppendLine('}')
    [void]$sb.AppendLine('if ($LogPath) { Start-Transcript -Path $LogPath -Append | Out-Null }')
    [void]$sb.AppendLine('if ($DryRun) { Write-Host "DRY RUN - nothing will change. Re-run with -Apply to execute." -ForegroundColor Yellow }')
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('function Step {')
    [void]$sb.AppendLine('    param([string]$Id, [string]$Severity, [string]$Title, [scriptblock]$Action)')
    [void]$sb.AppendLine('    Write-Host ""')
    [void]$sb.AppendLine('    Write-Host ("[" + $Severity + "] " + $Id + " - " + $Title) -ForegroundColor Cyan')
    [void]$sb.AppendLine('    Write-Host ("    " + $Action.ToString().Trim()) -ForegroundColor DarkGray')
    [void]$sb.AppendLine('    if (-not $DryRun) {')
    [void]$sb.AppendLine('        try { & $Action; Write-Host "    done" -ForegroundColor Green }')
    [void]$sb.AppendLine('        catch { Write-Host ("    failed: " + $_.Exception.Message) -ForegroundColor Red }')
    [void]$sb.AppendLine('    }')
    [void]$sb.AppendLine('}')
    [void]$sb.AppendLine('')

    $order = @{ Critical = 0; High = 1; Medium = 2; Low = 3 }
    $seen = @{}
    $todo = @()
    foreach ($f in @($Findings | Where-Object {
        $_.Status -in @('Fail', 'Warn') -and $_.Fix -and $_.Fix.Trim().Length -gt 0
    } | Sort-Object -Property @{ Expression = { $order[$_.Severity] } })) {
        if ($f.Fix.TrimStart().StartsWith('#')) { continue }
        $key = $f.Fix.Trim()
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        $todo += $f
    }

    if ($todo.Count -eq 0) {
        [void]$sb.AppendLine('Write-Host "No automatable remediation steps." -ForegroundColor Green')
    }

    foreach ($f in $todo) {
        $safeTitle = $f.Title -replace "'", "''"
        [void]$sb.AppendLine('Step -Id ''' + $f.Id + ''' -Severity ''' + $f.Severity + ''' -Title ''' + $safeTitle + ''' -Action {')
        foreach ($fixLine in ($f.Fix -split "`r?`n")) {
            [void]$sb.AppendLine('    ' + $fixLine)
        }
        [void]$sb.AppendLine('}')
    }

    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('Write-Host ""')
    [void]$sb.AppendLine('Write-Host "Finished. A reboot is required for policy and boot-level changes." -ForegroundColor Yellow')
    [void]$sb.AppendLine('Write-Host "Re-run SecLite.ps1 afterwards to confirm the score moved." -ForegroundColor Yellow')
    [void]$sb.AppendLine('if ($LogPath) { Stop-Transcript | Out-Null }')

    $parent = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
    [System.IO.File]::WriteAllText($Path, $sb.ToString(), (New-Object System.Text.UTF8Encoding($false)))
}

# ---------------------------------------------------------------------------
# Check catalogue (--ListChecks)
# ---------------------------------------------------------------------------

function Show-CheckCatalogue {
    Write-Host ''
    Write-Host '  SecLite control catalogue' -ForegroundColor Cyan
    Write-Host ('  ' + ('-' * 70)) -ForegroundColor DarkGray
    foreach ($e in $script:Catalogue) {
        $c = 'Gray'
        switch ($e.Severity) {
            'Critical' { $c = 'Red' }
            'High' { $c = 'DarkYellow' }
            'Medium' { $c = 'Yellow' }
            'Low' { $c = 'Cyan' }
        }
        Write-Host ("  " + $e.Id.PadRight(9) + $e.Severity.PadRight(10) + $e.Category.PadRight(21) + $e.Title) -ForegroundColor $c
    }
    Write-Host ''
    Write-Host ("  " + $script:Catalogue.Count + " controls.") -ForegroundColor Gray
    Write-Host ''
}

# ---------------------------------------------------------------------------
# Scheduled-scan alerts (visible without a console: Event Log + toast)
# ---------------------------------------------------------------------------

function Write-SecLiteEventLog {
    param([string]$Message, [int]$EventId = 2001, [string]$EntryType = 'Information')
    try {
        if (-not [System.Diagnostics.EventLog]::SourceExists('SecLite')) {
            [System.Diagnostics.EventLog]::CreateEventSource('SecLite', 'Application')
        }
        $log = New-Object System.Diagnostics.EventLog
        $log.Source = 'SecLite'
        $log.WriteEntry($Message, [System.Diagnostics.EventLogEntryType]$EntryType, $EventId)
    } catch { }
}

function Show-SecLiteToast {
    param([string]$Title, [string]$Body)
    try {
        $template = [Windows.UI.Notifications.ToastTemplateType]::ToastText02
        $toastXml = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent($template)
        $textElements = $toastXml.GetElementsByTagName('text')
        $textElements.Item(0).AppendChild($toastXml.CreateTextNode($Title)) | Out-Null
        $textElements.Item(1).AppendChild($toastXml.CreateTextNode($Body)) | Out-Null
        $toast = New-Object Windows.UI.Notifications.ToastNotification($toastXml)
        $notifier = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('SecLite')
        $notifier.Show($toast)
    } catch { }
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

# Do not run Main when dot-sourced (e.g. by Pester tests).
$self = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot 'SecLite.ps1')).Path
if ($PSCommandPath -and (Resolve-Path -LiteralPath $PSCommandPath).Path -ne $self) { return }

if ($ListChecks) { Show-CheckCatalogue; return }

if (-not $ConfigPath) {
    $defaultConfig = Join-Path $PSScriptRoot 'seclite.config.json'
    if (Test-Path -LiteralPath $defaultConfig) { $ConfigPath = $defaultConfig }
}
$script:Config = Import-SecLiteConfig -Path $ConfigPath

# Guided first run: only when no config exists and not quiet/scheduled
$cfgPath = if ($ConfigPath) { $ConfigPath } else { Join-Path $PSScriptRoot 'seclite.config.json' }
if (-not (Test-Path -LiteralPath $cfgPath) -and -not $Quiet -and [Environment]::UserInteractive) {
    try {
        Write-Host ''
        Write-Host '  First run: no config file found.' -ForegroundColor Cyan
        Write-Host '  SecLite is read-only by default. Press Enter to skip, or type "y" to create a default config.' -ForegroundColor Cyan
        $ans = Read-Host '  Create default config? [y/N]'
        if ($ans -eq 'y' -or $ans -eq 'Y') {
            @{ acceptedFindings = @(); minimumScore = -1 } | ConvertTo-Json | Set-Content -LiteralPath $cfgPath
            Write-Host ('  Created ' + $cfgPath)
            $sched = Read-Host '  Create a daily scheduled scan task? [y/N]'
            if ($sched -eq 'y' -or $sched -eq 'Y') {
                & (Join-Path $PSScriptRoot 'Schedule-Scan.ps1')
            }
        }
    } catch { }
}

$stopwatch = [System.Diagnostics.Stopwatch]::StartNew()

if (-not $Quiet) {
    Write-Host ''
    Write-Host ("  SecLite v$script:Version - collecting local security configuration...") -ForegroundColor DarkYellow
}

$ctx = Get-Context
[void](Invoke-Checks -c $ctx)
Complete-Findings -Config $script:Config

# Redact PII from all finding text fields when -Redact is set
if ($Redact) {
    foreach ($f in $script:Findings) {
        $f.Evidence  = Redact-String -Text $f.Evidence
        $f.Why       = Redact-String -Text $f.Why
        $f.Fix       = Redact-String -Text $f.Fix
        $f.Actual    = Redact-String -Text $f.Actual
        $f.Expected  = Redact-String -Text $f.Expected
        $f.FixSteps  = Redact-String -Text $f.FixSteps
        $f.Undo      = Redact-String -Text $f.Undo
    }
}

$telemetry = $null
if (-not $NoHtml) {
    try { $telemetry = Get-Telemetry -c $ctx } catch { $telemetry = $null }
    if ($Redact -and $telemetry) {
        if ($telemetry.netStatus -and $telemetry.netStatus.ssid) { $telemetry.netStatus.ssid = '[redacted]' }
    }
}

$stopwatch.Stop()
$duration = [math]::Round($stopwatch.Elapsed.TotalSeconds, 1)

$score = Get-Score -Findings $script:Findings

$baselineDiff = $null
# Resolve OutDir early for auto-baseline
if (-not $OutDir) {
    if ($env:SECLITE_REPORTS) { $OutDir = $env:SECLITE_REPORTS }
    elseif (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'installed.json')) {
        $documents = [Environment]::GetFolderPath('MyDocuments')
        if (-not $documents) { $documents = Join-Path $env:USERPROFILE 'Documents' }
        $OutDir = Join-Path $documents 'SecLite Reports'
    } else { $OutDir = Join-Path $PSScriptRoot 'reports' }
}
# Auto-baseline for scheduled/quiet runs: compare against most recent prior report with same host and privilege level
if (-not $Baseline -and $Quiet) {
    if (Test-Path -LiteralPath $OutDir) {
        $currentHost = if ($Redact) { '[redacted]' } else { $env:COMPUTERNAME }
        $currentContext = if ($script:IsAdmin) { 'elevated' } else { 'standard user' }
        $priorReport = Find-BaselineReport -OutDir $OutDir -CurrentHost $currentHost -CurrentContext $currentContext
        if ($priorReport) { $Baseline = $priorReport.FullName }
    }
}
if ($Baseline) {
    $baselineDiff = Compare-Baseline -BaselinePath $Baseline -CurrentFindings $script:Findings -CurrentScore $score
    if ($baselineDiff -and $baselineDiff.Regressed) {
        Write-Host ''
        Write-Host '  ALERTS' -ForegroundColor Red
        $msg = ($baselineDiff.Regressed | ForEach-Object { $_.Id }) -join ', '
        foreach ($r in $baselineDiff.Regressed) {
            Write-Host ('    ! ' + $r.Id + ' regressed') -ForegroundColor Red
        }
        # Write regression alerts to log file in reports folder
        $alertLogPath = Join-Path $OutDir 'seclite-alerts.log'
        if (-not $OutDir) { $OutDir = Join-Path $PSScriptRoot 'reports' }
        if (-not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
        $alertLogPath = Join-Path $OutDir 'seclite-alerts.log'
        $alertEntry = "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') REGRESSION: $msg"
        try { Add-Content -LiteralPath $alertLogPath -Value $alertEntry -ErrorAction Stop } catch { }
        # Event Log for scheduled (no-console) runs
        $eventLogError = $null
        try {
            if (-not [System.Diagnostics.EventLog]::SourceExists('SecLite')) {
                [System.Diagnostics.EventLog]::CreateEventSource('SecLite', 'Application')
            }
            $log = New-Object System.Diagnostics.EventLog
            $log.Source = 'SecLite'
            $log.WriteEntry("SecLite regression alert: $msg", [System.Diagnostics.EventLogEntryType]::Warning, 1001)
        } catch {
            $eventLogError = $_.Exception.Message
            try { Add-Content -LiteralPath $alertLogPath -Value "  EventLog error: $eventLogError" -ErrorAction Stop } catch { }
        }
        # Toast notification (visible without console)
        $toastError = $null
        try {
            Show-SecLiteToast -Title 'SecLite regression alert' -Body "Regressed: $msg"
        } catch {
            $toastError = $_.Exception.Message
            try { Add-Content -LiteralPath $alertLogPath -Value "  Toast error: $toastError" -ErrorAction Stop } catch { }
        }
    }
}

$unknownCount = @($script:Findings | Where-Object { $_.Status -eq 'Unknown' }).Count
$coverage = 100
if ($script:Findings.Count -gt 0) {
    $coverage = [int][math]::Round(100.0 * ($script:Findings.Count - $unknownCount) / $script:Findings.Count)
}

$hostname = 'unknown'
if ($env:COMPUTERNAME) { $hostname = if ($Redact) { '[redacted]' } else { $env:COMPUTERNAME } }
$osCaption = 'Unknown OS'
$build = '?'
if ($ctx.OS) {
    $osCaption = $ctx.OS.Caption
    $build = $ctx.OS.BuildNumber
}

$contextText = 'standard user (some checks will be Unknown)'
if ($script:IsAdmin) { $contextText = 'elevated' }

    $meta = @{
        Version   = $script:Version
        ScanId    = $script:ScanId
        Hostname  = $hostname
        User      = if ($Redact) { '[redacted]' } else { $env:USERNAME }
        OSCaption = $osCaption
    Build     = $build
    ScanTime  = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    Duration  = $duration
    Context   = $contextText
    Coverage  = $coverage
    Accepted  = @($script:Config.acceptedFindings)
    Profile   = $Profile
}

Write-ConsoleReport -Findings $script:Findings -Score $score -Meta $meta -Coverage $coverage -Quiet:$Quiet -BaselineDiff $baselineDiff

# ---------------- write artefacts ----------------

if (-not $OutDir) {
    if ($env:SECLITE_REPORTS) {
        $OutDir = $env:SECLITE_REPORTS
    } elseif (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'installed.json')) {
        $documents = [Environment]::GetFolderPath('MyDocuments')
        if (-not $documents) { $documents = Join-Path $env:USERPROFILE 'Documents' }
        $OutDir = Join-Path $documents 'SecLite Reports'
    } else {
        $OutDir = Join-Path $PSScriptRoot 'reports'
    }
}
if (-not (Test-Path -LiteralPath $OutDir)) {
    New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
}
$stamp = Get-Date -Format 'yyyyMMdd-HHmm'
$baseName = "seclite-$hostname-$stamp"

$written = @()

if (-not $NoHtml) {
    $iconDataUri = ''
    $iconPath = Join-Path $PSScriptRoot 'assets\seclite-icon.png'
    if (Test-Path -LiteralPath $iconPath) {
        try {
            $iconBytes = [System.IO.File]::ReadAllBytes($iconPath)
            $iconDataUri = 'data:image/png;base64,' + [Convert]::ToBase64String($iconBytes)
        } catch {
            $iconDataUri = ''
        }
    }
    $reportPath = Join-Path $OutDir "$baseName.html"
    # gather score history from prior reports
    $history = @()
    $priorJsons = Get-ChildItem -Path $OutDir -Filter 'seclite-*.json' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime | Select-Object -Last 10
    foreach ($pj in $priorJsons) {
        try {
            $d = Get-Content $pj.FullName -Raw | ConvertFrom-Json
            if ($d.score -ne $null) {
                $history += [pscustomobject]@{ Date = $d.meta.ScanTime; Score = [int]$d.score }
            }
        } catch { }
    }
    $html = New-SecLiteReport -Findings $script:Findings -Meta $meta -Score $score -Telemetry $telemetry -IconDataUri $iconDataUri -History $history
    [System.IO.File]::WriteAllText($reportPath, $html, (New-Object System.Text.UTF8Encoding($false)))
    $written += $reportPath

    # The page always has a feed file to read, so it never logs a 404. Leaving a
    # running feed untouched means its current sample is picked up immediately.
    $livePath = Join-Path $OutDir 'seclite-live.js'
    if (-not (Test-LiveFeedRunning) -or -not (Test-Path -LiteralPath $livePath)) {
        $utf8 = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($livePath, 'window.SecLiteLive=null;', $utf8)
    }
}

if (-not $NoJson) {
    $jsonPath = Join-Path $OutDir "$baseName.json"
    $payload = [pscustomobject]@{
        tool          = 'SecLite'
        creator       = 'CoryTech'
        copyright     = '(c) 2026 CoryTech. All rights reserved.'
        version       = $script:Version
        schemaVersion = $script:SchemaVersion
        scanId        = $script:ScanId
        meta          = $meta
        score         = $score
        coverage      = $coverage
        findings      = $script:Findings
    }
    $json = $payload | ConvertTo-Json -Depth 6
    [System.IO.File]::WriteAllText($jsonPath, $json, (New-Object System.Text.UTF8Encoding($false)))
    $written += $jsonPath
}

if ($Csv) {
    $csvPath = Join-Path $OutDir "$baseName.csv"
    $script:Findings | Select-Object Id, Category, Title, Severity, Status, Evidence, Why, Fix |
        Export-Csv -NoTypeInformation -LiteralPath $csvPath -Encoding UTF8
    $written += $csvPath
}

if (-not $NoRemediation) {
    $remPath = Join-Path $OutDir "$baseName-remediation.ps1"
    New-RemediationScript -Findings $script:Findings -Meta $meta -Path $remPath
    $written += $remPath
}

if ($written.Count -gt 0 -and -not $Quiet) {
    Write-Host '  WROTE' -ForegroundColor White
    foreach ($w in $written) {
        Write-Host ('   ' + $w) -ForegroundColor DarkYellow
    }
    Write-Host ''
}

if ($Open -and -not $NoHtml -and $written.Count -gt 0) {
    Start-Process $written[0]
}

if ($Live) {
    if ($NoHtml) {
        if (-not $Quiet) {
            Write-Host '  -Live needs the HTML report. Run it without -NoHtml.' -ForegroundColor Yellow
            Write-Host ''
        }
    } else {
        Start-LiveFeed -OutDir $OutDir
    }
}

# Scheduled-scan alerts: Event Log + toast (non-blocking, visible without console)
$counts = @{ Pass = 0; Warn = 0; Fail = 0; Info = 0; Unknown = 0 }
foreach ($f in $script:Findings) { $counts[$f.Status]++ }
$alertMsg = "SecLite scan complete: score $score/100, pass $($counts.Pass), warn $($counts.Warn), fail $($counts.Fail), unknown $($counts.Unknown)"
Write-SecLiteEventLog -Message $alertMsg -EventId 2001
$toastBody = "Score $score/100 · $($counts.Fail) fail, $($counts.Warn) warn, $($counts.Unknown) unknown"
Show-SecLiteToast -Title 'SecLite scan complete' -Body $toastBody

if ($MinimumScore -ge 0 -and $score -lt $MinimumScore) {
    if (-not $Quiet) {
        Write-Host ("  Score $score is below -MinimumScore $MinimumScore.") -ForegroundColor Yellow
        Write-Host ''
    }
    exit 2
}
exit 0

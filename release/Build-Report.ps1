#Requires -Version 5.1
<#
.SYNOPSIS
    Renders docs\project-report.html to PDF and publishes it with the site.

.DESCRIPTION
    Prints the report with headless Edge (or Chrome), writes the versioned PDF
    into docs, and copies it to site\downloads\SecLite-Project-Report.pdf.
    If publish\ already holds the same version, that copy is refreshed too, so
    the upload set never carries a stale report.

    Build-Site.ps1 and Build-Release.ps1 call this automatically, so every site
    build republishes the current report.

.EXAMPLE
    .\release\Build-Report.ps1
#>
[CmdletBinding()]
param(
    [string]$Version,
    [string]$SiteRoot,
    [switch]$SkipPublishCopy
)

$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path $PSScriptRoot -Parent
$docsRoot = Join-Path $projectRoot 'docs'
$reportHtml = Join-Path $docsRoot 'project-report.html'
if (-not $SiteRoot) { $SiteRoot = Join-Path $projectRoot 'site' }
$SiteRoot = [System.IO.Path]::GetFullPath($SiteRoot)

if (-not $Version) {
    $engineText = Get-Content -LiteralPath (Join-Path $projectRoot 'SecLite.ps1') -Raw
    $match = [regex]::Match($engineText, '(?m)^\$script:Version\s*=\s*''([^'']+)''')
    if (-not $match.Success) { throw 'Could not read $script:Version from SecLite.ps1.' }
    $Version = $match.Groups[1].Value
}

if (-not (Test-Path -LiteralPath $reportHtml)) {
    throw "Report source is missing: $reportHtml"
}

$browser = $null
foreach ($candidate in @(
    "$env:ProgramFiles(x86)\Microsoft\Edge\Application\msedge.exe",
    "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe",
    "$env:LOCALAPPDATA\Microsoft\Edge\Application\msedge.exe",
    "$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
    "$env:ProgramFiles(x86)\Google\Chrome\Application\chrome.exe"
)) {
    if ($candidate -and (Test-Path -LiteralPath $candidate)) { $browser = $candidate; break }
}
if (-not $browser) { throw 'Edge or Chrome is required to render the PDF report.' }

$pdfPath = Join-Path $docsRoot "SecLite-Project-Report-$Version.pdf"
$stableName = 'SecLite-Project-Report.pdf'
$stablePath = Join-Path (Join-Path $SiteRoot 'downloads') $stableName

New-Item -ItemType Directory -Path (Join-Path $SiteRoot 'downloads') -Force | Out-Null

$uri = 'file:///' + (($reportHtml -replace '\\', '/') -replace ' ', '%20')
$started = Get-Date

$arguments = @(
    '--headless=new'
    '--disable-gpu'
    '--no-pdf-header-footer'
    "--print-to-pdf=`"$pdfPath`""
    $uri
)
Start-Process -FilePath $browser -ArgumentList $arguments -Wait -NoNewWindow | Out-Null

$deadline = (Get-Date).AddSeconds(45)
while (-not (Test-Path -LiteralPath $pdfPath) -or (Get-Item -LiteralPath $pdfPath).LastWriteTime -lt $started) {
    if ((Get-Date) -gt $deadline) { throw "Timed out waiting for the PDF render: $pdfPath" }
    Start-Sleep -Milliseconds 400
}

$pdfSize = (Get-Item -LiteralPath $pdfPath).Length
if ($pdfSize -lt 200KB) { throw "Rendered PDF looks wrong ($pdfSize bytes): $pdfPath" }

Copy-Item -LiteralPath $pdfPath -Destination $stablePath -Force
Write-Host ('  Report  : {0} ({1:N0} KB)' -f $stablePath, ($pdfSize / 1KB))

if (-not $SkipPublishCopy) {
    $publishRoot = Join-Path $projectRoot 'publish'
    $publishVersion = Join-Path $publishRoot 'version.json'
    if (Test-Path -LiteralPath $publishVersion) {
        $current = $null
        try { $current = (Get-Content -LiteralPath $publishVersion -Raw | ConvertFrom-Json).version } catch { }
        if ($current -eq $Version) {
            $publishDownloads = Join-Path $publishRoot 'downloads'
            New-Item -ItemType Directory -Path $publishDownloads -Force | Out-Null
            Copy-Item -LiteralPath $stablePath -Destination (Join-Path $publishDownloads $stableName) -Force
            Write-Host ('  Publish : report refreshed for {0}' -f $Version)
        }
    }
}

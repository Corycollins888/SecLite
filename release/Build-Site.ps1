#Requires -Version 5.1
<#
.SYNOPSIS
    Regenerates the static download site from an existing release build.

.DESCRIPTION
    Reads the version and artifacts already produced in dist, recomputes their
    hashes, and rewrites site/index.html, version.json, checksums, license, and
    host headers. It does not rebuild or modify the setup EXE or portable ZIP.

.EXAMPLE
    .\release\Build-Site.ps1
#>
[CmdletBinding()]
param(
    [string]$Version,
    [string]$OutputRoot
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$projectRoot = Split-Path $PSScriptRoot -Parent
if (-not $OutputRoot) { $OutputRoot = Join-Path $projectRoot 'dist' }
$OutputRoot = [System.IO.Path]::GetFullPath($OutputRoot)
$siteRoot = Join-Path $projectRoot 'site'
$utf8 = New-Object System.Text.UTF8Encoding($false)
$ascii = [System.Text.Encoding]::ASCII

function Get-Sha256 {
    param([string]$Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Format-Size {
    param([long]$Bytes)
    if ($Bytes -ge 1MB) { return ('{0:N1} MB' -f ($Bytes / 1MB)) }
    return ('{0:N0} KB' -f ($Bytes / 1KB))
}

if (-not $Version) {
    $engineText = Get-Content -LiteralPath (Join-Path $projectRoot 'SecLite.ps1') -Raw
    $match = [regex]::Match($engineText, '(?m)^\$script:Version\s*=\s*''([^'']+)''')
    if (-not $match.Success) { throw 'Could not read $script:Version from SecLite.ps1.' }
    $Version = $match.Groups[1].Value
}

$packageName = "SecLite-$Version"
$packageRoot = Join-Path $OutputRoot $packageName
$zipPath = Join-Path $OutputRoot "$packageName-portable.zip"
$setupName = "SecLite-Setup-$Version.exe"
$setupPath = Join-Path $OutputRoot $setupName
$zipName = "$packageName-x64-portable.zip"

$architectures = @(
    [ordered]@{ id = 'x64'; name = 'Intel or AMD 64-bit'; summary = 'The standard build for most desktops and laptops.'; tier = 'supported'; installer = $true }
    [ordered]@{ id = 'x86'; name = '32-bit Windows'; summary = 'For older PCs running 32-bit Windows 10.'; tier = 'supported'; installer = $true }
    [ordered]@{ id = 'ARM64'; name = 'Windows on ARM64'; summary = 'Snapdragon X, Surface Pro X, and other ARM64 PCs.'; tier = 'supported'; installer = $true }
    [ordered]@{ id = 'ARM32'; name = 'Windows RT / 32-bit ARM'; summary = 'Portable only. Best effort on Windows RT and legacy 32-bit ARM Windows.'; tier = 'best-effort'; installer = $false }
)

foreach ($path in @($packageRoot, $zipPath, $setupPath)) {
    if (-not (Test-Path -LiteralPath $path)) {
        throw "Release artifact is missing: $path. Run Build-Release.ps1 first or pass -OutputRoot."
    }
}

$archFiles = @()
foreach ($arch in $architectures) {
    $name = "SecLite-$Version-$($arch.id)-portable.zip"
    $path = Join-Path $OutputRoot $name
    if (-not (Test-Path -LiteralPath $path)) {
        throw "Architecture build is missing: $path. Run Build-Release.ps1 first or pass -OutputRoot."
    }
    $archFiles += [pscustomobject]@{
        Id   = $arch.id
        Name = $name
        Path = $path
        Sha  = (Get-Sha256 $path)
        Size = (Get-Item -LiteralPath $path).Length
        Meta = $arch
    }
}

$releasePath = Join-Path $packageRoot 'release.json'
$release = $null
if (Test-Path -LiteralPath $releasePath) {
    $release = Get-Content -LiteralPath $releasePath -Raw | ConvertFrom-Json
}
$builtDate = (Get-Date).ToString('yyyy-MM-dd')
if ($release -and $release.builtUtc) {
    try { $builtDate = ([datetime]$release.builtUtc).ToString('yyyy-MM-dd') } catch { }
}

$licensePath = Join-Path $packageRoot 'LICENSE.txt'
if (-not (Test-Path -LiteralPath $licensePath)) {
    $licensePath = Join-Path $projectRoot 'LICENSE.txt'
}
if (-not (Test-Path -LiteralPath $licensePath)) { throw 'LICENSE.txt is missing.' }

$setupHash = Get-Sha256 $setupPath
$setupSize = (Get-Item -LiteralPath $setupPath).Length

$signingClass = 'warn'
$signingNote = 'This build is unsigned while the CoryTech code-signing certificate is being issued. Verify the SHA-256 below before running it.'
$signature = Get-AuthenticodeSignature -LiteralPath $setupPath
if ($signature.Status -eq 'Valid') {
    $signingClass = 'ok'
    $signingNote = 'Digitally signed and timestamped by CoryTech. Windows can verify the publisher before installation.'
}

Write-Host ''
Write-Host "  SecLite $Version site build" -ForegroundColor Cyan
Write-Host "  Artifacts: $OutputRoot"
Write-Host ''

New-Item -ItemType Directory -Path (Join-Path $siteRoot 'assets') -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $siteRoot 'downloads') -Force | Out-Null

foreach ($name in @('seclite-icon.png', 'seclite.ico')) {
    $source = Join-Path (Join-Path $packageRoot 'assets') $name
    if (-not (Test-Path -LiteralPath $source)) {
        $source = Join-Path (Join-Path $projectRoot 'assets') $name
    }
    Copy-Item -LiteralPath $source -Destination (Join-Path (Join-Path $siteRoot 'assets') $name) -Force
}

$shotSource = Join-Path (Join-Path $projectRoot 'assets') 'screenshots'
if (Test-Path -LiteralPath $shotSource) {
    $shotDestination = Join-Path (Join-Path $siteRoot 'assets') 'screenshots'
    New-Item -ItemType Directory -Path $shotDestination -Force | Out-Null
    Copy-Item -Path (Join-Path $shotSource '*.png') -Destination $shotDestination -Force
}

$downloadRoot = Join-Path $siteRoot 'downloads'
foreach ($archFile in $archFiles) {
    Copy-Item -LiteralPath $archFile.Path -Destination (Join-Path $downloadRoot $archFile.Name) -Force
}
Copy-Item -LiteralPath $setupPath -Destination (Join-Path $downloadRoot $setupName) -Force
Copy-Item -LiteralPath $licensePath -Destination (Join-Path $downloadRoot 'LICENSE.txt') -Force

$downloadChecksums = @(('{0}  {1}' -f $setupHash, $setupName))
foreach ($archFile in $archFiles) {
    $downloadChecksums += ('{0}  {1}' -f $archFile.Sha, $archFile.Name)
}
[System.IO.File]::WriteAllText(
    (Join-Path $downloadRoot 'SHA256SUMS.txt'),
    (($downloadChecksums -join "`r`n") + "`r`n"),
    $ascii
)

$downloadMap = [ordered]@{}
foreach ($archFile in $archFiles) {
    $arch = $archFile.Meta
    $hasInstaller = [bool]$arch.installer
    $downloadMap[$archFile.Id] = [ordered]@{
        label              = $arch.name
        note               = $arch.summary
        support            = $arch.tier
        installerSupported = $hasInstaller
        installer          = $(if ($hasInstaller) { "downloads/$setupName" } else { $null })
        installerName      = $(if ($hasInstaller) { $setupName } else { $null })
        installerSize      = $(if ($hasInstaller) { Format-Size $setupSize } else { $null })
        installerSha       = $(if ($hasInstaller) { $setupHash } else { $null })
        portable           = "downloads/$($archFile.Name)"
        portableName       = $archFile.Name
        portableSize       = (Format-Size $archFile.Size)
        portableSha        = $archFile.Sha
    }
}
$downloadsJson = ($downloadMap | ConvertTo-Json -Depth 5 -Compress)

$templatePath = Join-Path $PSScriptRoot 'site.template.html'
if (-not (Test-Path -LiteralPath $templatePath)) { throw 'release\site.template.html is missing.' }
$template = [System.IO.File]::ReadAllText($templatePath, [System.Text.Encoding]::UTF8)

$replacements = @{
    '{{VERSION}}'        = $Version
    '{{BUILD_DATE}}'     = $builtDate
    '{{SETUP_FILE}}'     = $setupName
    '{{ZIP_FILE}}'       = $zipName
    '{{SETUP_SIZE}}'     = (Format-Size $setupSize)
    '{{ZIP_SIZE}}'       = (Format-Size $archFiles[0].Size)
    '{{SETUP_SHA256}}'   = $setupHash
    '{{ZIP_SHA256}}'     = $archFiles[0].Sha
    '{{DOWNLOADS_JSON}}' = $downloadsJson
    '{{SIGNING_CLASS}}'  = $signingClass
    '{{SIGNING_NOTE}}'   = $signingNote
}
foreach ($key in $replacements.Keys) {
    $template = $template.Replace($key, [string]$replacements[$key])
}
[System.IO.File]::WriteAllText((Join-Path $siteRoot 'index.html'), $template, $utf8)

$notFoundPath = Join-Path $PSScriptRoot '404.template.html'
if (-not (Test-Path -LiteralPath $notFoundPath)) { throw 'release\404.template.html is missing.' }
$notFound = [System.IO.File]::ReadAllText($notFoundPath, [System.Text.Encoding]::UTF8)
$notFound = $notFound.Replace('{{VERSION}}', $Version)
[System.IO.File]::WriteAllText((Join-Path $siteRoot '404.html'), $notFound, $utf8)

$versionInfo = [ordered]@{
    product             = 'SecLite'
    version             = $Version
    builtUtc            = $(if ($release -and $release.builtUtc) { $release.builtUtc } else { (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') })
    architectures       = @('x64', 'x86', 'ARM64', 'ARM32')
    defaultArchitecture = 'x64'
    setup               = "downloads/$setupName"
    setupSha            = $setupHash
    portable            = "downloads/$zipName"
    portableSha         = $archFiles[0].Sha
    downloads           = $downloadMap
    free                = $true
    telemetry           = $false
}
[System.IO.File]::WriteAllText(
    (Join-Path $siteRoot 'version.json'),
    (($versionInfo | ConvertTo-Json -Depth 6) + "`r`n"),
    $utf8
)

$headers = @'
/*
  X-Content-Type-Options: nosniff
  X-Frame-Options: DENY
  Referrer-Policy: strict-origin-when-cross-origin
  Permissions-Policy: camera=(), microphone=(), geolocation=()
  Strict-Transport-Security: max-age=31536000
  Cross-Origin-Opener-Policy: same-origin
  Cross-Origin-Resource-Policy: same-origin
  Content-Security-Policy: default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'

/index.html
  Cache-Control: public, max-age=0, must-revalidate

/404.html
  Cache-Control: public, max-age=0, must-revalidate

/version.json
  Cache-Control: public, max-age=300

/downloads/*
  Cache-Control: public, max-age=3600

/assets/*
  Cache-Control: public, max-age=604800
'@
[System.IO.File]::WriteAllText((Join-Path $siteRoot '_headers'), ($headers + "`r`n"), $ascii)

$robots = @'
User-agent: *
Allow: /
'@
[System.IO.File]::WriteAllText((Join-Path $siteRoot 'robots.txt'), ($robots + "`r`n"), $ascii)

& (Join-Path $PSScriptRoot 'Build-Report.ps1') -Version $Version -SiteRoot $siteRoot

Write-Host '  Site complete.' -ForegroundColor Green
Write-Host ''
Write-Host ('   Page    : {0}' -f (Join-Path $siteRoot 'index.html'))
Write-Host ('   Setup   : {0}' -f $setupName)
Write-Host ('   ZIP     : {0}' -f $zipName)
Write-Host ('   Signing : {0}' -f $(if ($signingClass -eq 'ok') { 'signed' } else { 'unsigned' }))
Write-Host ''

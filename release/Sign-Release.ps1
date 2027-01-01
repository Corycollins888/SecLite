#Requires -Version 5.1
<#
.SYNOPSIS
    Signs SecLite release artifacts with a code-signing certificate.

.DESCRIPTION
    Uses signtool.exe (from the Windows SDK) to apply Authenticode signatures
    with SHA-256 digest and RFC 3161 timestamping to the setup EXE and portable
    ZIPs. Re-verifies each artifact after signing and reports the signing state.

    Requires an installed code-signing certificate in the CurrentUser\My or
    LocalMachine\My certificate store with the Code Signing EKU
    (1.3.6.1.5.5.7.3.3), and signtool.exe on PATH or under Windows Kits.

.PARAMETER CertificateThumbprint
    Thumbprint of the code-signing certificate to use.

.PARAMETER TimestampUrl
    RFC 3161 timestamping server URL (default: http://timestamp.digicert.com).

.PARAMETER OutputRoot
    Root directory containing the SecLite release artifacts to sign.

.EXAMPLE
    .\release\Sign-Release.ps1 -CertificateThumbprint B65ECE8C799C623BD1221307EF85DE5ACBAB2FCE

.EXAMPLE
    .\release\Sign-Release.ps1 -CertificateThumbprint <thumbprint> -OutputRoot .\dist-test
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$CertificateThumbprint,

    [string]$TimestampUrl = 'http://timestamp.digicert.com',

    [string]$OutputRoot
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$projectRoot = Split-Path $PSScriptRoot -Parent
if (-not $OutputRoot) { $OutputRoot = Join-Path $projectRoot 'dist' }
$OutputRoot = [System.IO.Path]::GetFullPath($OutputRoot)

function Find-SignTool {
    $command = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($command) { return $command.Source }

    $roots = @(
        (Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin')
        (Join-Path $env:ProgramFiles 'Windows Kits\10\bin')
        (Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\11\bin')
        (Join-Path $env:ProgramFiles 'Windows Kits\11\bin')
    )
    foreach ($root in $roots) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        $candidate = Get-ChildItem -LiteralPath $root -Filter signtool.exe -File -Recurse -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match '\\x64\\' } |
            Sort-Object FullName -Descending |
            Select-Object -First 1
        if ($candidate) { return $candidate.FullName }
    }
    return $null
}

function Find-Certificate {
    param([string]$Thumbprint)
    $stores = @('Cert:\CurrentUser\My', 'Cert:\LocalMachine\My')
    foreach ($store in $stores) {
        $cert = Get-ChildItem -LiteralPath $store | Where-Object { $_.Thumbprint -eq $Thumbprint } | Select-Object -First 1
        if ($cert) { return $cert }
    }
    return $null
}

function Test-CodeSigningEku {
    param([object]$Cert)
    $eku = $cert.Extensions | Where-Object { $_.Oid.Value -eq '1.3.6.1.5.5.7.3.3' } | Select-Object -First 1
    return $null -ne $eku
}

# Locate signtool
$signtool = Find-SignTool
if (-not $signtool) {
    throw 'signtool.exe was not found. Install the Windows SDK (Windows Kits) which includes signtool.exe, or ensure it is on PATH.'
}
Write-Host "Using signtool: $signtool" -ForegroundColor DarkGray

# Locate certificate
$cert = Find-Certificate -Thumbprint $CertificateThumbprint
if (-not $cert) {
    throw "No certificate with thumbprint '$CertificateThumbprint' found in CurrentUser\My or LocalMachine\My."
}
if (-not (Test-CodeSigningEku -Cert $cert)) {
    throw "Certificate '$($cert.Subject)' does not have the Code Signing EKU (1.3.6.1.5.5.7.3.3)."
}
Write-Host "Using certificate: $($cert.Subject) ($($cert.Thumbprint))" -ForegroundColor DarkGray
Write-Host "  Expires: $($cert.NotAfter)" -ForegroundColor DarkGray

# Collect artifacts to sign
$artifacts = @()
$packageName = "SecLite-1.3.0"
$setupExe = Join-Path $OutputRoot "SecLite-Setup-1.3.0.exe"
if (Test-Path -LiteralPath $setupExe) { $artifacts += $setupExe }

$zipFiles = Get-ChildItem -LiteralPath $OutputRoot -Filter 'SecLite-1.3.0-*-portable.zip' -File | Sort-Object Name
foreach ($zip in $zipFiles) { $artifacts += $zip.FullName }

if ($artifacts.Count -eq 0) {
    throw "No release artifacts found in $OutputRoot for version 1.3.0."
}

Write-Host ''
Write-Host "Signing $($artifacts.Count) artifact(s)..." -ForegroundColor Cyan

foreach ($artifact in $artifacts) {
    $leaf = Split-Path $artifact -Leaf
    Write-Host "  Signing: $leaf" -ForegroundColor DarkGray

    & $signtool sign /sha1 $CertificateThumbprint /fd SHA256 /tr $TimestampUrl /td SHA256 $artifact
    if ($LASTEXITCODE -ne 0) {
        throw "signtool failed to sign $leaf with exit code $LASTEXITCODE."
    }

    # Re-verify
    $signature = Get-AuthenticodeSignature -LiteralPath $artifact
    if ($signature.Status -ne 'Valid') {
        throw ("Signature verification failed for " + $leaf + ": status is " + $signature.Status + ".")
    }
    Write-Host "    Signed and verified OK." -ForegroundColor Green
}

Write-Host ''
Write-Host 'All artifacts signed successfully.' -ForegroundColor Green

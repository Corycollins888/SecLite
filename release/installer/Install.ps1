#Requires -Version 5.1

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-Administrator)) {
    throw 'SecLite setup must run with administrator access.'
}

$markerPath = Join-Path $PSScriptRoot 'release.json'
if (-not (Test-Path -LiteralPath $markerPath)) {
    throw 'release.json is missing from the setup package.'
}

$release = Get-Content -LiteralPath $markerPath -Raw | ConvertFrom-Json
if ($release.product -ne 'SecLite') {
    throw 'This package is not a SecLite release.'
}

$version = [string]$release.version
$programFiles = $env:ProgramW6432
if (-not $programFiles) { $programFiles = $env:ProgramFiles }
$destination = Join-Path $programFiles 'SecLite'

$architecture = 'Unknown'
$archText = $env:PROCESSOR_ARCHITEW6432
if (-not $archText) { $archText = $env:PROCESSOR_ARCHITECTURE }
switch ($archText) {
    'AMD64' { $architecture = 'x64' }
    'X86'   { $architecture = 'x86' }
    'ARM64' { $architecture = 'ARM64' }
    'ARM'   { $architecture = 'ARM32' }
    default { if ($archText) { $architecture = $archText } }
}
$assetSource = Join-Path $PSScriptRoot 'assets'
if (-not (Test-Path -LiteralPath $assetSource)) { $assetSource = $PSScriptRoot }

$runtimeFiles = @(
    'SecLite.ps1'
    'Report.ps1'
    'Run.cmd'
    'Live.cmd'
    'Uninstall.cmd'
    'Uninstall.ps1'
    'README.md'
    'LICENSE.txt'
    'release.json'
    'seclite.config.example.json'
)

$assetFiles = @(
    'corytech-logo.png'
    'seclite-icon.png'
    'seclite.ico'
)

foreach ($name in $runtimeFiles) {
    if (-not (Test-Path -LiteralPath (Join-Path $PSScriptRoot $name))) {
        throw "Setup payload is incomplete: $name"
    }
}
foreach ($name in $assetFiles) {
    if (-not (Test-Path -LiteralPath (Join-Path $assetSource $name))) {
        throw "Setup payload is incomplete: assets\$name"
    }
}

Write-Host ''
Write-Host "  Installing SecLite $version" -ForegroundColor Green
Write-Host "  Destination: $destination"
Write-Host ''

New-Item -ItemType Directory -Path $destination -Force | Out-Null
$assetDestination = Join-Path $destination 'assets'
New-Item -ItemType Directory -Path $assetDestination -Force | Out-Null

foreach ($name in $runtimeFiles) {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination (Join-Path $destination $name) -Force
}
foreach ($name in $assetFiles) {
    Copy-Item -LiteralPath (Join-Path $assetSource $name) -Destination (Join-Path $assetDestination $name) -Force
}

$installedInfo = [ordered]@{
    product      = 'SecLite'
    publisher    = 'CoryTech'
    version      = $version
    architecture = $architecture
    installRoot  = $destination
    installedUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
}
[System.IO.File]::WriteAllText(
    (Join-Path $destination 'installed.json'),
    ($installedInfo | ConvertTo-Json -Depth 4),
    (New-Object System.Text.UTF8Encoding($false))
)

$shell = New-Object -ComObject WScript.Shell
$commonPrograms = [Environment]::GetFolderPath('CommonPrograms')
$commonDesktop = [Environment]::GetFolderPath('CommonDesktopDirectory')
$startMenu = Join-Path $commonPrograms 'SecLite'
New-Item -ItemType Directory -Path $startMenu -Force | Out-Null

function New-SecLiteShortcut {
    param(
        [string]$Path,
        [string]$Target,
        [string]$Arguments,
        [string]$WorkingDirectory,
        [string]$Icon
    )

    $shortcut = $shell.CreateShortcut($Path)
    $shortcut.TargetPath = $Target
    $shortcut.Arguments = $Arguments
    $shortcut.WorkingDirectory = $WorkingDirectory
    $shortcut.IconLocation = $Icon
    $shortcut.Description = 'SecLite Windows security baseline auditor'
    $shortcut.Save()
}

$icon = Join-Path $assetDestination 'seclite.ico'
$runCmd = Join-Path $destination 'Run.cmd'
$liveCmd = Join-Path $destination 'Live.cmd'
$uninstallCmd = Join-Path $destination 'Uninstall.cmd'

New-SecLiteShortcut -Path (Join-Path $startMenu 'SecLite.lnk') -Target $runCmd -Arguments '-Open' -WorkingDirectory $destination -Icon "$icon,0"
New-SecLiteShortcut -Path (Join-Path $startMenu 'SecLite Live.lnk') -Target $liveCmd -Arguments '' -WorkingDirectory $destination -Icon "$icon,0"
New-SecLiteShortcut -Path (Join-Path $startMenu 'Uninstall SecLite.lnk') -Target $uninstallCmd -Arguments '' -WorkingDirectory $destination -Icon "$icon,0"
New-SecLiteShortcut -Path (Join-Path $commonDesktop 'SecLite.lnk') -Target $runCmd -Arguments '-Open' -WorkingDirectory $destination -Icon "$icon,0"

$size = 0
Get-ChildItem -LiteralPath $destination -File -Recurse | ForEach-Object { $size += $_.Length }
$uninstallString = '"{0}" /c ""{1}""' -f (Join-Path $env:SystemRoot 'System32\cmd.exe'), $uninstallCmd

$registryView = [Microsoft.Win32.RegistryView]::Registry32
if ([Environment]::Is64BitOperatingSystem) { $registryView = [Microsoft.Win32.RegistryView]::Registry64 }
$registryBase = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $registryView)
try {
    $uninstallKey = $registryBase.CreateSubKey('Software\Microsoft\Windows\CurrentVersion\Uninstall\SecLite')
    if (-not $uninstallKey) { throw 'Could not create the uninstall registry key.' }
    try {
        $uninstallKey.SetValue('DisplayName', 'SecLite', [Microsoft.Win32.RegistryValueKind]::String)
        $uninstallKey.SetValue('DisplayVersion', $version, [Microsoft.Win32.RegistryValueKind]::String)
        $uninstallKey.SetValue('Publisher', 'CoryTech', [Microsoft.Win32.RegistryValueKind]::String)
        $uninstallKey.SetValue('DisplayIcon', "$icon,0", [Microsoft.Win32.RegistryValueKind]::String)
        $uninstallKey.SetValue('InstallLocation', $destination, [Microsoft.Win32.RegistryValueKind]::String)
        $uninstallKey.SetValue('UninstallString', $uninstallString, [Microsoft.Win32.RegistryValueKind]::String)
        $uninstallKey.SetValue('InstallDate', (Get-Date -Format 'yyyyMMdd'), [Microsoft.Win32.RegistryValueKind]::String)
        $uninstallKey.SetValue('EstimatedSize', [int][math]::Ceiling($size / 1KB), [Microsoft.Win32.RegistryValueKind]::DWord)
        $uninstallKey.SetValue('NoModify', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
        $uninstallKey.SetValue('NoRepair', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
    } finally {
        $uninstallKey.Close()
    }
} finally {
    $registryBase.Close()
}

$documents = [Environment]::GetFolderPath('MyDocuments')
if (-not $documents) { $documents = Join-Path $env:USERPROFILE 'Documents' }
$reports = Join-Path $documents 'SecLite Reports'

Write-Host '  Installed.' -ForegroundColor Green
Write-Host "  Launch from the Start Menu or the desktop shortcut."
Write-Host "  Reports will be saved to: $reports"
Write-Host ''
Start-Sleep -Seconds 2
exit 0

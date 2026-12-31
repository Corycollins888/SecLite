#Requires -Version 5.1

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-Administrator)) {
    throw 'SecLite uninstall must run with administrator access.'
}

$programFilesRoot = $env:ProgramW6432
if (-not $programFilesRoot) { $programFilesRoot = $env:ProgramFiles }
$programFiles = [System.IO.Path]::GetFullPath($programFilesRoot).TrimEnd('\')
$destination = [System.IO.Path]::GetFullPath((Join-Path $programFiles 'SecLite')).TrimEnd('\')
if (-not $destination.StartsWith($programFiles + '\', [System.StringComparison]::OrdinalIgnoreCase) -or
    [System.IO.Path]::GetFileName($destination) -ne 'SecLite') {
    throw 'Refusing to uninstall from an unexpected location.'
}

if (-not (Test-Path -LiteralPath $destination)) {
    Write-Host 'SecLite is not installed.' -ForegroundColor Yellow
    exit 1
}

$markerPath = Join-Path $destination 'installed.json'
if (-not (Test-Path -LiteralPath $markerPath)) {
    throw 'The SecLite installation marker is missing. Refusing to remove this folder.'
}

$installed = Get-Content -LiteralPath $markerPath -Raw | ConvertFrom-Json
if ($installed.product -ne 'SecLite') {
    throw 'The installation marker does not belong to SecLite. Refusing to remove this folder.'
}

Write-Host ''
Write-Host '  Removing SecLite...' -ForegroundColor Yellow

$commonPrograms = [Environment]::GetFolderPath('CommonPrograms')
$commonDesktop = [Environment]::GetFolderPath('CommonDesktopDirectory')
$startMenu = Join-Path $commonPrograms 'SecLite'
$desktopLink = Join-Path $commonDesktop 'SecLite.lnk'

if (Test-Path -LiteralPath $startMenu) { Remove-Item -LiteralPath $startMenu -Recurse -Force }
if (Test-Path -LiteralPath $desktopLink) { Remove-Item -LiteralPath $desktopLink -Force }

$uninstallSubKey = 'Software\Microsoft\Windows\CurrentVersion\Uninstall\SecLite'
$registryView = [Microsoft.Win32.RegistryView]::Registry32
if ([Environment]::Is64BitOperatingSystem) { $registryView = [Microsoft.Win32.RegistryView]::Registry64 }
$registryBase = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $registryView)
try {
    $registryBase.DeleteSubKeyTree($uninstallSubKey, $false)
} finally {
    $registryBase.Close()
}

Remove-Item -LiteralPath $destination -Recurse -Force

$documents = [Environment]::GetFolderPath('MyDocuments')
if (-not $documents) { $documents = Join-Path $env:USERPROFILE 'Documents' }
$reports = Join-Path $documents 'SecLite Reports'

Write-Host '  SecLite was removed.' -ForegroundColor Green
Write-Host "  Your reports were kept in: $reports"
Write-Host ''
exit 0

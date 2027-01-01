#Requires -Version 5.1
<#
.SYNOPSIS
    Builds the free public SecLite release: portable ZIP, setup EXE, checksums,
    and a static download site.

.DESCRIPTION
    The personal/source build is left untouched. This script reads the version
    from SecLite.ps1, validates the PowerShell files, stages a clean public
    package, and compiles the setup EXE with the built-in .NET Framework
    compiler.

    The setup EXE is unsigned unless -CertificateThumbprint is supplied and
    signtool.exe is available. The site states the signing state honestly.

.EXAMPLE
    .\release\Build-Release.ps1

.EXAMPLE
    .\release\Build-Release.ps1 -OutputRoot .\dist-test
#>
[CmdletBinding()]
param(
    [string]$Version,
    [string]$OutputRoot,
    [switch]$SkipSetup,
    [string]$CertificateThumbprint,
    [string]$TimestampUrl = 'http://timestamp.digicert.com'
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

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

function Assert-PsSyntax {
    param([string]$Path)
    $tokens = $null
    $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errors)
    if ($errors -and $errors.Count -gt 0) {
        throw ("PowerShell syntax error in {0}: {1} (line {2})" -f $Path, $errors[0].Message, $errors[0].Extent.StartLineNumber)
    }
}

function Write-PackageChecksums {
    param([string]$Root)
    $lines = @()
    $files = Get-ChildItem -LiteralPath $Root -File -Recurse |
        Where-Object { $_.Name -ne 'SHA256SUMS.txt' } |
        Sort-Object FullName
    foreach ($file in $files) {
        $relative = $file.FullName.Substring($Root.Length + 1).Replace('\', '/')
        $lines += ('{0}  {1}' -f (Get-Sha256 $file.FullName), $relative)
    }
    [System.IO.File]::WriteAllText(
        (Join-Path $Root 'SHA256SUMS.txt'),
        (($lines -join "`r`n") + "`r`n"),
        $ascii
    )
}

function New-PackageZip {
    param([string]$Root, [string]$Destination)
    # .NET Framework emits backslash entry names; the ZIP spec and other extractors expect forward slashes.
    $stream = [System.IO.File]::Open($Destination, [System.IO.FileMode]::CreateNew)
    try {
        $archive = New-Object System.IO.Compression.ZipArchive($stream, [System.IO.Compression.ZipArchiveMode]::Create)
        try {
            $rootName = Split-Path $Root -Leaf
            $files = Get-ChildItem -LiteralPath $Root -File -Recurse | Sort-Object FullName
            foreach ($file in $files) {
                $relative = $file.FullName.Substring($Root.Length + 1).Replace('\', '/')
                $entry = $archive.CreateEntry(
                    ('{0}/{1}' -f $rootName, $relative),
                    [System.IO.Compression.CompressionLevel]::Optimal
                )
                $entryStream = $entry.Open()
                try {
                    $input = [System.IO.File]::OpenRead($file.FullName)
                    try { $input.CopyTo($entryStream) } finally { $input.Dispose() }
                } finally { $entryStream.Dispose() }
            }
        } finally { $archive.Dispose() }
    } finally { $stream.Dispose() }
}

function Find-SignTool {
    $command = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($command) { return $command.Source }

    $roots = @(
        (Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin')
        (Join-Path $env:ProgramFiles 'Windows Kits\10\bin')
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

if (-not $Version) {
    $engineText = Get-Content -LiteralPath (Join-Path $projectRoot 'SecLite.ps1') -Raw
    $match = [regex]::Match($engineText, '(?m)^\$script:Version\s*=\s*''([^'']+)''')
    if (-not $match.Success) { throw 'Could not read $script:Version from SecLite.ps1.' }
    $Version = $match.Groups[1].Value
}
if ($Version -notmatch '^\d+\.\d+\.\d+$') {
    throw "Version must look like 1.0.0 (got '$Version')."
}

$packageName = "SecLite-$Version"
$packageRoot = Join-Path $OutputRoot $packageName
$zipPath = Join-Path $OutputRoot "$packageName-portable.zip"
$setupExePath = Join-Path $OutputRoot "SecLite-Setup-$Version.exe"

$existing = @($packageRoot, $zipPath, $setupExePath) | Where-Object { Test-Path -LiteralPath $_ }
if ($existing.Count -gt 0) {
    throw ("Build output already exists:{0}{1}{0}Choose a new -OutputRoot or remove the previous build deliberately." -f "`r`n  ", ($existing -join "`r`n  "))
}

$sourceFiles = @(
    'SecLite.ps1'
    'Report.ps1'
    'Run.cmd'
    'Live.cmd'
    'README.md'
    'LICENSE.txt'
    'seclite.config.example.json'
)
$installerFiles = @(
    'Install.cmd'
    'Install.ps1'
    'Uninstall.cmd'
    'Uninstall.ps1'
)
$assetFiles = @(
    'corytech-logo.png'
    'seclite-icon.png'
    'seclite.ico'
)

foreach ($name in $sourceFiles) {
    $path = Join-Path $projectRoot $name
    if (-not (Test-Path -LiteralPath $path)) { throw "Missing release source: $name" }
}
foreach ($name in $assetFiles) {
    $path = Join-Path (Join-Path $projectRoot 'assets') $name
    if (-not (Test-Path -LiteralPath $path)) { throw "Missing release asset: assets\$name" }
}
foreach ($name in $installerFiles) {
    $path = Join-Path (Join-Path $PSScriptRoot 'installer') $name
    if (-not (Test-Path -LiteralPath $path)) { throw "Missing installer source: $name" }
}

Assert-PsSyntax (Join-Path $projectRoot 'SecLite.ps1')
Assert-PsSyntax (Join-Path $projectRoot 'Report.ps1')
Assert-PsSyntax (Join-Path $PSScriptRoot 'installer\Install.ps1')
Assert-PsSyntax (Join-Path $PSScriptRoot 'installer\Uninstall.ps1')

$builtUtc = (Get-Date).ToUniversalTime()
$builtStamp = $builtUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
$builtDate = $builtUtc.ToString('yyyy-MM-dd')

Write-Host ''
Write-Host "  SecLite $Version release build" -ForegroundColor Cyan
Write-Host "  Output: $OutputRoot"
Write-Host ''

New-Item -ItemType Directory -Path $packageRoot -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $packageRoot 'assets') -Force | Out-Null

foreach ($name in $sourceFiles) {
    Copy-Item -LiteralPath (Join-Path $projectRoot $name) -Destination (Join-Path $packageRoot $name) -Force
}
foreach ($name in $installerFiles) {
    Copy-Item -LiteralPath (Join-Path (Join-Path $PSScriptRoot 'installer') $name) -Destination (Join-Path $packageRoot $name) -Force
}
foreach ($name in $assetFiles) {
    Copy-Item -LiteralPath (Join-Path (Join-Path $projectRoot 'assets') $name) -Destination (Join-Path (Join-Path $packageRoot 'assets') $name) -Force
}

$releaseInfo = [ordered]@{
    product        = 'SecLite'
    publisher      = 'CoryTech'
    version        = $Version
    channel        = 'stable'
    edition        = 'public'
    free           = $true
    platforms      = @('Windows 10', 'Windows 11')
    architectures  = @('x64', 'x86', 'ARM64', 'ARM32')
    installerArchitectures = @('x64', 'x86', 'ARM64')
    deviceTypes    = @('desktop', 'laptop')
    telemetry      = $false
    networkCalls   = $false
    reportLocation = 'Documents\SecLite Reports'
    builtUtc       = $builtStamp
}
[System.IO.File]::WriteAllText(
    (Join-Path $packageRoot 'release.json'),
    ($releaseInfo | ConvertTo-Json -Depth 5),
    $utf8
)

Write-PackageChecksums -Root $packageRoot

Write-Host '  Compressing portable package...' -ForegroundColor DarkGray
New-PackageZip -Root $packageRoot -Destination $zipPath
$zipHash = Get-Sha256 $zipPath
$zipSize = (Get-Item -LiteralPath $zipPath).Length

$architectures = @(
    [ordered]@{
        id        = 'x64'
        name      = 'Intel or AMD 64-bit'
        summary   = 'The standard build for most desktops and laptops.'
        tier      = 'supported'
        installer = $true
        platforms = @('Windows 10', 'Windows 11')
    }
    [ordered]@{
        id        = 'x86'
        name      = '32-bit Windows'
        summary   = 'For older PCs running 32-bit Windows 10.'
        tier      = 'supported'
        installer = $true
        platforms = @('Windows 10')
    }
    [ordered]@{
        id        = 'ARM64'
        name      = 'Windows on ARM64'
        summary   = 'Snapdragon X, Surface Pro X, and other ARM64 PCs.'
        tier      = 'supported'
        installer = $true
        platforms = @('Windows 10', 'Windows 11')
    }
    [ordered]@{
        id        = 'ARM32'
        name      = 'Windows RT / 32-bit ARM'
        summary   = 'Portable only. Best effort on Windows RT and legacy 32-bit ARM Windows.'
        tier      = 'best-effort'
        installer = $false
        platforms = @('Windows RT 8.1', 'Windows 10 ARM32 (legacy)')
    }
)

Write-Host '  Compressing architecture builds...' -ForegroundColor DarkGray
$archStageRoot = Join-Path (Join-Path $OutputRoot '.arch') $Version
$archZips = New-Object System.Collections.Generic.List[object]
foreach ($arch in $architectures) {
    $archZipName = "SecLite-$Version-$($arch.id)-portable.zip"
    $archZipPath = Join-Path $OutputRoot $archZipName
    $stageRoot = Join-Path $archStageRoot $arch.id
    $stagePackage = Join-Path $stageRoot $packageName

    $conflicts = @($archZipPath, $stageRoot) | Where-Object { Test-Path -LiteralPath $_ }
    if ($conflicts.Count -gt 0) {
        throw ("Architecture build output already exists:{0}{1}{0}Choose a new -OutputRoot instead of deleting it." -f "`r`n  ", ($conflicts -join "`r`n  "))
    }

    New-Item -ItemType Directory -Path $stageRoot -Force | Out-Null
    Copy-Item -LiteralPath $packageRoot -Destination $stagePackage -Recurse -Force

    $archInfo = [ordered]@{
        product            = 'SecLite'
        publisher          = 'CoryTech'
        version            = $Version
        channel            = 'stable'
        edition            = 'public'
        free               = $true
        package            = 'portable'
        platforms          = $arch.platforms
        architectures      = @($arch.id)
        targetArchitecture = $arch.id
        supportTier        = $arch.tier
        installerSupported = [bool]$arch.installer
        deviceTypes        = @('desktop', 'laptop')
        telemetry          = $false
        networkCalls       = $false
        reportLocation     = 'Documents\SecLite Reports'
        builtUtc           = $builtStamp
    }
    [System.IO.File]::WriteAllText(
        (Join-Path $stagePackage 'release.json'),
        ($archInfo | ConvertTo-Json -Depth 5),
        $utf8
    )
    Write-PackageChecksums -Root $stagePackage

    New-PackageZip -Root $stagePackage -Destination $archZipPath
    $archZips.Add([pscustomobject]@{
        Id   = $arch.id
        Name = $archZipName
        Path = $archZipPath
        Sha  = (Get-Sha256 $archZipPath)
        Size = (Get-Item -LiteralPath $archZipPath).Length
        Meta = $arch
    })
    Write-Host ("    {0,-6} {1}" -f $arch.id, $archZipName) -ForegroundColor DarkGray
}

$setupHash = ''
$setupSize = 0
$signingClass = 'warn'
$signingNote = 'This build is unsigned while the CoryTech code-signing certificate is being issued. Verify the SHA-256 below before running it.'

if (-not $SkipSetup) {
    Write-Host '  Building setup EXE...' -ForegroundColor DarkGray

    $setupRoot = Join-Path $env:TEMP ("SecLiteSetup-{0}-{1}" -f $Version, [Guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Path $setupRoot -Force | Out-Null

    $setupFiles = Get-ChildItem -LiteralPath $packageRoot -File -Recurse | Sort-Object FullName
    $payloadLines = New-Object System.Collections.Generic.List[string]
    foreach ($file in $setupFiles) {
        $relative = $file.FullName.Substring($packageRoot.Length + 1).Replace('\', '/')
        $resource = 'SecLitePayload.' + $relative.Replace('/', '.')
        $payloadLines.Add(('                {{ "{0}", "{1}" }},' -f $resource, $relative))
    }

    $assemblyVersion = "$Version.0"
    $csharp = New-Object System.Text.StringBuilder
    [void]$csharp.AppendLine('using System;')
    [void]$csharp.AppendLine('using System.Diagnostics;')
    [void]$csharp.AppendLine('using System.IO;')
    [void]$csharp.AppendLine('using System.Reflection;')
    [void]$csharp.AppendLine('')
    [void]$csharp.AppendLine('[assembly: AssemblyTitle("SecLite Setup")]')
    [void]$csharp.AppendLine('[assembly: AssemblyProduct("SecLite")]')
    [void]$csharp.AppendLine('[assembly: AssemblyCompany("CoryTech")]')
    [void]$csharp.AppendLine('[assembly: AssemblyDescription("Free Windows security baseline auditor")]')
    [void]$csharp.AppendLine('[assembly: AssemblyCopyright("Copyright (c) 2026 CoryTech. All rights reserved.")]')
    [void]$csharp.AppendLine(('[assembly: AssemblyVersion("{0}")]' -f $assemblyVersion))
    [void]$csharp.AppendLine(('[assembly: AssemblyFileVersion("{0}")]' -f $assemblyVersion))
    [void]$csharp.AppendLine('')
    [void]$csharp.AppendLine('internal static class Program')
    [void]$csharp.AppendLine('{')
    [void]$csharp.AppendLine('    private static readonly string[,] Files = new string[,]')
    [void]$csharp.AppendLine('    {')
    foreach ($line in $payloadLines) { [void]$csharp.AppendLine($line) }
    [void]$csharp.AppendLine('    };')
    [void]$csharp.AppendLine('')
    [void]$csharp.AppendLine('    private static int Main()')
    [void]$csharp.AppendLine('    {')
    [void]$csharp.AppendLine('        string root = Path.Combine(Path.GetTempPath(), "SecLiteSetup-" + Guid.NewGuid().ToString("N"));')
    [void]$csharp.AppendLine('        try')
    [void]$csharp.AppendLine('        {')
    [void]$csharp.AppendLine('            Directory.CreateDirectory(root);')
    [void]$csharp.AppendLine('            Assembly assembly = Assembly.GetExecutingAssembly();')
    [void]$csharp.AppendLine('            for (int i = 0; i < Files.GetLength(0); i++)')
    [void]$csharp.AppendLine('            {')
    [void]$csharp.AppendLine('                string destination = Path.Combine(root, Files[i, 1]);')
    [void]$csharp.AppendLine('                Directory.CreateDirectory(Path.GetDirectoryName(destination));')
    [void]$csharp.AppendLine('                using (Stream input = assembly.GetManifestResourceStream(Files[i, 0]))')
    [void]$csharp.AppendLine('                {')
    [void]$csharp.AppendLine('                    if (input == null) throw new InvalidOperationException("Missing setup resource: " + Files[i, 0]);')
    [void]$csharp.AppendLine('                    using (FileStream output = File.Create(destination)) input.CopyTo(output);')
    [void]$csharp.AppendLine('                }')
    [void]$csharp.AppendLine('            }')
    [void]$csharp.AppendLine('            Console.WriteLine("SecLite setup (x64 / x86 / ARM64)");')
    [void]$csharp.AppendLine('            Console.WriteLine("Requesting administrator access...");')
    [void]$csharp.AppendLine('            string install = Path.Combine(root, "Install.cmd");')
    [void]$csharp.AppendLine('            ProcessStartInfo start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"), "/c \"\"" + install + "\"\"");')
    [void]$csharp.AppendLine('            start.WorkingDirectory = root;')
    [void]$csharp.AppendLine('            start.UseShellExecute = false;')
    [void]$csharp.AppendLine('            using (Process process = Process.Start(start))')
    [void]$csharp.AppendLine('            {')
    [void]$csharp.AppendLine('                process.WaitForExit();')
    [void]$csharp.AppendLine('                int exitCode = process.ExitCode;')
    [void]$csharp.AppendLine('                try { Directory.Delete(root, true); } catch { }')
    [void]$csharp.AppendLine('                if (exitCode != 0)')
    [void]$csharp.AppendLine('                {')
    [void]$csharp.AppendLine('                    Console.WriteLine("Setup did not complete. Exit code: " + exitCode);')
    [void]$csharp.AppendLine('                    Console.WriteLine("Press Enter to close.");')
    [void]$csharp.AppendLine('                    Console.ReadLine();')
    [void]$csharp.AppendLine('                }')
    [void]$csharp.AppendLine('                return exitCode;')
    [void]$csharp.AppendLine('            }')
    [void]$csharp.AppendLine('        }')
    [void]$csharp.AppendLine('        catch (Exception ex)')
    [void]$csharp.AppendLine('        {')
    [void]$csharp.AppendLine('            Console.WriteLine("Setup failed: " + ex.Message);')
    [void]$csharp.AppendLine('            Console.WriteLine("Press Enter to close.");')
    [void]$csharp.AppendLine('            Console.ReadLine();')
    [void]$csharp.AppendLine('            return 1;')
    [void]$csharp.AppendLine('        }')
    [void]$csharp.AppendLine('    }')
    [void]$csharp.AppendLine('}')

    $csharpPath = Join-Path $setupRoot 'Setup.cs'
    [System.IO.File]::WriteAllText($csharpPath, $csharp.ToString(), $ascii)

    $compiler = @(
        (Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe')
        (Join-Path $env:SystemRoot 'Microsoft.NET\Framework\v4.0.30319\csc.exe')
    ) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if (-not $compiler) { throw 'The .NET Framework C# compiler was not found.' }

    $compilerArgs = @(
        '/nologo'
        '/target:exe'
        '/platform:anycpu'
        '/optimize+'
        '/reference:System.dll'
        ('/out:"{0}"' -f $setupExePath)
        ('/win32icon:"{0}"' -f (Join-Path (Join-Path $packageRoot 'assets') 'seclite.ico'))
    )
    foreach ($file in $setupFiles) {
        $relative = $file.FullName.Substring($packageRoot.Length + 1).Replace('\', '/')
        $resource = 'SecLitePayload.' + $relative.Replace('/', '.')
        $compilerArgs += ('/resource:"{0}",{1}' -f $file.FullName, $resource)
    }
    $compilerArgs += ('"{0}"' -f $csharpPath)

    $compile = Start-Process -FilePath $compiler -ArgumentList ($compilerArgs -join ' ') -Wait -PassThru -NoNewWindow
    if ($compile.ExitCode -ne 0) { throw "The setup compiler exited with code $($compile.ExitCode)." }
    if (-not (Test-Path -LiteralPath $setupExePath)) { throw 'The compiler did not produce the setup EXE.' }

    $setupHash = Get-Sha256 $setupExePath
    $setupSize = (Get-Item -LiteralPath $setupExePath).Length

    if ($CertificateThumbprint) {
        $signtool = Find-SignTool
        if (-not $signtool) {
            Write-Warning 'Certificate thumbprint supplied, but signtool.exe was not found. The setup EXE remains unsigned.'
        } else {
            Write-Host '  Signing setup EXE...' -ForegroundColor DarkGray
            & $signtool sign /sha1 $CertificateThumbprint /fd SHA256 /tr $TimestampUrl /td SHA256 $setupExePath
            if ($LASTEXITCODE -ne 0) { throw "signtool failed with exit code $LASTEXITCODE." }
            $setupHash = Get-Sha256 $setupExePath
            $setupSize = (Get-Item -LiteralPath $setupExePath).Length
        }
    }

    $signature = Get-AuthenticodeSignature -LiteralPath $setupExePath
    if ($signature.Status -eq 'Valid') {
        $signingClass = 'ok'
        $signingNote = 'Digitally signed and timestamped by CoryTech. Windows can verify the publisher before installation.'
    }
}

Write-Host '  Building download site...' -ForegroundColor DarkGray
New-Item -ItemType Directory -Path (Join-Path $siteRoot 'assets') -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $siteRoot 'downloads') -Force | Out-Null

foreach ($name in $assetFiles) {
    Copy-Item -LiteralPath (Join-Path (Join-Path $projectRoot 'assets') $name) -Destination (Join-Path (Join-Path $siteRoot 'assets') $name) -Force
}
$shotSource = Join-Path (Join-Path $projectRoot 'assets') 'screenshots'
if (Test-Path -LiteralPath $shotSource) {
    $shotDestination = Join-Path (Join-Path $siteRoot 'assets') 'screenshots'
    New-Item -ItemType Directory -Path $shotDestination -Force | Out-Null
    Copy-Item -Path (Join-Path $shotSource '*.png') -Destination $shotDestination -Force
}
Copy-Item -LiteralPath (Join-Path $projectRoot 'LICENSE.txt') -Destination (Join-Path (Join-Path $siteRoot 'downloads') 'LICENSE.txt') -Force

$downloadRoot = Join-Path $siteRoot 'downloads'
foreach ($archZip in $archZips) {
    Copy-Item -LiteralPath $archZip.Path -Destination (Join-Path $downloadRoot $archZip.Name) -Force
}

$siteSetupName = "SecLite-Setup-$Version.exe"
if (-not $SkipSetup) {
    Copy-Item -LiteralPath $setupExePath -Destination (Join-Path $downloadRoot $siteSetupName) -Force
}
$downloadChecksums = @()
if (-not $SkipSetup) {
    $downloadChecksums += ('{0}  {1}' -f $setupHash, $siteSetupName)
}
foreach ($archZip in $archZips) {
    $downloadChecksums += ('{0}  {1}' -f $archZip.Sha, $archZip.Name)
}
[System.IO.File]::WriteAllText(
    (Join-Path $siteRoot 'downloads\SHA256SUMS.txt'),
    (($downloadChecksums -join "`r`n") + "`r`n"),
    $ascii
)

$downloadMap = [ordered]@{}
foreach ($archZip in $archZips) {
    $arch = $archZip.Meta
    $hasInstaller = (-not $SkipSetup) -and [bool]$arch.installer
    $downloadMap[$archZip.Id] = [ordered]@{
        label              = $arch.name
        note               = $arch.summary
        support            = $arch.tier
        installerSupported = [bool]$arch.installer
        installer          = $(if ($hasInstaller) { "downloads/$siteSetupName" } else { $null })
        installerName      = $(if ($hasInstaller) { $siteSetupName } else { $null })
        installerSize      = $(if ($hasInstaller) { Format-Size $setupSize } else { $null })
        installerSha       = $(if ($hasInstaller) { $setupHash } else { $null })
        portable           = "downloads/$($archZip.Name)"
        portableName       = $archZip.Name
        portableSize       = (Format-Size $archZip.Size)
        portableSha        = $archZip.Sha
    }
}
$downloadsJson = ($downloadMap | ConvertTo-Json -Depth 5 -Compress)

$templatePath = Join-Path $PSScriptRoot 'site.template.html'
if (-not (Test-Path -LiteralPath $templatePath)) { throw 'release\site.template.html is missing.' }
$template = [System.IO.File]::ReadAllText($templatePath, [System.Text.Encoding]::UTF8)

$replacements = @{
    '{{VERSION}}'       = $Version
    '{{BUILD_DATE}}'    = $builtDate
    '{{SETUP_FILE}}'    = $siteSetupName
    '{{ZIP_FILE}}'      = 'SecLite-' + $Version + '-x64-portable.zip'
    '{{SETUP_SIZE}}'    = (Format-Size $setupSize)
    '{{ZIP_SIZE}}'      = (Format-Size ($archZips | Where-Object { $_.Id -eq 'x64' } | Select-Object -First 1).Size)
    '{{SETUP_SHA256}}'  = $setupHash
    '{{ZIP_SHA256}}'    = ($archZips | Where-Object { $_.Id -eq 'x64' } | Select-Object -First 1).Sha
    '{{DOWNLOADS_JSON}}' = $downloadsJson
    '{{SIGNING_CLASS}}' = $signingClass
    '{{SIGNING_NOTE}}'  = $signingNote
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

$setupRelative = $null
if (-not $SkipSetup) { $setupRelative = "downloads/$siteSetupName" }
$defaultZip = $archZips | Where-Object { $_.Id -eq 'x64' } | Select-Object -First 1
$versionInfo = [ordered]@{
    product             = 'SecLite'
    version             = $Version
    beta                = $true
    builtUtc            = $builtStamp
    architectures       = @('x64', 'x86', 'ARM64', 'ARM32')
    defaultArchitecture = 'x64'
    setup               = $setupRelative
    setupSha            = $setupHash
    portable            = "downloads/$($defaultZip.Name)"
    portableSha         = $defaultZip.Sha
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

Write-Host ''
Write-Host '  Build complete.' -ForegroundColor Green
Write-Host ''
Write-Host ('   Portable : {0}' -f $zipPath)
Write-Host ('   Setup    : {0}' -f $setupExePath)
Write-Host ('   Site     : {0}' -f (Join-Path $siteRoot 'index.html'))
Write-Host ''
Write-Host ('   ZIP SHA-256      : {0}' -f $zipHash)
foreach ($archZip in $archZips) {
    Write-Host ('   {0,-5} ZIP         : {1}' -f $archZip.Id, $archZip.Sha)
}
if (-not $SkipSetup) {
    Write-Host ('   Setup SHA-256    : {0}' -f $setupHash)
    Write-Host ('   Signing          : {0}' -f $(if ($signingClass -eq 'ok') { 'signed' } else { 'unsigned' }))
}
Write-Host ''

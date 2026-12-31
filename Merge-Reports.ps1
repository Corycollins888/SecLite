param([string[]]$Paths, [string]$OutPath = '.\merged-report.csv')
$rows = @()
$seen = @{}
$skipped = 0
foreach ($p in $Paths) {
    $files = if (Test-Path $p -PathType Container) { Get-ChildItem $p -Filter 'seclite-*.json' } else { Get-Item $p -ErrorAction SilentlyContinue }
    foreach ($f in $files) {
        $skipReason = $null
        try {
            $d = Get-Content $f.FullName -Raw | ConvertFrom-Json
            if (-not $d.score -and $d.score -ne 0) { $skipReason = 'missing score' }
            $sid = $d.meta.ScanId
            if (-not $skipReason -and $sid -and $seen.ContainsKey($sid)) { $skipReason = 'duplicate scanId' }
            if (-not $skipReason) {
                if ($sid) { $seen[$sid] = $true }
                $rows += [pscustomobject]@{
                    Host      = $d.meta.Hostname
                    Scanned   = $d.meta.ScanTime
                    Profile   = $d.meta.Profile
                    Score     = $d.score
                    Coverage  = $d.coverage
                    Fail      = @($d.findings | Where-Object { $_.Status -eq 'Fail' }).Count
                    Warn      = @($d.findings | Where-Object { $_.Status -eq 'Warn' }).Count
                    Unknown   = @($d.findings | Where-Object { $_.Status -eq 'Unknown' }).Count
                }
            }
        } catch {
            $skipReason = 'corrupt/invalid JSON'
        }
        if ($skipReason) {
            $skipped++
            Write-Warning ("Skipped " + $f.Name + ": " + $skipReason)
        }
    }
}
$rows | Export-Csv -Path $OutPath -NoTypeInformation
Write-Host ("Merged " + $rows.Count + " reports, skipped " + $skipped + " -> " + $OutPath)
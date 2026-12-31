Describe 'SecLite - Get-Context' {
    BeforeAll {
        . "$PSScriptRoot\..\SecLite.ps1"
        $script:Findings.Clear()
        $script:ctx = Get-Context
    }

    It 'returns a hashtable' {
        $script:ctx.GetType().Name | Should Be 'Hashtable'
    }

    It 'contains expected context keys' {
        $expectedKeys = 'Admin', 'OS', 'CS', 'BIOS', 'Disks', 'Edition', 'Defender', 'MpPref', 'AV', 'Firewall', 'Users', 'Admins', 'PwPolicy', 'SmbServer', 'Smb1Driver', 'LastUpdateSuccess', 'Listeners', 'ListenersOk', 'Hotfix', 'Services', 'Startup', 'SecureBoot', 'VBS', 'Tpm', 'BitLocker', 'RdpDeny', 'Smb1', 'Smb1Client', 'Uac', 'AutoLogon', 'LmCompat', 'Llmnr', 'ScriptBlockLog', 'SmartScreen', 'SmartScreenPolicy', 'PendingReboot'
        foreach ($key in $expectedKeys) {
            $script:ctx.Contains($key) | Should Be $true
        }
    }

    It 'Admin is a boolean' {
        $script:ctx.Admin.GetType().Name | Should Be 'Boolean'
    }

    It 'Listeners is an array' {
        $script:ctx.Listeners.GetType().Name | Should Be 'Object[]'
    }

    It 'Hotfix is an array' {
        $script:ctx.Hotfix.GetType().Name | Should Be 'Object[]'
    }
}

Describe 'SecLite - Get-Score' {
    BeforeAll {
        . "$PSScriptRoot\..\SecLite.ps1"
        $script:Findings.Clear()
        $script:ctx = Get-Context
        Invoke-Checks -c $script:ctx
        Complete-Findings -Config $script:Config
    }

    It 'returns a score between 0 and 100' {
        $score = Get-Score -Findings $script:Findings
        (0 -le $score -and $score -le 100) | Should Be $true
    }

    It 'returns an integer' {
        $score = Get-Score -Findings $script:Findings
        $score.GetType().Name | Should Be 'Int32'
    }
}

Describe 'SecLite - Findings structure' {
    BeforeAll {
        . "$PSScriptRoot\..\SecLite.ps1"
        $script:Findings.Clear()
        $script:ctx = Get-Context
        Invoke-Checks -c $script:ctx
        Complete-Findings -Config $script:Config
    }

    It 'produces exactly 40 findings' {
        $script:Findings.Count | Should Be 40
    }

    It 'each finding has required fields' {
        $requiredFields = 'Id', 'Category', 'Title', 'Severity', 'Status', 'Evidence', 'Why', 'Fix'
        foreach ($f in $script:Findings) {
            foreach ($field in $requiredFields) {
                $f.PSObject.Properties.Name -contains $field | Should Be $true
            }
        }
    }

    It 'each finding has a valid status' {
        $validStatuses = 'Pass', 'Warn', 'Fail', 'Info', 'Unknown'
        foreach ($f in $script:Findings) {
            ($validStatuses -contains $f.Status) | Should Be $true
        }
    }

    It 'each finding has a valid severity' {
        $validSeverities = 'Critical', 'High', 'Medium', 'Low'
        foreach ($f in $script:Findings) {
            ($validSeverities -contains $f.Severity) | Should Be $true
        }
    }

    It 'finding IDs follow the expected pattern' {
        foreach ($f in $script:Findings) {
            $f.Id | Should Match '^[A-Z]{2,3}-\d{3}$'
        }
    }
}

Describe 'SecLite - Compare-Baseline' {
    BeforeAll {
        . "$PSScriptRoot\..\SecLite.ps1"
    }

    It 'returns null for missing file' {
        $result = Compare-Baseline -BaselinePath 'C:\nonexistent\baseline.json' -CurrentFindings @() -CurrentScore 50
        $result | Should Be $null
    }

    It 'returns null for invalid JSON' {
        $temp = [System.IO.Path]::GetTempFileName()
        Set-Content -Path $temp -Value 'not valid json'
        $result = Compare-Baseline -BaselinePath $temp -CurrentFindings @() -CurrentScore 50
        $result | Should Be $null
        Remove-Item -Path $temp -Force
    }

    It 'detects no changes when findings match baseline' {
        $temp = [System.IO.Path]::GetTempFileName()
        $baseline = [pscustomobject]@{
            score = 50
            findings = @(
                [pscustomobject]@{ Id = 'OS-001'; Status = 'Fail' }
                [pscustomobject]@{ Id = 'AV-001'; Status = 'Pass' }
            )
        }
        $baseline | ConvertTo-Json | Set-Content -Path $temp

        $current = @(
            [pscustomobject]@{ Id = 'OS-001'; Status = 'Fail' }
            [pscustomobject]@{ Id = 'AV-001'; Status = 'Pass' }
        )
        $result = Compare-Baseline -BaselinePath $temp -CurrentFindings $current -CurrentScore 50

        $result.Improved.Count | Should Be 0
        $result.Regressed.Count | Should Be 0
        $result.NewUnknown.Count | Should Be 0
        $result.ResolvedUnknown.Count | Should Be 0
        $result.ScoreDelta | Should Be 0

        Remove-Item -Path $temp -Force
    }

    It 'detects improved controls' {
        $temp = [System.IO.Path]::GetTempFileName()
        $baseline = [pscustomobject]@{
            score = 40
            findings = @(
                [pscustomobject]@{ Id = 'OS-001'; Status = 'Fail' }
                [pscustomobject]@{ Id = 'AV-001'; Status = 'Pass' }
            )
        }
        $baseline | ConvertTo-Json | Set-Content -Path $temp

        $current = @(
            [pscustomobject]@{ Id = 'OS-001'; Status = 'Pass' }
            [pscustomobject]@{ Id = 'AV-001'; Status = 'Pass' }
        )
        $result = Compare-Baseline -BaselinePath $temp -CurrentFindings $current -CurrentScore 60

        $result.Improved.Count | Should Be 1
        $result.Improved[0].Id | Should Be 'OS-001'
        $result.Regressed.Count | Should Be 0
        $result.ScoreDelta | Should Be 20

        Remove-Item -Path $temp -Force
    }

    It 'detects regressed controls' {
        $temp = [System.IO.Path]::GetTempFileName()
        $baseline = [pscustomobject]@{
            score = 60
            findings = @(
                [pscustomobject]@{ Id = 'OS-001'; Status = 'Pass' }
                [pscustomobject]@{ Id = 'AV-001'; Status = 'Pass' }
            )
        }
        $baseline | ConvertTo-Json | Set-Content -Path $temp

        $current = @(
            [pscustomobject]@{ Id = 'OS-001'; Status = 'Fail' }
            [pscustomobject]@{ Id = 'AV-001'; Status = 'Pass' }
        )
        $result = Compare-Baseline -BaselinePath $temp -CurrentFindings $current -CurrentScore 40

        $result.Regressed.Count | Should Be 1
        $result.Regressed[0].Id | Should Be 'OS-001'
        $result.Improved.Count | Should Be 0
        $result.ScoreDelta | Should Be -20

        Remove-Item -Path $temp -Force
    }

    It 'detects new unknown controls' {
        $temp = [System.IO.Path]::GetTempFileName()
        $baseline = [pscustomobject]@{
            score = 50
            findings = @(
                [pscustomobject]@{ Id = 'OS-001'; Status = 'Pass' }
            )
        }
        $baseline | ConvertTo-Json | Set-Content -Path $temp

        $current = @(
            [pscustomobject]@{ Id = 'OS-001'; Status = 'Pass' }
            [pscustomobject]@{ Id = 'AV-001'; Status = 'Unknown' }
        )
        $result = Compare-Baseline -BaselinePath $temp -CurrentFindings $current -CurrentScore 50

        $result.NewUnknown.Count | Should Be 1
        $result.NewUnknown[0].Id | Should Be 'AV-001'

        Remove-Item -Path $temp -Force
    }

    It 'detects resolved unknown controls' {
        $temp = [System.IO.Path]::GetTempFileName()
        $baseline = [pscustomobject]@{
            score = 40
            findings = @(
                [pscustomobject]@{ Id = 'OS-001'; Status = 'Unknown' }
            )
        }
        $baseline | ConvertTo-Json | Set-Content -Path $temp

        $current = @(
            [pscustomobject]@{ Id = 'OS-001'; Status = 'Pass' }
        )
        $result = Compare-Baseline -BaselinePath $temp -CurrentFindings $current -CurrentScore 60

        $result.ResolvedUnknown.Count | Should Be 1
        $result.ResolvedUnknown[0].Id | Should Be 'OS-001'

        Remove-Item -Path $temp -Force
    }
}

Describe 'SecLite - Dot-source guard' {
    It 'dot-sourcing does not run Main' {
        $output = . "$PSScriptRoot\..\SecLite.ps1" 2>&1 | Out-String
        ($output -notcontains 'collecting local security configuration') | Should Be $true
    }
}
Describe 'SecLite - Merge-Reports' {
    It 'skips corrupt JSON' {
        $dir = Join-Path $env:TEMP 'mrt'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        Remove-Item (Join-Path $dir 'seclite-*.json') -Force -ErrorAction SilentlyContinue
        Set-Content (Join-Path $dir 'seclite-bad.json') '{not json'
        Set-Content (Join-Path $dir 'seclite-good.json') '{"score":50,"meta":{"Hostname":"h","ScanTime":"2026-01-01 10:00:00","ScanId":"abc"},"findings":[]}'
        $out = Join-Path $dir 'out.csv'
        & (Join-Path $PSScriptRoot '..\Merge-Reports.ps1') -Paths $dir -OutPath $out 2>&1 | Out-Null
        @(Import-Csv $out).Count | Should Be 1
    }
}

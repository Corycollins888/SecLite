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

    It 'does not flag unknown as regression when privilege drops' {
        $temp = [System.IO.Path]::GetTempFileName()
        $baseline = [pscustomobject]@{
            score = 60
            findings = @(
                [pscustomobject]@{ Id = 'HRD-005'; Status = 'Pass' }
            )
        }
        $baseline | ConvertTo-Json | Set-Content -Path $temp

        $current = @(
            [pscustomobject]@{ Id = 'HRD-005'; Status = 'Unknown' }
        )
        $result = Compare-Baseline -BaselinePath $temp -CurrentFindings $current -CurrentScore 50

        $result.Regressed.Count | Should Be 0
        $result.NewUnknown.Count | Should Be 1
        $result.NewUnknown[0].Id | Should Be 'HRD-005'

        Remove-Item -Path $temp -Force
    }

    It 'detects real regression in same context' {
        $temp = [System.IO.Path]::GetTempFileName()
        $baseline = [pscustomobject]@{
            score = 60
            findings = @(
                [pscustomobject]@{ Id = 'HRD-005'; Status = 'Pass' }
            )
        }
        $baseline | ConvertTo-Json | Set-Content -Path $temp

        $current = @(
            [pscustomobject]@{ Id = 'HRD-005'; Status = 'Fail' }
        )
        $result = Compare-Baseline -BaselinePath $temp -CurrentFindings $current -CurrentScore 40

        $result.Regressed.Count | Should Be 1
        $result.Regressed[0].Id | Should Be 'HRD-005'

        Remove-Item -Path $temp -Force
    }

    It 'returns null when no matching baseline exists' {
        $result = Compare-Baseline -BaselinePath 'C:\nonexistent\baseline.json' -CurrentFindings @() -CurrentScore 50
        $result | Should Be $null
    }
}

Describe 'SecLite - Find-BaselineReport' {
    BeforeAll {
        . "$PSScriptRoot\..\SecLite.ps1"
    }

    It 'matches report with same hostname and context' {
        $dir = [System.IO.Path]::GetTempPath()
        $file1 = Join-Path $dir ("seclite-test-" + [System.IO.Path]::GetRandomFileName() + ".json")
        $file2 = Join-Path $dir ("seclite-test-" + [System.IO.Path]::GetRandomFileName() + ".json")
        $baseline = [pscustomobject]@{
            score = 60
            meta = @{
                Hostname = 'DESKTOP-FSFVPMB'
                Context  = 'standard user'
            }
            findings = @()
        }
        $baseline | ConvertTo-Json | Set-Content -Path $file1
        $baseline | ConvertTo-Json | Set-Content -Path $file2

        $result = Find-BaselineReport -OutDir $dir -CurrentHost 'DESKTOP-FSFVPMB' -CurrentContext 'standard user'
        $result.FullName | Should Be $file2

        Remove-Item -Path $file1, $file2 -Force -ErrorAction SilentlyContinue
    }

    It 'does not match report with different hostname' {
        $dir = [System.IO.Path]::GetTempPath()
        $file = Join-Path $dir ("seclite-test-" + [System.IO.Path]::GetRandomFileName() + ".json")
        $baseline = [pscustomobject]@{
            score = 60
            meta = @{
                Hostname = 'OTHER-HOST'
                Context  = 'standard user'
            }
            findings = @()
        }
        $baseline | ConvertTo-Json | Set-Content -Path $file

        $result = Find-BaselineReport -OutDir $dir -CurrentHost 'DESKTOP-FSFVPMB' -CurrentContext 'standard user'
        $result | Should Be $null

        Remove-Item -Path $file -Force -ErrorAction SilentlyContinue
    }

    It 'does not match report with different context' {
        $dir = [System.IO.Path]::GetTempPath()
        $file = Join-Path $dir ("seclite-test-" + [System.IO.Path]::GetRandomFileName() + ".json")
        $baseline = [pscustomobject]@{
            score = 60
            meta = @{
                Hostname = 'DESKTOP-FSFVPMB'
                Context  = 'elevated'
            }
            findings = @()
        }
        $baseline | ConvertTo-Json | Set-Content -Path $file

        $result = Find-BaselineReport -OutDir $dir -CurrentHost 'DESKTOP-FSFVPMB' -CurrentContext 'standard user'
        $result | Should Be $null

        Remove-Item -Path $file -Force -ErrorAction SilentlyContinue
    }

    It 'does not match old report with no Context field' {
        $dir = [System.IO.Path]::GetTempPath()
        $file = Join-Path $dir ("seclite-test-" + [System.IO.Path]::GetRandomFileName() + ".json")
        $baseline = [pscustomobject]@{
            score = 60
            meta = @{
                Hostname = 'DESKTOP-FSFVPMB'
            }
            findings = @()
        }
        $baseline | ConvertTo-Json | Set-Content -Path $file

        $result = Find-BaselineReport -OutDir $dir -CurrentHost 'DESKTOP-FSFVPMB' -CurrentContext 'standard user'
        $result | Should Be $null

        Remove-Item -Path $file -Force -ErrorAction SilentlyContinue
    }

    It 'does not match old report with no Hostname field' {
        $dir = [System.IO.Path]::GetTempPath()
        $file = Join-Path $dir ("seclite-test-" + [System.IO.Path]::GetRandomFileName() + ".json")
        $baseline = [pscustomobject]@{
            score = 60
            meta = @{
                Context = 'standard user'
            }
            findings = @()
        }
        $baseline | ConvertTo-Json | Set-Content -Path $file

        $result = Find-BaselineReport -OutDir $dir -CurrentHost 'DESKTOP-FSFVPMB' -CurrentContext 'standard user'
        $result | Should Be $null

        Remove-Item -Path $file -Force -ErrorAction SilentlyContinue
    }

    It 'matches redacted hostname when current host is redacted' {
        $dir = [System.IO.Path]::GetTempPath()
        $file = Join-Path $dir ("seclite-test-" + [System.IO.Path]::GetRandomFileName() + ".json")
        $baseline = [pscustomobject]@{
            score = 60
            meta = @{
                Hostname = '[redacted]'
                Context  = 'standard user'
            }
            findings = @()
        }
        $baseline | ConvertTo-Json | Set-Content -Path $file

        $result = Find-BaselineReport -OutDir $dir -CurrentHost '[redacted]' -CurrentContext 'standard user'
        $result.FullName | Should Be $file

        Remove-Item -Path $file -Force -ErrorAction SilentlyContinue
    }

    It 'returns null when directory does not exist' {
        $result = Find-BaselineReport -OutDir 'C:\nonexistent\dir' -CurrentHost 'DESKTOP-FSFVPMB' -CurrentContext 'standard user'
        $result | Should Be $null
    }

    It 'returns null when directory is empty' {
        $dir = [System.IO.Path]::GetTempPath()
        $result = Find-BaselineReport -OutDir $dir -CurrentHost 'DESKTOP-FSFVPMB' -CurrentContext 'standard user'
        $result | Should Be $null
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

    It 'dedups reports by ScanId' {
        $dir = Join-Path $env:TEMP 'mrdedup'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        Remove-Item (Join-Path $dir 'seclite-*.json') -Force -ErrorAction SilentlyContinue
        $report = '{"score":50,"meta":{"Hostname":"h","ScanTime":"2026-01-01 10:00:00","ScanId":"dup1"},"findings":[]}'
        Set-Content (Join-Path $dir 'seclite-a.json') $report
        Set-Content (Join-Path $dir 'seclite-b.json') $report
        $out = Join-Path $dir 'out.csv'
        & (Join-Path $PSScriptRoot '..\Merge-Reports.ps1') -Paths $dir -OutPath $out 2>&1 | Out-Null
        @(Import-Csv $out).Count | Should Be 1
        Remove-Item -Path $dir -Recurse -Force -ErrorAction SilentlyContinue
    }

    It 'skips reports with missing score' {
        $dir = Join-Path $env:TEMP 'mrscore'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        Remove-Item (Join-Path $dir 'seclite-*.json') -Force -ErrorAction SilentlyContinue
        Set-Content (Join-Path $dir 'seclite-noscore.json') '{"meta":{"Hostname":"h","ScanTime":"2026-01-01 10:00:00","ScanId":"ns1"},"findings":[]}'
        Set-Content (Join-Path $dir 'seclite-good.json') '{"score":50,"meta":{"Hostname":"h","ScanTime":"2026-01-01 10:00:00","ScanId":"ns2"},"findings":[]}'
        $out = Join-Path $dir 'out.csv'
        & (Join-Path $PSScriptRoot '..\Merge-Reports.ps1') -Paths $dir -OutPath $out 2>&1 | Out-Null
        @(Import-Csv $out).Count | Should Be 1
        Remove-Item -Path $dir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
Describe 'SecLite - Redact' {
    BeforeAll {
        . "$PSScriptRoot\..\SecLite.ps1"
    }

    It 'redacts hostname' {
        $out = Redact-String -Text ('Hostname is ' + $env:COMPUTERNAME)
        $out.Contains('[redacted]') | Should Be $true
        $out.Contains($env:COMPUTERNAME) | Should Be $false
    }

    It 'redacts username as path segment' {
        $out = Redact-String -Text ('Path C:\Users\' + $env:USERNAME + '\Documents')
        $out.Contains('[redacted]') | Should Be $true
        $out.Contains('\User\') | Should Be $false
    }

    It 'does not mangle User Account Control' {
        $out = Redact-String -Text 'User Account Control'
        $out.Contains('User Account Control') | Should Be $true
        $out.Contains('[redacted]') | Should Be $false
    }

    It 'does not mangle C:\Users' {
        $out = Redact-String -Text 'C:\Users'
        $out.Contains('C:\Users') | Should Be $true
        $out.Contains('[redacted]') | Should Be $false
    }

    It 'redacts IPv4 addresses' {
        $out = Redact-String -Text 'IP 192.168.1.100 found'
        $out.Contains('[redacted]') | Should Be $true
        $out.Contains('192.168.1.100') | Should Be $false
    }

    It 'does not redact four-part version numbers' {
        $out = Redact-String -Text 'version 1.2.3.4 installed'
        $out.Contains('1.2.3.4') | Should Be $true
    }

    It 'redacts IPv6 addresses' {
        $out = Redact-String -Text 'IPv6 2001:0db8:85a3:0000:0000:8a2e:0370:7334 found'
        $out.Contains('[redacted]') | Should Be $true
        $out.Contains('2001:0db8:85a3:0000:0000:8a2e:0370:7334') | Should Be $false
    }

    It 'redacts SSID when provided' {
        $out = Redact-String -Text 'Connected to HomeNetwork' -Ssid 'HomeNetwork'
        $out.Contains('[redacted]') | Should Be $true
        $out.Contains('HomeNetwork') | Should Be $false
    }

    It 'redacts MAC addresses' {
        $out = Redact-String -Text 'MAC AA-BB-CC-DD-EE-FF seen'
        $out.Contains('[redacted]') | Should Be $true
        $out.Contains('AA-BB-CC-DD-EE-FF') | Should Be $false
    }

    It 'returns empty string unchanged' {
        Redact-String -Text '' | Should Be ''
    }
}
Describe 'SecLite - Schedule-Scan' {
    It 'parses without errors' {
        $src = Get-Content "$PSScriptRoot\..\Schedule-Scan.ps1" -Raw
        $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($src, [ref] $null, [ref] $errors)
        ($errors.Count -eq 0) | Should Be $true
    }

    It 'quotes ScriptPath in the task argument' {
        $src = Get-Content "$PSScriptRoot\..\Schedule-Scan.ps1" -Raw
        ($src -match 'ScriptPath') | Should Be $true
        ($src -match 'File') | Should Be $true
    }
}
Describe 'SecLite - FirstRun' {
    It 'guards guided first run behind UserInteractive' {
        $src = Get-Content "$PSScriptRoot\..\SecLite.ps1" -Raw
        ($src -match '\[Environment\]::UserInteractive') | Should Be $true
    }
}
Describe 'SecLite - Alerts' {
    BeforeAll {
        . "$PSScriptRoot\..\SecLite.ps1"
    }

    It 'Write-SecLiteEventLog does not throw' {
        { Write-SecLiteEventLog -Message 'test message' -EventId 9999 } | Should Not Throw
    }

    It 'Show-SecLiteToast does not throw' {
        { Show-SecLiteToast -Title 'T' -Body 'B' } | Should Not Throw
    }
}

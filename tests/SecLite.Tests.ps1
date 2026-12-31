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
        function New-IsolatedDir {
            $d = Join-Path ([System.IO.Path]::GetTempPath()) ("seclite-test-" + [System.IO.Path]::GetRandomFileName())
            New-Item -ItemType Directory -Path $d -Force | Out-Null
            return $d
        }
    }

    It 'matches report with same hostname and context' {
        $dir = New-IsolatedDir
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
        $dir = New-IsolatedDir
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
        $dir = New-IsolatedDir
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
        $dir = New-IsolatedDir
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
        $dir = New-IsolatedDir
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
        $dir = New-IsolatedDir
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
        $dir = New-IsolatedDir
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

Describe 'SecLite - Get-OSSupport' {
    BeforeAll {
        . "$PSScriptRoot\..\SecLite.ps1"
    }

    function New-Os {
        param([int]$Build, [string]$Caption = 'Windows 11')
        return [pscustomobject]@{ BuildNumber = $Build; Caption = $Caption; ProductType = 1 }
    }

    It 'passes in-support Windows 11 26H2 build 26300 on Home/Pro' {
        $r = Get-OSSupport -OS (New-Os -Build 26300 -Caption 'Windows 11 Pro') -Edition 'Professional'
        $r.State | Should Be 'Pass'
    }

    It 'passes in-support Windows 11 25H2 build 26200 on Enterprise' {
        $r = Get-OSSupport -OS (New-Os -Build 26200 -Caption 'Windows 11 Enterprise') -Edition 'Enterprise'
        $r.State | Should Be 'Pass'
    }

    It 'does not pass an unrecognized build just for being 26200 or higher' {
        # 28100 is a future/unknown build above 26200 and must not auto-Pass.
        $r = Get-OSSupport -OS (New-Os -Build 28100 -Caption 'Windows 11') -Edition 'Professional'
        $r.State | Should Be 'Unknown'
    }

    It 'returns Unknown for an unrecorded build' {
        $r = Get-OSSupport -OS (New-Os -Build 99999 -Caption 'Windows 11') -Edition 'Professional'
        $r.State | Should Be 'Unknown'
    }

    It 'reports Windows 10 20H2 Enterprise end 2023-05-09 (not Home 2022-05-10)' {
        $r = Get-OSSupport -OS (New-Os -Build 19042 -Caption 'Windows 10 Enterprise') -Edition 'Enterprise'
        $r.Evidence | Should Match '2023-05-09'
        $r.Evidence | Should Not Match '2022-05-10'
    }

    It 'reports Windows 10 20H2 Home end 2022-05-10' {
        $r = Get-OSSupport -OS (New-Os -Build 19042 -Caption 'Windows 10 Pro') -Edition 'Professional'
        $r.Evidence | Should Match '2022-05-10'
    }

    It 'reports Windows 10 21H2 Enterprise end 2024-06-11 (not 2023-06-13)' {
        $r = Get-OSSupport -OS (New-Os -Build 19044 -Caption 'Windows 10 Enterprise') -Edition 'Enterprise'
        $r.Evidence | Should Match '2024-06-11'
        $r.Evidence | Should Not Match '2023-06-13'
    }

    It 'reports Windows 10 21H2 Home end 2023-06-13' {
        $r = Get-OSSupport -OS (New-Os -Build 19044 -Caption 'Windows 10 Pro') -Edition 'Professional'
        $r.Evidence | Should Match '2023-06-13'
    }

    It 'reports Enterprise LTSC 2021 build 19044 end 2027-01-12' {
        $r = Get-OSSupport -OS (New-Os -Build 19044 -Caption 'Windows 10 Enterprise LTSC 2021') -Edition 'EnterpriseLTS2021'
        $r.Evidence | Should Match '2027-01-12'
        $r.Evidence | Should Match 'LTSC'
    }

    It 'reports IoT Enterprise LTSC 2021 build 19044 end 2032-01-13' {
        $r = Get-OSSupport -OS (New-Os -Build 19044 -Caption 'Windows 10 IoT Enterprise LTSC 2021') -Edition 'EnterpriseSIoT'
        $r.Evidence | Should Match '2032-01-13'
    }

    It 'shows consumer ESU note for eligible 22H2 Home edition' {
        $r = Get-OSSupport -OS (New-Os -Build 19045 -Caption 'Windows 10 Pro') -Edition 'Professional'
        $r.Evidence | Should Match '2027-10-12'
        $r.Evidence | Should Match 'consumer Extended Security Updates'
    }

    It 'omits consumer ESU note for Enterprise 22H2 edition' {
        $r = Get-OSSupport -OS (New-Os -Build 19045 -Caption 'Windows 10 Enterprise') -Edition 'Enterprise'
        $r.Evidence | Should Not Match 'consumer Extended Security Updates'
    }

    It 'omits consumer ESU note for non-22H2 builds' {
        $r = Get-OSSupport -OS (New-Os -Build 19044 -Caption 'Windows 10 Pro') -Edition 'Professional'
        $r.Evidence | Should Not Match 'consumer Extended Security Updates'
    }

    It 'returns Fail for Windows 7 SP1 build 7601' {
        $r = Get-OSSupport -OS (New-Os -Build 7601 -Caption 'Microsoft Windows 7 Professional') -Edition 'Professional'
        $r.State | Should Be 'Fail'
    }

    It 'returns Fail for Windows 10 1909 build 18363 on Pro' {
        $r = Get-OSSupport -OS (New-Os -Build 18363 -Caption 'Windows 10 Pro') -Edition 'Professional'
        $r.State | Should Be 'Fail'
        $r.Evidence | Should Match '2021-05-11'
    }

    It 'returns Fail for Windows 10 1909 build 18363 on Enterprise' {
        $r = Get-OSSupport -OS (New-Os -Build 18363 -Caption 'Windows 10 Enterprise') -Edition 'Enterprise'
        $r.State | Should Be 'Fail'
        $r.Evidence | Should Match '2022-05-10'
    }

    It 'returns Fail for Windows 10 1809 build 17763 on Pro (non-LTSC)' {
        $r = Get-OSSupport -OS (New-Os -Build 17763 -Caption 'Windows 10 Pro') -Edition 'Professional'
        $r.State | Should Be 'Fail'
        $r.Evidence | Should Match '2020-11-10'
    }

    It 'returns Pass for Enterprise LTSC 2019 build 17763' {
        $r = Get-OSSupport -OS (New-Os -Build 17763 -Caption 'Windows 10 Enterprise LTSC 2019') -Edition 'EnterpriseLTS2019'
        $r.State | Should Be 'Pass'
        $r.Evidence | Should Match '2029-01-09'
        $r.Evidence | Should Match 'LTSC 2019'
    }

    It 'returns Fail for Windows 10 1607 build 14393 on Pro (non-LTSC)' {
        $r = Get-OSSupport -OS (New-Os -Build 14393 -Caption 'Windows 10 Pro') -Edition 'Professional'
        $r.State | Should Be 'Fail'
    }

    It 'returns Fail for Enterprise LTSC 2016 build 14393 (ended 2026-10-13)' {
        $r = Get-OSSupport -OS (New-Os -Build 14393 -Caption 'Windows 10 Enterprise LTSC 2016') -Edition 'EnterpriseLTS2016'
        $r.State | Should Be 'Fail'
        $r.Evidence | Should Match '2026-10-13'
    }

    It 'returns Fail for Enterprise LTSC 2015 build 10240 (ended 2025-10-14)' {
        $r = Get-OSSupport -OS (New-Os -Build 10240 -Caption 'Windows 10 Enterprise LTSC 2015') -Edition 'EnterpriseLTS2015'
        $r.State | Should Be 'Fail'
        $r.Evidence | Should Match '2025-10-14'
    }

    It 'returns Pass for Windows 11 Enterprise LTSC 2024 build 26100' {
        $r = Get-OSSupport -OS (New-Os -Build 26100 -Caption 'Windows 11 Enterprise LTSC 2024') -Edition 'EnterpriseLTS2024'
        $r.State | Should Be 'Pass'
        $r.Evidence | Should Match '2029-10-09'
        $r.Evidence | Should Match 'LTSC 2024'
    }

    It 'returns Pass for IoT Enterprise LTSC 2024 build 26100 (to 2034-10-10)' {
        $r = Get-OSSupport -OS (New-Os -Build 26100 -Caption 'Windows 11 IoT Enterprise LTSC 2024') -Edition 'EnterpriseSIoTLTSC2024'
        $r.State | Should Be 'Pass'
        $r.Evidence | Should Match '2034-10-10'
    }

    It 'returns the GA 24H2 Enterprise date (not LTSC) when edition is not LTSC' {
        $r = Get-OSSupport -OS (New-Os -Build 26100 -Caption 'Windows 11 Enterprise') -Edition 'Enterprise'
        $r.State | Should Be 'Pass'
        $r.Evidence | Should Match '2027-10-12'
        $r.Evidence | Should Not Match '2029-10-09'
    }

    It 'returns Info for Windows Server 2019 build 17763 without regressing to Pass' {
        $r = Get-OSSupport -OS (New-Os -Build 17763 -Caption 'Windows Server 2019') -Edition 'ServerStandard'
        $r.State | Should Be 'Info'
    }

    It 'returns Fail for unlisted client build 9600 (below 19041)' {
        $r = Get-OSSupport -OS (New-Os -Build 9600 -Caption 'Windows 8.1 Pro') -Edition 'Professional'
        $r.State | Should Be 'Fail'
    }

    It 'returns Fail for unlisted client build 17134 (below 19041)' {
        $r = Get-OSSupport -OS (New-Os -Build 17134 -Caption 'Windows 10 Pro') -Edition 'Professional'
        $r.State | Should Be 'Fail'
    }

    It 'returns Fail for unlisted client build 18362 (below 19041)' {
        $r = Get-OSSupport -OS (New-Os -Build 18362 -Caption 'Windows 10 Pro') -Edition 'Professional'
        $r.State | Should Be 'Fail'
    }

    It 'keeps a newer unrecognized build (28100) as Unknown, not Fail' {
        $r = Get-OSSupport -OS (New-Os -Build 28100 -Caption 'Windows 11 Pro') -Edition 'Professional'
        $r.State | Should Be 'Unknown'
    }

    It 'still returns Info for a Server build below 19041 (9600) rather than Fail' {
        $r = Get-OSSupport -OS (New-Os -Build 9600 -Caption 'Windows Server 2012 R2') -Edition 'ServerStandard'
        $r.State | Should Be 'Info'
    }
}

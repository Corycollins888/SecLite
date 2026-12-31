param([string]$Time = '03:00', [string]$ScriptPath)
if (-not $ScriptPath) { $ScriptPath = Join-Path $PSScriptRoot 'SecLite.ps1' }
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$ScriptPath`" -Quiet"
$trigger = New-ScheduledTaskTrigger -Daily -At $Time
Register-ScheduledTask -TaskName 'SecLite Daily Scan' -Action $action -Trigger $trigger -Force | Out-Null
Write-Host "Scheduled daily scan at $Time"
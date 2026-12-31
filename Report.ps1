<#
    Report.ps1 - HTML report renderer for SecLite.
    Dot-sourced by SecLite.ps1. Produces a single self-contained HTML file.
#>

function ConvertTo-HtmlText {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    $Text.Replace('&', '&amp;').Replace('<', '&lt;').Replace('>', '&gt;').Replace('"', '&quot;')
}

$script:SevRank = @{ Critical = 0; High = 1; Medium = 2; Low = 3 }

function Get-ScoreVerdict {
    param([int]$Score)
    if ($Score -ge 90) { return @('Excellent', 'This machine meets a solid baseline. Keep it patched and re-run monthly.') }
    if ($Score -ge 75) { return @('Good', 'Broadly sound. The failures below are worth fixing but are not urgent.') }
    if ($Score -ge 55) { return @('At risk', 'Meaningful gaps. A single phish or a stolen machine would likely become an incident.') }
    if ($Score -ge 35) { return @('Poor', 'Several high-impact controls are missing. Treat the Critical and High items as this week''s work.') }
    return @('Critical', 'This machine is not defensible in its current state. Work the list top to bottom.')
}

function Get-UseClass {
    param([int]$Percent)
    if ($Percent -ge 90) { return 'hot' }
    if ($Percent -ge 75) { return 'warm' }
    return ''
}

function Get-ToneClass {
    param([int]$Percent, [switch]$HigherIsBetter)
    if ($HigherIsBetter) {
        if ($Percent -ge 90) { return 'safe' }
        if ($Percent -ge 75) { return 'watch' }
        if ($Percent -ge 60) { return 'act' }
        return 'crit'
    }
    if ($Percent -ge 90) { return 'crit' }
    if ($Percent -ge 80) { return 'act' }
    if ($Percent -ge 60) { return 'watch' }
    return 'safe'
}

function New-SecLiteReport {
    param(
        [object[]]$Findings,
        [hashtable]$Meta,
        [int]$Score,
        [hashtable]$Telemetry,
        [string]$IconDataUri,
        [object[]]$History
    )

    $verdict = Get-ScoreVerdict -Score $Score
    $grade = $verdict[0]
    $gradeText = $verdict[1]

    # load optional framework mapping (updatable, never invented)
    $frameworkMap = @{}
    $fwPath = Join-Path $PSScriptRoot 'frameworks.json'
    if (Test-Path $fwPath) {
        try { $fw = Get-Content $fwPath -Raw | ConvertFrom-Json
            foreach ($p in $fw.PSObject.Properties) { $frameworkMap[$p.Name] = $p.Value }
        } catch { }
    }

    $scanShort = [string]$Meta.ScanId
    if ($scanShort.Length -gt 8) { $scanShort = $scanShort.Substring(0, 8) }

    $contextShort = [string]$Meta.Context
    $parenAt = $contextShort.IndexOf('(')
    if ($parenAt -gt 0) { $contextShort = $contextShort.Substring(0, $parenAt).Trim() }

    $total = $Findings.Count
    $counts = @{ Critical = 0; High = 0; Medium = 0; Low = 0 }
    $status = @{ Pass = 0; Warn = 0; Fail = 0; Info = 0; Unknown = 0 }
    foreach ($f in $Findings) {
        if ($counts.ContainsKey($f.Severity)) { $counts[$f.Severity]++ }
        if ($status.ContainsKey($f.Status)) { $status[$f.Status]++ }
    }

    $coveragePct = [int]$Meta.Coverage
    $covTone = Get-ToneClass -Percent $coveragePct -HigherIsBetter
    $covDot = @{ safe = 'p'; watch = 'm'; act = 'h'; crit = 'c' }[$covTone]
    $toneWord = @{ safe = 'Safe'; watch = 'Watch'; act = 'Act now'; crit = 'Critical' }

    $categoryOrder = @(
        'OS & Patching'
        'Accounts & Logon'
        'Malware Protection'
        'Network Exposure'
        'System Hardening'
        'Capacity'
    )

    # serrated wax-seal outline
    $inv = [System.Globalization.CultureInfo]::InvariantCulture
    $sealPoints = @()
    for ($i = 0; $i -lt 44; $i++) {
        $angle = ($i * 360.0 / 44) * [math]::PI / 180
        $radius = if ($i % 2 -eq 0) { 72 } else { 67 }
        $sx = [math]::Round(75 + $radius * [math]::Cos($angle), 2).ToString('0.##', $inv)
        $sy = [math]::Round(75 + $radius * [math]::Sin($angle), 2).ToString('0.##', $inv)
        $sealPoints += ($sx + ',' + $sy)
    }
    $sealPath = 'M' + ($sealPoints -join ' L') + ' Z'

    $ringColor = '#a32a22'
    $ringColorDark = '#ff7a70'
    if ($Score -ge 75) { $ringColor = '#2f7a4f'; $ringColorDark = '#5ed6a2' }
    elseif ($Score -ge 55) { $ringColor = '#96700a'; $ringColorDark = '#e8c75a' }
    elseif ($Score -ge 35) { $ringColor = '#b45309'; $ringColorDark = '#f3a45e' }

    $sevVar = @{ Critical = 'var(--crit)'; High = 'var(--high)'; Medium = 'var(--med)'; Low = 'var(--low)'; Info = 'var(--unk)' }

    $chainStages = @(
        @{ Label = 'Entry'; Blurb = 'Exposed services, stale patches, and missing exploit shields.'; Ids = @('OS-001', 'OS-002', 'AV-001', 'AV-003', 'AV-007', 'NET-001', 'NET-002', 'NET-003', 'NET-006', 'NET-007', 'NET-008', 'HRD-009') }
        @{ Label = 'Credentials'; Blurb = 'Weak lockout and password policy, legacy NTLM, and unsigned SMB.'; Ids = @('ACC-001', 'ACC-002', 'ACC-003', 'ACC-004', 'ACC-006', 'ACC-007', 'HRD-006', 'NET-004') }
        @{ Label = 'Persistence'; Blurb = 'UAC, boot integrity, startup paths, and tamper resistance.'; Ids = @('ACC-005', 'AV-002', 'AV-005', 'AV-008', 'HRD-001', 'HRD-002', 'HRD-003', 'HRD-007', 'HRD-010') }
        @{ Label = 'Impact'; Blurb = 'Data at rest, SMB encryption, capacity, TPM, and update hygiene.'; Ids = @('OS-004', 'NET-005', 'HRD-004', 'HRD-005', 'CAP-001', 'CAP-002') }
    )
    $visibilityIds = @('OS-003', 'AV-004', 'AV-006', 'AV-009', 'HRD-008')

    $hasIcon = -not [string]::IsNullOrWhiteSpace($IconDataUri)

    $sb = New-Object System.Text.StringBuilder

    $head = @'
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#efe6d3">
<meta name="color-scheme" content="light dark">
<script>
(function(){
  try{
    if(localStorage.getItem('seclite-theme')==='dark'){
      document.documentElement.setAttribute('data-theme','dark');
      var m=document.querySelector('meta[name="theme-color"]');
      if(m){m.setAttribute('content','#14110e');}
    }
  }catch(e){}
})();
</script>
__ICONLINK__
<meta name="author" content="CoryTech">
<meta name="copyright" content="Copyright (c) 2026 CoryTech. All rights reserved.">
<title>SecLite Baseline Report</title>
<style>
:root{
  color-scheme:light;
  --paper:#efe6d3; --paper2:#e8dcc4;
  --app:#f9f4e8; --card:#fdfaf2; --card2:#f7f0e0; --card-hi:#fffef9;
  --line:#dccbaa; --line2:#c9b58d;
  --ink:#2e2418; --txt:#3d3224; --muted:#62533f; --dim:#7d6a50;
  --crit:#a32a22; --high:#b45309; --med:#96700a; --low:#256b86; --ok:#2f7a4f; --unk:#82755f;
  --brand:#7a4b2a; --brand2:#a9743b;
  --passbg:#e7f0e7; --passline:#a9c4ae; --passink:#2f6b46;
  --ledger1:#fbf6ea; --ledger2:#f6eedf;
  --stamp:#a32a22;
  --mono:ui-monospace,SFMono-Regular,"Cascadia Mono",Consolas,"Liberation Mono",monospace;
}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;color:var(--txt);font:14.5px/1.55 "Segoe UI",system-ui,-apple-system,sans-serif;
  -webkit-font-smoothing:antialiased;
  background-color:var(--paper);
  background-image:
    radial-gradient(1200px 620px at 16% -12%,rgba(255,255,255,.6),transparent 62%),
    radial-gradient(900px 520px at 100% 0%,rgba(122,75,42,.08),transparent 58%),
    repeating-linear-gradient(0deg,rgba(90,65,30,.022) 0 1px,transparent 1px 3px),
    repeating-linear-gradient(90deg,rgba(90,65,30,.016) 0 1px,transparent 1px 4px)}
.shell{max-width:1280px;margin:0 auto;padding:26px 24px 44px}
.app{display:grid;grid-template-columns:242px minmax(0,1fr);background:var(--app);
  border:1px solid var(--line2);border-top:3px solid var(--brand2);border-radius:12px;
  box-shadow:0 30px 70px -46px rgba(66,44,16,.6),0 3px 10px rgba(66,44,16,.08)}
.rail{position:sticky;top:26px;align-self:start;height:calc(100vh - 52px);display:flex;flex-direction:column;
  background:linear-gradient(180deg,#eee3ce,#e9dcc3);border-right:1px solid var(--line);
  border-radius:10px 0 0 10px;overflow-y:auto;scrollbar-width:thin}
.railbrand{display:flex;align-items:center;gap:11px;padding:17px 16px 15px;border-bottom:1px solid var(--line)}
.mark{width:44px;height:44px;flex:0 0 auto;border-radius:11px;border:1px solid #3a2c1c;background:#1e1710;
  display:flex;align-items:center;justify-content:center;overflow:hidden;
  box-shadow:0 4px 12px -6px rgba(30,23,16,.55)}
.mark img{width:40px;height:40px;object-fit:contain;display:block}
.railname b{display:block;font-size:17px;font-weight:650;letter-spacing:.1px;line-height:1.2;color:var(--ink)}
.railname span{display:block;font:9.5px/1 var(--mono);letter-spacing:1.5px;text-transform:uppercase;color:var(--dim);margin-top:4px}
.railnav{display:flex;flex-direction:column;gap:3px;padding:12px 10px}
.railnav a{position:relative;display:flex;align-items:center;justify-content:space-between;gap:8px;
  padding:9px 11px;border-radius:7px;border:1px solid transparent;color:var(--muted);
  font-size:13px;text-decoration:none;transition:background .15s,color .15s,border-color .15s}
.railnav a:hover{background:#f3ead8;color:var(--ink)}
.railnav a.on{background:var(--card);border-color:var(--line);color:var(--ink);font-weight:600;
  box-shadow:0 1px 2px rgba(80,55,20,.08)}
.railnav a.on::before{content:"";position:absolute;left:-1px;top:8px;bottom:8px;width:3px;border-radius:2px;background:var(--brand)}
.navcount{font:10px/1 var(--mono);color:var(--dim);background:#f2e8d4;border:1px solid var(--line);
  border-radius:99px;padding:3px 7px}
.railcard{margin:8px 12px 14px;padding:13px 14px;background:var(--card);border:1px solid var(--line);
  border-radius:9px;box-shadow:0 1px 2px rgba(80,55,20,.06)}
.raillabel{display:block;font:9.5px/1 var(--mono);letter-spacing:1.4px;text-transform:uppercase;color:var(--dim);margin-bottom:7px}
.railscore{font:700 34px/1 Cambria,Georgia,serif;letter-spacing:-1px;color:var(--score,#96700a)}
.railscore span{font:11px/1 var(--mono);color:var(--dim);letter-spacing:0;margin-left:3px}
.railbar{height:6px;border-radius:99px;background:#ece1cc;border:1px solid var(--line);overflow:hidden;margin:10px 0 9px}
.railbar i{display:block;height:100%;border-radius:99px;background:var(--score,#96700a)}
.railstats{font-size:11.5px;color:var(--muted);line-height:1.7}
.railstats b{color:var(--ink);font-weight:600}
.railstats b.tone-safe,.railstats b.tone-watch,.railstats b.tone-act,.railstats b.tone-crit{color:var(--tone-ink)}
.railfoot{margin-top:auto;padding:13px 17px 15px;border-top:1px solid var(--line);
  display:flex;flex-direction:column;gap:3px;font:10px/1.6 var(--mono);color:var(--dim);letter-spacing:.4px}
.workspace{min-width:0}
.titlebar{display:flex;justify-content:space-between;align-items:flex-end;gap:26px;
  padding:22px 30px 18px;background:linear-gradient(180deg,#fcf9f1,#f7f0e1);
  border-bottom:1px solid var(--line);border-radius:0 10px 0 0}
.titletext{min-width:0}
.eyebrow{display:block;font:9.5px/1 var(--mono);letter-spacing:2px;text-transform:uppercase;color:var(--brand);margin-bottom:7px}
.titletext h1{margin:0;font:700 27px/1.15 Cambria,Georgia,serif;letter-spacing:-.2px;color:var(--ink)}
.titlemeta{display:flex;gap:24px;flex-wrap:wrap}
.titlemeta div{min-width:112px}
.titlemeta span{display:block;font:9px/1 var(--mono);letter-spacing:1.3px;text-transform:uppercase;color:var(--dim);margin-bottom:4px}
.titlemeta b{display:block;font-size:12.5px;font-weight:600;color:var(--ink);overflow-wrap:anywhere}
.titlemeta i{display:block;font:10.5px/1.5 var(--mono);font-style:normal;color:var(--muted)}
.titleactions{display:flex;align-items:flex-end;gap:16px}
.themebtn{width:36px;height:36px;flex:0 0 auto;display:flex;align-items:center;justify-content:center;
  border:1px solid var(--line);background:var(--card);color:var(--muted);border-radius:8px;cursor:pointer;
  box-shadow:0 1px 2px rgba(80,55,20,.06);
  transition:background .15s,color .15s,border-color .15s}
.themebtn:hover{background:var(--card2);color:var(--ink);border-color:var(--line2)}
.themebtn:active{transform:translateY(1px)}
.themebtn svg{width:16px;height:16px;fill:none;stroke:currentColor;stroke-width:1.7;
  stroke-linecap:round;stroke-linejoin:round}
.themebtn .ic-sun{display:none}
:root[data-theme="dark"] .themebtn .ic-sun{display:block}
:root[data-theme="dark"] .themebtn .ic-moon{display:none}
.content{padding:24px 30px 36px}
.ticker{position:relative;display:flex;align-items:stretch;height:36px;overflow:hidden;
  margin:0 0 20px;border:1px solid var(--line);border-radius:8px;
  background:linear-gradient(180deg,var(--card2),var(--card));
  box-shadow:inset 0 1px 0 rgba(255,255,255,.55),0 1px 2px rgba(80,55,20,.05)}
.tickerstate{flex:0 0 auto;display:flex;align-items:center;justify-content:center;gap:7px;
  min-width:108px;padding:0 12px;background:var(--card2);border-right:1px solid var(--line);
  font:700 9px/1 var(--mono);letter-spacing:1.4px;text-transform:uppercase;color:var(--dim)}
.tickerstate i{width:6px;height:6px;border-radius:50%;background:var(--dim);flex:none}
.tickerstate b{color:inherit;font:inherit}
.ticker[data-state="live"] .tickerstate{color:var(--ok)}
.ticker[data-state="live"] .tickerstate i{background:var(--ok);animation:livepulse 1.9s ease-out infinite}
.ticker[data-state="stale"] .tickerstate{color:var(--med)}
.ticker[data-state="stale"] .tickerstate i{background:var(--med)}
.tickerwindow{flex:1 1 auto;min-width:0;overflow:hidden;
  -webkit-mask-image:linear-gradient(90deg,transparent 0,#000 26px,#000 calc(100% - 26px),transparent 100%);
  mask-image:linear-gradient(90deg,transparent 0,#000 26px,#000 calc(100% - 26px),transparent 100%)}
.tickertrack{display:flex;align-items:center;height:100%;width:max-content;will-change:transform;
  animation:tickerscroll 72s linear infinite}
.ticker:hover .tickertrack{animation-play-state:paused}
.tickergroup{display:flex;align-items:center;flex:none;height:100%}
.tick{position:relative;display:inline-flex;align-items:baseline;gap:7px;padding:0 18px;white-space:nowrap}
.tick::after{content:"";position:absolute;right:2px;top:50%;width:4px;height:4px;
  transform:translateY(-50%) rotate(45deg);background:var(--line2);opacity:.7}
.tick em{font:9px/1 var(--mono);letter-spacing:1.2px;text-transform:uppercase;color:var(--dim);font-style:normal}
.tick b{font:600 11px/1 var(--mono);color:var(--tone-ink,var(--ink));font-variant-numeric:tabular-nums}
@keyframes tickerscroll{from{transform:translateX(0)}to{transform:translateX(-50%)}}
:root[data-theme="dark"] .ticker{background:linear-gradient(180deg,#2a241d,#221c16);
  box-shadow:inset 0 1px 0 rgba(255,255,255,.04),0 1px 3px rgba(0,0,0,.4)}
:root[data-theme="dark"] .tickerstate{background:#241e18}
:root[data-theme="dark"] .tick::after{background:#5a4b39}
.hero{position:relative;display:flex;flex-wrap:wrap;gap:26px;align-items:center;margin:0 0 22px;
  background:linear-gradient(160deg,#fefbf4,#f6eddb);border:1px solid var(--line);border-radius:11px;
  padding:22px 24px;box-shadow:inset 0 1px 0 rgba(255,255,255,.7),0 1px 3px rgba(80,55,20,.06);
  scroll-margin-top:20px}
.seal{width:158px;height:158px;flex:0 0 auto;filter:drop-shadow(0 10px 14px rgba(60,35,10,.24));
  transition:transform .3s ease,filter .3s ease}
.seal:hover{transform:translateY(-3px) rotate(-1.5deg);
  filter:drop-shadow(0 16px 20px rgba(60,35,10,.32))}
.seal svg{display:block;width:100%;height:100%}
.seal-wax,.seal-inner{fill:var(--score,#96700a)}
:root[data-theme="dark"] .seal-wax,
:root[data-theme="dark"] .seal-inner{fill:var(--score-dark,#e8c75a)}
.seal-shade{fill:rgba(0,0,0,.12)}
.seal-rim{fill:none;stroke:rgba(255,246,230,.28);stroke-width:1}
.seal-arc{fill:rgba(255,246,230,.92);font:7px var(--mono);letter-spacing:2.1px}
.seal-score{fill:#fff6e6;font:700 42px Cambria,Georgia,serif;letter-spacing:-1px}
.seal-of{fill:rgba(255,246,230,.78);font:8px var(--mono);letter-spacing:1.5px}
.seal-verdict{fill:rgba(255,246,230,.96);font:700 9px var(--mono);letter-spacing:2.2px}
.seal-case{fill:rgba(255,246,230,.62);font:6.5px var(--mono);letter-spacing:1.4px}
:root[data-theme="dark"] .seal-arc{fill:rgba(38,25,3,.8)}
:root[data-theme="dark"] .seal-score{fill:#261903}
:root[data-theme="dark"] .seal-of{fill:rgba(38,25,3,.78)}
:root[data-theme="dark"] .seal-verdict{fill:#261903}
:root[data-theme="dark"] .seal-case{fill:rgba(38,25,3,.68)}
:root[data-theme="dark"] .seal-rim{stroke:rgba(38,25,3,.28)}
:root[data-theme="dark"] .seal{filter:drop-shadow(0 10px 16px rgba(0,0,0,.55))}
.readstamp{position:absolute;top:14px;right:16px;transform:rotate(-7deg);padding:5px 8px 6px;
  border:2px double var(--stamp);border-radius:4px;color:var(--stamp);opacity:.55;
  font:700 8px/1.3 var(--mono);letter-spacing:2px;text-align:center;pointer-events:none}
.readstamp i{display:block;font:6.5px/1.3 var(--mono);font-style:normal;letter-spacing:2.6px}
:root[data-theme="dark"] .readstamp{opacity:.65}
.herotext{flex:1 1 340px;min-width:260px}
.herotext h1{margin:0 0 5px;font:700 24px/1.2 Cambria,Georgia,serif;color:var(--ink)}
.herotext h1 small{font:13px/1.4 "Segoe UI",sans-serif;color:var(--dim);font-weight:500}
.herotext p{margin:0 0 15px;color:var(--muted);max-width:62ch}
.chips{display:flex;flex-wrap:wrap;gap:7px}
.chip{display:inline-flex;align-items:center;gap:7px;border:1px solid var(--tone-line,var(--line));
  background:var(--tone-bg,#f8f2e4);border-radius:99px;padding:6px 11px;
  font:11.5px/1 var(--mono);color:var(--tone-ink,var(--muted))}
.tone-safe{--tone-bg:#e7f0e7;--tone-line:#a9c4ae;--tone-ink:#2f6b46}
.tone-watch{--tone-bg:#fbf2da;--tone-line:#ddc48b;--tone-ink:#7a5b0a}
.tone-act{--tone-bg:#fbe8d8;--tone-line:#e3b184;--tone-ink:#9a4b12}
.tone-crit{--tone-bg:#f7e2de;--tone-line:#dba8a1;--tone-ink:#a32a22}
.tone-low{--tone-bg:#e6eff4;--tone-line:#a9c5d5;--tone-ink:#256b86}
.tone-unk{--tone-bg:#f1ece2;--tone-line:#d8ccb6;--tone-ink:#6b5c47}
.dot{width:8px;height:8px;border-radius:99px;display:inline-block}
.dot.c{background:var(--crit)} .dot.h{background:var(--high)} .dot.m{background:var(--med)}
.dot.l{background:var(--low)} .dot.p{background:var(--ok)} .dot.u{background:var(--unk)}
/* ---------- control ledger ---------- */
.ledgerwrap{margin:0 0 22px;scroll-margin-top:20px}
.ledger{background:var(--card);border:1px solid var(--line);border-radius:11px;
  box-shadow:0 1px 2px rgba(80,55,20,.05);overflow:hidden}
.ledgerhead{display:flex;justify-content:space-between;align-items:flex-end;gap:22px;
  padding:17px 20px 14px;background:linear-gradient(180deg,var(--ledger1),var(--ledger2));
  border-bottom:1px solid var(--line)}
.ledgerhead .kicker{display:block;font:9px/1 var(--mono);letter-spacing:2px;text-transform:uppercase;color:var(--brand);margin-bottom:5px}
.ledgerhead h2{margin:0 0 3px;font:700 18px/1.2 Cambria,Georgia,serif;color:var(--ink)}
.ledgerhead p{margin:0;color:var(--dim);font-size:12px;max-width:58ch}
.ledgerhint{min-height:1.45em;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;transition:color .15s}
.ledgerhint.preview{color:var(--ink)}
.ledgerlegend{display:flex;flex-wrap:wrap;gap:12px;align-items:center;flex:0 0 auto}
.lg{display:inline-flex;align-items:center;gap:6px;font:8.5px/1 var(--mono);letter-spacing:1px;text-transform:uppercase;color:var(--dim)}
.lg i{width:14px;height:14px;border-radius:3px;border:1px solid var(--line2);display:inline-block}
.lg i.fail{background:var(--crit);border-color:var(--crit)}
.lg i.warn{background:linear-gradient(135deg,var(--high) 0 45%,var(--card2) 45% 100%);border-color:var(--high)}
.lg i.pass{background:var(--passbg);border-color:var(--passline)}
.lg i.unk{background:var(--card2);border-style:dotted}
.lg i.info{background:var(--card2);border-color:var(--line2)}
.ledgerbody{padding:4px 20px 10px}
.ledgerrow{display:grid;grid-template-columns:158px minmax(0,1fr) auto;gap:14px;align-items:center;
  padding:10px 0;border-bottom:1px dashed var(--line);border-radius:6px;
  transition:background .16s}
.ledgerrow:hover{background:linear-gradient(90deg,rgba(122,75,42,.055),transparent 78%)}
.ledgerrow:hover .ledgercat b,.ledgerrow:hover .ledgerstat b{color:var(--brand)}
.ledgerrow:hover .ledgerstat b.zero{color:var(--passink)}
.ledgerrow:last-child{border-bottom:0}
.ledgercat b{display:block;font-size:12px;font-weight:650;color:var(--ink);line-height:1.2}
.ledgercat span{display:block;font:8.5px/1.5 var(--mono);letter-spacing:1px;text-transform:uppercase;color:var(--dim);margin-top:3px}
.ledgercells{display:flex;flex-wrap:wrap;gap:5px}
.ledgercell{position:relative;width:30px;height:27px;border-radius:4px;border:1px solid var(--line);
  background:var(--card2);color:var(--dim);font:7.5px/1 var(--mono);letter-spacing:.3px;
  display:inline-flex;align-items:center;justify-content:center;padding:0;cursor:pointer;
  transition:transform .12s,box-shadow .12s,border-color .12s,background .12s}
.ledgercell:hover,.ledgercell:focus-visible{transform:translateY(-2px);box-shadow:0 4px 9px -4px var(--line2);z-index:2}
.ledgercell.hot{transform:translateY(-2px);box-shadow:0 0 0 2px var(--brand),0 6px 12px -6px var(--line2);z-index:3}
.ledgercell[data-status="Fail"]{background:var(--sev);border-color:var(--sev);color:#fff8ec;font-weight:700}
.ledgercell[data-status="Warn"]{background:var(--card2);border-color:var(--sev);color:var(--ink)}
.ledgercell[data-status="Warn"]::before{content:"";position:absolute;top:0;right:0;
  border-top:11px solid var(--sev);border-left:11px solid transparent;border-radius:0 3px 0 0;opacity:.9}
.ledgercell[data-status="Pass"]{background:var(--passbg);border-color:var(--passline);color:var(--passink);font-weight:700}
.ledgercell[data-status="Unknown"]{background:var(--card2);border-style:dotted;border-color:var(--line2);color:var(--dim)}
.ledgercell[data-status="Info"]{background:var(--card2);border-color:var(--line2);color:var(--muted)}
.ledgerstat{text-align:right;font:8.5px/1.6 var(--mono);letter-spacing:.8px;text-transform:uppercase;color:var(--dim)}
.ledgerstat b{display:block;font:700 14px/1.1 var(--mono);color:var(--ink)}
.ledgerstat b.zero{color:var(--passink)}
/* exposure chain */
.chainpanel{grid-column:1/-1;margin-top:14px}
.chain{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin:15px 0 0}
.chainstage{position:relative;border:1px solid var(--line);border-top:3px solid var(--acc);
  border-radius:8px;background:var(--card2);padding:11px 12px 10px;
  transition:transform .18s,box-shadow .18s,border-color .18s}
.chainstage:hover{transform:translateY(-2px);border-color:var(--line2);
  box-shadow:0 0 0 1px var(--acc),0 0 18px -6px var(--acc),
    0 9px 20px -14px rgba(60,35,10,.5)}
.chainstage:hover .chaincount{filter:brightness(1.12)}
.chainstage:hover .chainlink{border-color:var(--line2)}
.chainstage:not(:last-child)::after{content:"\203A";position:absolute;right:-10px;top:50%;
  transform:translateY(-50%);font:700 18px/1 Cambria,Georgia,serif;color:var(--line2);z-index:1}
.chainnum{display:block;font:8px/1 var(--mono);letter-spacing:1.6px;color:var(--dim)}
.chainstage b{display:block;margin:3px 0 4px;font-size:13.5px;color:var(--ink)}
.chainstage p{margin:0 0 8px;font-size:11.5px;line-height:1.45;color:var(--muted);min-height:33px}
.chainlinks{display:flex;flex-wrap:wrap;gap:4px;min-height:20px}
.chainlink{font:8.5px/1 var(--mono);letter-spacing:.4px;text-decoration:none;color:var(--ink);
  background:var(--card);border:1px solid var(--line);border-radius:4px;padding:3px 5px;cursor:pointer}
.chainlink:hover,.chainlink:focus-visible{background:var(--btn-hover);border-color:var(--line2)}
.chainlink.hot{background:var(--btn-hover);border-color:var(--brand);color:var(--ink);
  box-shadow:0 0 0 1px var(--brand)}
.chaincount{display:block;margin-top:8px;font:8px/1 var(--mono);letter-spacing:1.2px;text-transform:uppercase;color:var(--acc)}
.chaincount.clear{color:var(--passink)}
.chainempty{font:9px/1.4 var(--mono);letter-spacing:.5px;color:var(--passink)}
.chainmore{font:8.5px/1.4 var(--mono);letter-spacing:.5px;color:var(--dim)}
.chainfoot{margin-top:13px;padding-top:10px;border-top:1px dashed var(--line);font-size:11px;color:var(--dim)}
.chainfoot b{color:var(--muted);font-weight:600}
.chainfoot .chainlink{margin-left:4px}
.card:target{border-color:var(--brand);box-shadow:0 0 0 3px rgba(122,75,42,.14)}
:root[data-theme="dark"] .ledger{box-shadow:0 1px 2px rgba(0,0,0,.35)}
:root[data-theme="dark"] .ledgerrow:hover{background:linear-gradient(90deg,rgba(214,163,106,.07),transparent 78%)}
:root[data-theme="dark"] .chainstage:hover{
  box-shadow:0 0 0 1px var(--acc),0 0 20px -6px var(--acc),
    0 9px 20px -14px rgba(0,0,0,.85)}
:root[data-theme="dark"] .seal:hover{filter:drop-shadow(0 16px 22px rgba(0,0,0,.66))}
:root[data-theme="dark"] .chainstage{background:#28221b}
:root[data-theme="dark"] .card:target{box-shadow:0 0 0 3px rgba(214,163,106,.22)}
.dash{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(320px,100%),1fr));gap:14px;
  margin:0 0 10px;scroll-margin-top:20px}
.livebar{grid-column:1/-1;display:flex;align-items:center;flex-wrap:wrap;gap:9px;
  border:1px solid var(--line);background:var(--card);border-radius:8px;padding:8px 12px;
  font:11.5px/1.4 var(--mono);color:var(--dim);transition:border-color .25s,background-color .25s}
.livebar b{font:700 10px/1 var(--mono);letter-spacing:1px;text-transform:uppercase;color:var(--muted)}
.livedot{width:8px;height:8px;border-radius:50%;background:var(--dim);flex:none}
.livehint{margin-left:auto;font-family:"Segoe UI",system-ui,sans-serif;font-size:11.5px;color:var(--dim)}
.livebar[data-state="live"]{border-color:var(--ok)}
.livebar[data-state="live"] b{color:var(--ok)}
.livebar[data-state="live"] .livedot{background:var(--ok);animation:livepulse 1.9s ease-out infinite}
.livebar[data-state="stale"]{border-color:var(--med)}
.livebar[data-state="stale"] b{color:var(--med)}
.livebar[data-state="stale"] .livedot{background:var(--med)}
@keyframes livepulse{
  0%{box-shadow:0 0 0 0 rgba(47,122,79,.42)}
  70%{box-shadow:0 0 0 7px rgba(47,122,79,0)}
  100%{box-shadow:0 0 0 0 rgba(47,122,79,0)}
}
.barwrap i,.meter i{transition:width .55s ease,background .3s ease}
.panel{background-color:var(--card);border:1px solid var(--line);border-radius:10px;padding:17px 18px 15px;
  box-shadow:0 1px 2px rgba(80,55,20,.05);
  transition:border-color .18s,box-shadow .18s,background-color .18s}
.panel:hover{border-color:var(--line2);background-color:var(--card-hi);
  box-shadow:0 0 0 1px var(--brand2),0 0 22px -8px var(--brand2),
    0 8px 22px -16px rgba(60,35,10,.42)}
.panel.specs{grid-column:1/-1;background:linear-gradient(180deg,#fdfaf3,#f9f3e6)}
.panel.specs:hover{background:linear-gradient(180deg,#fffef9,#fbf5e8)}
.netwatch{grid-column:1/-1;position:relative;overflow:hidden;padding-top:19px;
  --net-accent:var(--tone-ink,var(--dim));--net-soft:var(--tone-bg,var(--card2));--net-line:var(--tone-line,var(--line));
  transition:border-color .3s,box-shadow .3s,background-color .3s}
.netwatch::before{content:"";position:absolute;left:0;right:0;top:0;height:3px;
  background:linear-gradient(90deg,var(--net-accent),transparent 74%);opacity:.8}
.netwatch-head{display:flex;align-items:flex-start;gap:14px;flex-wrap:wrap}
.netwatch-icon{width:64px;height:64px;flex:none;border-radius:15px;border:1px solid var(--net-line);
  background:linear-gradient(160deg,var(--net-soft),var(--card));color:var(--net-accent);
  display:flex;align-items:center;justify-content:center;position:relative;
  box-shadow:inset 0 1px 0 rgba(255,255,255,.55),0 6px 14px -10px var(--net-line)}
.netbars{display:flex;align-items:flex-end;gap:4px;height:30px;padding-bottom:2px}
.netbars i{display:block;width:5px;border-radius:2px;background:var(--net-accent);opacity:.18;
  transition:opacity .3s,transform .3s}
.netbars i:nth-child(1){height:8px}
.netbars i:nth-child(2){height:14px}
.netbars i:nth-child(3){height:20px}
.netbars i:nth-child(4){height:27px}
.netwatch[data-level="1"] .netbars i:nth-child(1),
.netwatch[data-level="2"] .netbars i:nth-child(-n+2),
.netwatch[data-level="3"] .netbars i:nth-child(-n+3),
.netwatch[data-level="4"] .netbars i:nth-child(-n+4){opacity:1}
.netplug,.netoff{display:none;width:30px;height:30px;fill:none;stroke:currentColor;stroke-width:1.7;
  stroke-linecap:round;stroke-linejoin:round}
.netwatch[data-kind="ethernet"] .netbars,
.netwatch[data-kind="offline"] .netbars{display:none}
.netwatch[data-kind="ethernet"] .netplug,
.netwatch[data-kind="offline"] .netoff{display:block}
.netring{position:absolute;inset:-1px;border-radius:inherit;pointer-events:none}
.netwatch.is-shift .netring{animation:netpulse .9s ease-out}
.netwatch.is-shift .netwatch-icon{animation:neticon .55s ease}
@keyframes netpulse{
  0%{box-shadow:0 0 0 0 var(--net-line),inset 0 0 20px -9px var(--net-accent)}
  100%{box-shadow:0 0 0 13px transparent,inset 0 0 0 -8px transparent}
}
@keyframes neticon{0%,100%{transform:scale(1)}38%{transform:scale(1.08)}}
.netwatch-title{flex:1 1 250px;min-width:0}
.netwatch-kicker{display:flex;align-items:center;gap:8px;font:9px/1 var(--mono);letter-spacing:1.3px;
  text-transform:uppercase;color:var(--dim)}
.netwatch-kicker i{font-style:normal;color:var(--net-accent);border-left:1px solid var(--line);padding-left:8px}
.netwatch-title h2{margin:4px 0 3px;font:700 21px/1.15 Cambria,Georgia,serif;letter-spacing:-.1px;color:var(--ink)}
.netwatch-title .sub{margin:0;max-width:58ch}
.netwatch-readout{margin-left:auto;display:flex;flex-direction:column;align-items:flex-end;gap:6px}
.netwatch-readout b{font:700 36px/1 Cambria,Georgia,serif;letter-spacing:-.8px;color:var(--net-accent);
  font-variant-numeric:tabular-nums}
.netwatch-trend{font:700 8.5px/1 var(--mono);letter-spacing:1px;text-transform:uppercase;
  padding:4px 8px;border-radius:999px;border:1px solid var(--tone-line,var(--net-line));
  background:var(--tone-bg,var(--net-soft));color:var(--tone-ink,var(--net-accent));
  transition:color .3s,background-color .3s,border-color .3s}
.netwatch-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(145px,100%),1fr));
  gap:10px 22px;margin:14px 0 0;padding-top:12px;border-top:1px dashed var(--line)}
.netwatch-grid>div>span{display:block;font:9px/1 var(--mono);letter-spacing:1.2px;
  text-transform:uppercase;color:var(--dim);margin-bottom:4px}
.netwatch-grid b{font-size:12.5px;color:var(--txt);overflow-wrap:anywhere}
.netwatch-grid b span{display:inline;font:inherit;letter-spacing:0;text-transform:none;
  color:inherit;margin:0}
.netwatch-foot{display:flex;align-items:center;gap:14px;margin-top:12px;min-height:36px}
.netspark{flex:1 1 190px;height:36px;min-width:0;color:var(--net-accent)}
.netspark.is-empty{visibility:hidden}
.netspark-line{fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}
.netspark-area{stroke:none}
#netwatch-shift{font:10px/1.4 var(--mono);color:var(--dim);white-space:nowrap}
.panel h2{margin:0 0 4px;font-size:15px;font-weight:700;letter-spacing:.1px;color:var(--ink)}
.panel h2 span{float:right;font:9.5px/1 var(--mono);color:var(--dim);letter-spacing:1px;text-transform:uppercase;padding-top:4px}
.panel .sub{margin:0 0 13px;color:var(--dim);font-size:12px}
.kv{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(210px,100%),1fr));gap:11px 22px;margin:0}
.kv dt{font:9.5px/1 var(--mono);letter-spacing:1.2px;text-transform:uppercase;color:var(--dim);margin-bottom:4px}
.kv dd{margin:0;font-size:13.5px;color:var(--txt);overflow-wrap:anywhere}
.statline{display:flex;gap:20px;flex-wrap:wrap;margin:0 0 8px}
.statline b{font-size:13.5px;color:var(--ink);white-space:nowrap}
.statline span{font:9.5px/1 var(--mono);color:var(--dim);letter-spacing:1.1px;text-transform:uppercase;display:block;margin-bottom:4px}
.big{font:700 29px/1.1 Cambria,Georgia,serif;letter-spacing:-.5px;color:var(--ink)}
.statline b.big{font-size:29px;font-weight:700}
.statline b.pct{display:inline-flex;align-items:baseline;gap:5px;font-size:25px;line-height:1.2;
  padding:2px 9px 3px;border:1px solid var(--tone-line,var(--line));border-radius:8px;
  background:var(--tone-bg,var(--card2));color:var(--tone-ink,var(--ink));
  print-color-adjust:exact;-webkit-print-color-adjust:exact}
.pctword{font:700 8px/1 var(--mono);letter-spacing:1.1px;text-transform:uppercase;opacity:.85}
.pctmini{display:inline-block;padding:2px 6px;border:1px solid var(--tone-line,var(--line));
  border-radius:5px;background:var(--tone-bg,var(--card2));color:var(--tone-ink,var(--dim));
  font:600 10px/1.2 var(--mono);letter-spacing:.3px;
  print-color-adjust:exact;-webkit-print-color-adjust:exact}
.tonekey{display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin:0 0 12px}
.tonekey .chip{padding:3px 8px;font-size:9px;letter-spacing:1px;text-transform:uppercase}
.tonekeynote{flex:1 1 100%;color:var(--dim);font-size:12px}
.barwrap{height:8px;border-radius:99px;background:#ede4d2;border:1px solid var(--line);overflow:hidden;margin:8px 0 14px}
.barwrap i{display:block;height:100%;background:linear-gradient(90deg,#7a4b2a,#b8863e)}
.barwrap i.warm{background:linear-gradient(90deg,#8f6508,#c99412)}
.barwrap i.hot{background:linear-gradient(90deg,#8f1f1a,#b3362c)}
.mini{font:9.5px/1 var(--mono);letter-spacing:1.2px;text-transform:uppercase;color:var(--dim);margin:15px 0 2px}
.row{display:grid;grid-template-columns:1fr auto;gap:3px 10px;align-items:center;margin-top:9px}
.row .lbl{font-size:12.5px;color:var(--muted);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.row .num{font:10.5px/1 var(--mono);color:var(--dim);white-space:nowrap}
.meter{grid-column:1/-1;height:5px;border-radius:99px;background:#ede4d2;border:1px solid var(--line);overflow:hidden}
.meter i{display:block;height:100%;background:linear-gradient(90deg,#7a4b2a,#a9743b);border-radius:99px}
.meter i.warm{background:var(--med)}
.meter i.hot{background:var(--crit)}
.empty{color:var(--dim);font-size:12.5px;margin:6px 0 0}
.findings{scroll-margin-top:16px}
.toolbar{position:sticky;top:0;z-index:30;display:flex;flex-wrap:wrap;gap:10px;align-items:center;
  margin:12px -30px 16px;padding:10px 30px;background:rgba(249,244,232,.95);
  backdrop-filter:blur(10px);-webkit-backdrop-filter:blur(10px);border-bottom:1px solid var(--line)}
.search{position:relative;display:flex;align-items:center;flex:1 1 250px;min-width:190px}
.search svg{position:absolute;left:11px;width:15px;height:15px;stroke:var(--dim);fill:none;
  stroke-width:2;pointer-events:none}
#q{width:100%;background:#fffdf7;border:1px solid var(--line);border-radius:8px;color:var(--txt);
  padding:9px 40px 9px 33px;font:12.5px/1.2 "Segoe UI",system-ui,sans-serif;outline:none;
  transition:border-color .15s,box-shadow .15s}
#q::placeholder{color:var(--dim)}
#q:focus{border-color:#9d7748;box-shadow:0 0 0 3px rgba(122,75,42,.14)}
.search kbd{position:absolute;right:8px;font:10px/1 var(--mono);color:var(--dim);
  border:1px solid var(--line);border-radius:4px;padding:3px 5px;background:#f2e8d4}
#q:not(:placeholder-shown) ~ kbd{display:none}
.qclear{position:absolute;right:6px;width:24px;height:24px;border:0;border-radius:5px;
  background:#ece1cb;color:var(--muted);font-size:15px;line-height:1;cursor:pointer;padding:0}
.qclear:hover{background:#e2d5ba;color:var(--ink)}
.filters{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
button.f{background:#f7f0e1;color:var(--muted);border:1px solid var(--line);border-radius:7px;
  padding:7px 12px;font:12px/1 "Segoe UI",sans-serif;cursor:pointer;white-space:nowrap;
  transition:background .15s,border-color .15s,color .15s}
button.f b{font:10px/1 var(--mono);opacity:.6;margin-left:6px}
button.f:hover{background:#f1e7d2;border-color:var(--line2);color:var(--ink)}
button.f.on{background:#efe0c4;border-color:var(--brand);color:var(--ink);font-weight:600;
  box-shadow:inset 0 1px 2px rgba(80,55,20,.08)}
.shown{font:10px/1 var(--mono);color:var(--dim);letter-spacing:1px;text-transform:uppercase;margin-left:auto;white-space:nowrap}
button:focus-visible,input:focus-visible,a:focus-visible{outline:2px solid var(--brand);outline-offset:2px}
h2.cat{font:600 12.5px/1 var(--mono);letter-spacing:2px;text-transform:uppercase;color:var(--dim);
  margin:28px 0 11px;padding-bottom:8px;border-bottom:1px solid var(--line)}
.card{position:relative;overflow:hidden;background:var(--card);border:1px solid var(--line);
  border-left:3px solid var(--acc,var(--unk));border-radius:9px;padding:13px 15px;margin-bottom:9px;
  transition:border-color .18s,box-shadow .18s,transform .18s,background-color .18s}
.card::after{content:"";position:absolute;inset:0;border-radius:inherit;pointer-events:none;opacity:0;
  background:radial-gradient(260px circle at var(--mx,50%) var(--my,0%),
    rgba(255,255,255,.9),rgba(255,250,240,.35) 46%,transparent 72%);
  transition:opacity .22s ease}
.card>*{position:relative;z-index:1}
.card:hover,.card:focus-within{
  border-color:var(--line2);
  background-color:var(--card-hi);
  transform:translateY(-2px);
  box-shadow:0 0 0 1px var(--acc,var(--unk)),0 0 20px -5px var(--acc,var(--unk)),
    0 10px 24px -14px rgba(60,35,10,.45)}
.card:hover::after,.card:focus-within::after{opacity:1}
.card[data-sev="Critical"]{--acc:var(--crit)}
.card[data-sev="High"]{--acc:var(--high)}
.card[data-sev="Medium"]{--acc:var(--med)}
.card[data-sev="Low"]{--acc:var(--low)}
.card.pass{--acc:var(--ok);opacity:.7}
.card.pass:hover{opacity:1}
.cardhead{display:flex;flex-wrap:wrap;align-items:center;gap:8px}
.cardhead h3{margin:0;font-size:15px;font-weight:600;flex:1 1 240px;color:var(--ink)}
.id{font:10.5px/1 var(--mono);color:var(--dim)}
.badge{font:9.5px/1 var(--mono);letter-spacing:1px;padding:4px 7px;border-radius:4px;text-transform:uppercase}
.badge.s-Critical{background:#f6ded8;color:#8f1d17}
.badge.s-High{background:#f7e5ce;color:#8a4a0a}
.badge.s-Medium{background:#f6edc9;color:#775804}
.badge.s-Low{background:#dcebf1;color:#1d5b73}
.badge.t-Pass{background:#dcefe2;color:#236543}
.badge.t-Fail{background:#f7e0da;color:#8f1d17}
.badge.t-Warn{background:#f6edc9;color:#775804}
.badge.t-Info,.badge.t-Unknown{background:#e8e2d6;color:#5f584c}
.cardbody{margin-top:9px;display:grid;gap:8px}
.ev{font:12px/1.6 var(--mono);color:#4a3b28;background:#f5eedf;border:1px solid #e0d3ba;
  border-radius:6px;padding:9px 11px;margin:0;word-break:break-word}
.why{margin:0;color:var(--muted);font-size:13.5px}
.adv{margin:0;color:#7a4a1f;font-size:13px}
.fix{display:flex;gap:8px;align-items:stretch}
.fix code{flex:1;font:12px/1.5 var(--mono);color:#3d5a2b;background:#eef2e2;border:1px solid #c9d3b2;
  border-radius:6px;padding:9px 11px;overflow-x:auto;white-space:pre-wrap;word-break:break-word}
.copy{background:#f7f0e1;border:1px solid var(--line2);color:var(--brand);border-radius:6px;padding:0 12px;
  font:10.5px/1 var(--mono);cursor:pointer;flex:0 0 auto;transition:background .15s}
.copy:hover{background:#ece1cb}
.empty-state{border:1px dashed var(--line2);border-radius:10px;padding:28px 20px;text-align:center;
  color:var(--dim);font-size:13px;background:#fbf7ec}
.empty-state b{display:block;color:var(--muted);font-size:15px;margin-bottom:4px}
.totop{position:fixed;right:24px;bottom:24px;z-index:40;width:40px;height:40px;border-radius:8px;
  border:1px solid var(--line2);background:#fbf7ec;color:var(--brand);font-size:16px;line-height:1;
  cursor:pointer;opacity:0;pointer-events:none;transform:translateY(8px);
  box-shadow:0 4px 14px -8px rgba(60,40,15,.5);
  transition:opacity .2s,transform .2s,background .2s}
.totop:hover{background:#f3ead8;color:var(--ink)}
.totop.show{opacity:1;pointer-events:auto;transform:none}
footer{margin-top:36px;padding-top:16px;border-top:1px solid var(--line);color:var(--dim);font-size:12px;scroll-margin-top:16px}
footer b{color:var(--muted)}
footer .credit{margin-top:11px;color:var(--muted)}
.hide{display:none !important}
/* ---------- dark theme ---------- */
:root[data-theme="dark"]{
  color-scheme:dark;
  --paper:#14110e; --paper2:#1a1612;
  --app:#1d1914; --card:#231e18; --card2:#28221b; --card-hi:#2c251d;
  --line:#3a3127; --line2:#4d4032;
  --ink:#f5ecdc; --txt:#e4d8c4; --muted:#b7a78e; --dim:#91816a;
  --crit:#ff7a70; --high:#f3a45e; --med:#e8c75a; --low:#7fc8e8; --ok:#5ed6a2; --unk:#9a8d79;
  --brand:#d6a36a; --brand2:#e0b57c;
  --passbg:#1d2a20; --passline:#3f6b4b; --passink:#8fd6a9;
  --ledger1:#241f19; --ledger2:#201b16;
  --stamp:#ff8a7d;
}
:root[data-theme="dark"] body{
  background-color:var(--paper);
  background-image:
    radial-gradient(1200px 620px at 16% -12%,rgba(230,190,130,.055),transparent 62%),
    radial-gradient(900px 520px at 100% 0%,rgba(214,163,106,.06),transparent 58%),
    repeating-linear-gradient(0deg,rgba(255,240,214,.018) 0 1px,transparent 1px 3px),
    repeating-linear-gradient(90deg,rgba(255,240,214,.012) 0 1px,transparent 1px 4px)}
:root[data-theme="dark"] .app{
  box-shadow:0 34px 80px -50px rgba(0,0,0,.9),0 4px 14px rgba(0,0,0,.45)}
:root[data-theme="dark"] .rail{
  background:linear-gradient(180deg,#1b1712,#17130f)}
:root[data-theme="dark"] .mark{
  background:#0e0c0a;border-color:#4a3a28;box-shadow:0 4px 12px -6px rgba(0,0,0,.9)}
:root[data-theme="dark"] .railnav a:hover{background:#241e18}
:root[data-theme="dark"] .railnav a.on{
  background:#2a231c;border-color:#4a3e30;box-shadow:0 1px 2px rgba(0,0,0,.35)}
:root[data-theme="dark"] .navcount{background:#2a231c}
:root[data-theme="dark"] .railcard{box-shadow:0 1px 2px rgba(0,0,0,.3)}
:root[data-theme="dark"] .railbar{background:#2b231b}
:root[data-theme="dark"] .railscore{color:var(--score-dark,#e8c75a)}
:root[data-theme="dark"] .railbar i{background:var(--score-dark,#e8c75a)}
:root[data-theme="dark"] .titlebar{
  background:linear-gradient(180deg,#221d18,#1c1814)}
:root[data-theme="dark"] .themebtn{box-shadow:0 1px 2px rgba(0,0,0,.3)}
:root[data-theme="dark"] .hero{
  background:linear-gradient(160deg,#272119,#1f1a15);
  box-shadow:inset 0 1px 0 rgba(255,255,255,.04),0 1px 3px rgba(0,0,0,.35)}
:root[data-theme="dark"] .panel{
  box-shadow:0 1px 2px rgba(0,0,0,.35)}
:root[data-theme="dark"] .panel:hover{
  box-shadow:0 0 0 1px var(--brand2),0 0 24px -8px var(--brand2),
    0 10px 24px -16px rgba(0,0,0,.8)}
:root[data-theme="dark"] .panel.specs{
  background:linear-gradient(180deg,#241f19,#201b16)}
:root[data-theme="dark"] .panel.specs:hover{
  background:linear-gradient(180deg,#2d261e,#282119)}
:root[data-theme="dark"] .netwatch-icon{
  box-shadow:inset 0 1px 0 rgba(255,255,255,.06),0 6px 16px -10px rgba(0,0,0,.9)}
:root[data-theme="dark"] .chip{background:var(--tone-bg,#241e18)}
:root[data-theme="dark"] .tone-safe{--tone-bg:#1b2a20;--tone-line:#3f6b4b;--tone-ink:#8fd6a9}
:root[data-theme="dark"] .tone-watch{--tone-bg:#2b2416;--tone-line:#705c2f;--tone-ink:#e8c75a}
:root[data-theme="dark"] .tone-act{--tone-bg:#2e2115;--tone-line:#7d4d29;--tone-ink:#f3a45e}
:root[data-theme="dark"] .tone-crit{--tone-bg:#2f1b18;--tone-line:#7f3d35;--tone-ink:#ff8a7d}
:root[data-theme="dark"] .tone-low{--tone-bg:#182730;--tone-line:#33576a;--tone-ink:#8cc4dd}
:root[data-theme="dark"] .tone-unk{--tone-bg:#2a251e;--tone-line:#5a4d3c;--tone-ink:#c9b9a1}
:root[data-theme="dark"] .barwrap,
:root[data-theme="dark"] .meter{background:#2b231b;border-color:#3a3127}
:root[data-theme="dark"] .barwrap i{background:linear-gradient(90deg,#9b6a3e,#d6a36a)}
:root[data-theme="dark"] .barwrap i.warm{background:linear-gradient(90deg,#8f6508,#e8c75a)}
:root[data-theme="dark"] .barwrap i.hot{background:linear-gradient(90deg,#8f1f1a,#ff7a70)}
:root[data-theme="dark"] .meter i{background:linear-gradient(90deg,#8a5a32,#d6a36a)}
:root[data-theme="dark"] .toolbar{background:rgba(20,17,14,.93)}
:root[data-theme="dark"] #q{background:#1a1612}
:root[data-theme="dark"] #q:focus{
  border-color:#7d6240;box-shadow:0 0 0 3px rgba(214,163,106,.16)}
:root[data-theme="dark"] .search kbd{background:#241e18}
:root[data-theme="dark"] .qclear{background:#2a231c}
:root[data-theme="dark"] .qclear:hover{background:#342b21}
:root[data-theme="dark"] button.f{background:#241e18}
:root[data-theme="dark"] button.f:hover{background:#2d251d;border-color:#594a38}
:root[data-theme="dark"] button.f.on{
  background:#3a2b1b;border-color:var(--brand);
  box-shadow:inset 0 1px 2px rgba(0,0,0,.3)}
:root[data-theme="dark"] .card::after{
  background:radial-gradient(260px circle at var(--mx,50%) var(--my,0%),
    rgba(232,199,90,.18),rgba(232,199,90,.06) 46%,transparent 72%)}
:root[data-theme="dark"] .card:hover,
:root[data-theme="dark"] .card:focus-within{
  box-shadow:0 0 0 1px var(--acc,var(--unk)),0 0 22px -4px var(--acc,var(--unk)),
    0 10px 26px -16px rgba(0,0,0,.85)}
:root[data-theme="dark"] .card.pass{opacity:.78}
:root[data-theme="dark"] .ev{
  background:#1a1612;border-color:#352b21;color:#d8c8b0}
:root[data-theme="dark"] .adv{color:#e0b57c}
:root[data-theme="dark"] .fix code{
  background:#19221a;border-color:#31452f;color:#a9d9a1}
:root[data-theme="dark"] .copy{background:#241e18;color:#e0b57c}
:root[data-theme="dark"] .copy:hover{background:#2e261d}
:root[data-theme="dark"] .empty-state{background:#201b16;border-color:#4a3e30}
:root[data-theme="dark"] .totop{
  background:#231e18;border-color:#4d4032;
  box-shadow:0 4px 14px -8px rgba(0,0,0,.8)}
:root[data-theme="dark"] .totop:hover{background:#2e261d}
:root[data-theme="dark"] .badge.s-Critical{background:rgba(255,122,112,.16);color:#ffb4ac}
:root[data-theme="dark"] .badge.s-High{background:rgba(243,164,94,.16);color:#f8c99b}
:root[data-theme="dark"] .badge.s-Medium{background:rgba(232,199,90,.15);color:#f2dd9a}
:root[data-theme="dark"] .badge.s-Low{background:rgba(127,200,232,.15);color:#b6e2f5}
:root[data-theme="dark"] .badge.t-Pass{background:rgba(94,214,162,.15);color:#9fe8c5}
:root[data-theme="dark"] .badge.t-Fail{background:rgba(255,122,112,.17);color:#ffb4ac}
:root[data-theme="dark"] .badge.t-Warn{background:rgba(232,199,90,.15);color:#f2dd9a}
:root[data-theme="dark"] .badge.t-Info,
:root[data-theme="dark"] .badge.t-Unknown{background:rgba(154,141,121,.18);color:#c9bfae}
@media (max-width:1040px){
  .shell{padding:0}
  .app{grid-template-columns:1fr;border-radius:0;border-left:0;border-right:0;min-height:100vh;min-width:0}
  .rail{position:static;height:auto;flex-direction:row;align-items:center;gap:16px;padding:10px 18px;
    border-right:0;border-bottom:1px solid var(--line);border-radius:0;overflow:visible;min-width:0;max-width:100%;
    flex-wrap:wrap;background:linear-gradient(180deg,#efe4cf,#ebdfc7)}
  .railbrand{padding:0;border:0;gap:10px;flex:0 0 auto}
  .mark{width:38px;height:38px;border-radius:9px}
  .mark img{width:34px;height:34px}
  .railname span{display:none}
  /* Let the nav shrink and scroll internally so narrow screens never overflow the page. */
  .railnav{flex-direction:row;padding:0;gap:4px;flex:1 1 auto;min-width:0;overflow-x:auto;overflow-y:hidden;scrollbar-width:none}
  .railnav::-webkit-scrollbar{display:none}
  .railnav a{padding:7px 10px;white-space:nowrap;border-radius:6px;flex:0 0 auto}
  .railnav a.on::before{display:none}
  /* Keep the security score visible in the top bar on narrow screens. */
  .railcard{margin:0 0 0 auto;padding:6px 12px;flex:0 0 auto;min-width:0}
  .railcard .raillabel{display:none}
  .railcard .railscore{font-size:22px}
  .railcard .railbar,.railcard .railstats{display:none}
  .railfoot{display:none}
  /* Tap-friendly controls on the compact/tablet layout. */
  .ledgercell{width:38px;height:36px;min-width:38px;min-height:36px;font-size:10px}
  .totop{width:44px;height:44px}
  .readstamp{display:none}
  .chain{grid-template-columns:repeat(2,minmax(0,1fr))}
  .chainstage:nth-child(2)::after{display:none}
  .titlebar{padding:18px 20px;border-radius:0}
  .content{padding:20px}
  .toolbar{margin:10px -20px 16px;padding:9px 20px}
}
@media (max-width:780px){
  /* Keep the last content clear of the fixed back-to-top button and give it a
     larger, easy-to-tap target. */
  .shell{padding-bottom:calc(28px + env(safe-area-inset-bottom,0px))}
  .totop{width:44px;height:44px;right:16px;bottom:calc(16px + env(safe-area-inset-bottom,0px));font-size:18px}
  .titlebar{flex-direction:column;align-items:stretch;gap:14px}
  .titleactions{width:100%;align-items:center;justify-content:space-between}
  .titlemeta{gap:18px}
  .ticker{height:34px;margin-bottom:16px}
  .tickerstate{min-width:94px;padding:0 9px;font-size:8px;letter-spacing:1.1px}
  .tick{padding:0 13px;gap:6px}
  .tick em{font-size:8px}
  .tick b{font-size:10.5px}
  .hero{gap:20px;padding:19px}
  .seal{width:136px;height:136px}
  .herotext h1{font-size:22px}
  .netwatch-readout{margin-left:0;align-items:flex-start}
  .netwatch-foot{flex-wrap:wrap;gap:8px}
  .netwatch-foot .netspark{flex-basis:100%;order:2}
  #netwatch-shift{white-space:normal;order:1}
  .ledgerhead{flex-direction:column;align-items:flex-start;gap:10px}
  .ledgerrow{grid-template-columns:1fr auto;gap:8px 12px}
  .ledgercells{grid-column:1/-1;grid-row:2}
  .ledgerstat{grid-column:2;grid-row:1}
  /* Larger tap targets for ledger marks and chain links on narrow screens. */
  .ledgercell{width:40px;height:38px;min-width:40px;min-height:38px;font-size:11px}
  .chainlink{padding:6px 8px;font-size:10px}
  .chain{grid-template-columns:1fr}
  .chainstage::after{display:none}
  .chainstage p{min-height:0}
  .search{flex-basis:100%}
  .filters{width:100%;flex-wrap:nowrap;overflow-x:auto;scrollbar-width:none;padding-bottom:2px}
  .filters::-webkit-scrollbar{display:none}
  button.f{flex:0 0 auto;min-height:36px}
  .shown{margin-left:0}
}
@media (prefers-reduced-motion:reduce){
  html{scroll-behavior:auto}
  *{transition:none !important;animation:none !important}
  .seal:hover,.chainstage:hover,.ledgercell:hover,.ledgercell:focus-visible,.ledgercell.hot,
  .card:hover,.card:focus-within{transform:none}
  .chainstage:hover{box-shadow:none}
  .tickerwindow{overflow-x:auto;scrollbar-width:none}
  .tickerwindow::-webkit-scrollbar{display:none}
  .tickergroup[aria-hidden="true"]{display:none}
}
@media print{
  :root,:root[data-theme="dark"]{
    --paper:#fff; --app:#fff; --card:#fff; --card2:#fff;
    --line:#ccc; --line2:#ccc; --ink:#111; --txt:#222; --muted:#333; --dim:#555;
    --ev-bg:#f7f7f7; --ev-border:#ddd; --ev-txt:#222;
    --fix-bg:#f5f8f2; --fix-border:#ccd8c8; --fix-txt:#234023;
  }
  body,:root[data-theme="dark"] body{background:#fff;color:#111;background-image:none}
  .shell{max-width:100%;padding:0}
  .app,:root[data-theme="dark"] .app{display:block;border:0;box-shadow:none;border-radius:0;background:#fff}
  .rail,.toolbar,.copy,.totop,.themebtn,.livebar,.ticker{display:none}
  .titlebar,:root[data-theme="dark"] .titlebar{padding:0 0 14px;border-bottom:1px solid #ccc;background:#fff;border-radius:0}
  .content{padding:0}
  .brandname,.titlemeta b,.titletext h1{color:#111}
  .hero,:root[data-theme="dark"] .hero,
  .panel,:root[data-theme="dark"] .panel,
  .card,:root[data-theme="dark"] .card,
  .empty-state,:root[data-theme="dark"] .empty-state{background:#fff;border-color:#ccc;break-inside:avoid;box-shadow:none}
  .card::after,.card:hover::after,.card:focus-within::after{display:none}
  .card:hover,.card:focus-within,.panel:hover{background:#fff;box-shadow:none;transform:none}
  :root[data-theme="dark"] .panel.specs,
  .panel.specs:hover{background:#fff}
  .ev,:root[data-theme="dark"] .ev{background:#f7f7f7;border-color:#ddd;color:#222}
  .fix code,:root[data-theme="dark"] .fix code{background:#f5f8f2;border-color:#ccd8c8;color:#234023}
  .adv,:root[data-theme="dark"] .adv{color:#7a4a1f}
  .tone-safe,:root[data-theme="dark"] .tone-safe{--tone-bg:#e7f0e7;--tone-line:#a9c4ae;--tone-ink:#2f6b46}
  .tone-watch,:root[data-theme="dark"] .tone-watch{--tone-bg:#fbf2da;--tone-line:#ddc48b;--tone-ink:#7a5b0a}
  .tone-act,:root[data-theme="dark"] .tone-act{--tone-bg:#fbe8d8;--tone-line:#e3b184;--tone-ink:#9a4b12}
  .tone-crit,:root[data-theme="dark"] .tone-crit{--tone-bg:#f7e2de;--tone-line:#dba8a1;--tone-ink:#a32a22}
  .tone-low,:root[data-theme="dark"] .tone-low{--tone-bg:#e6eff4;--tone-line:#a9c5d5;--tone-ink:#256b86}
  .tone-unk,:root[data-theme="dark"] .tone-unk{--tone-bg:#f1ece2;--tone-line:#d8ccb6;--tone-ink:#6b5c47}
  .chip,:root[data-theme="dark"] .chip{background:var(--tone-bg,#f7f7f7);
    border-color:var(--tone-line,#ddd);color:var(--tone-ink,#333);
    print-color-adjust:exact;-webkit-print-color-adjust:exact}
  .barwrap,:root[data-theme="dark"] .barwrap,
  .meter,:root[data-theme="dark"] .meter{background:#eee;border-color:#ccc}
  .badge,:root[data-theme="dark"] .badge{background:#f2f2f2 !important;color:#333 !important}
  .ledger,.chainpanel{background:#fff;border-color:#ccc;box-shadow:none}
  .ledgerhead{background:#fff}
  .chainstage{background:#fff;break-inside:avoid}
  .ledgerrow:hover,.chainstage:hover{background:#fff;transform:none;box-shadow:none}
  .chainstage:hover .chaincount{filter:none}
  .ledgercell.hot{box-shadow:none;transform:none}
  .chainlink.hot{box-shadow:none;background:#fff;border-color:#ccc}
  .seal:hover{transform:none}
  .ledgercell,.lg i,.seal-wax,.seal-inner{print-color-adjust:exact;-webkit-print-color-adjust:exact}
  .readstamp{color:#a32a22}
  .herotext p,.why{color:#333}
}
</style>
<style>
  [data-aos]{opacity:0;transition:opacity .7s ease-out,transform .7s ease-out;transform:translateY(12px)}
   [data-aos].aos-in{opacity:1;transform:translateY(0)}
   [data-aos="fade-down"]{transform:translateY(-12px)}
   /* ---------- view switching ---------- */
   [data-view]{display:none}
   [data-view].active{display:block}
   @media print{
     [data-view]{display:block!important}
   }
  /* ---------- page separation ---------- */
  .page{margin:0 0 28px;page-break-after:always;break-after:always}
  .page:last-child{margin-bottom:0;page-break-after:avoid;break-after:avoid}
  .pagehead{display:flex;align-items:center;justify-content:space-between;gap:12px;
    padding:10px 0 14px;border-bottom:1px solid var(--line2);margin-bottom:14px}
  .pagehead .pagekicker{display:block;font:8px/1 var(--mono);letter-spacing:2px;text-transform:uppercase;color:var(--dim)}
  .pagehead h2{margin:0;font:700 17px/1.2 Cambria,Georgia,serif;color:var(--ink)}
  .pagehead .pagechip{font:9px/1 var(--mono);letter-spacing:.8px;text-transform:uppercase;color:var(--muted);
    border:1px solid var(--line);border-radius:99px;padding:3px 9px;background:var(--card2)}
  .pagefoot{margin-top:18px;padding-top:10px;border-top:1px dashed var(--line);font-size:10px;color:var(--dim);}
  @media print{
    .page{page-break-after:always;break-after:always}
    .page:last-child{page-break-after:avoid;break-after:avoid}
  }
  /* ---------- page separation (screen + print) ---------- */
  section#overview,section#ledger,section#dash,section#findings,footer#about{
    background:var(--card);
    border:1px solid var(--line2);
    border-radius:14px;
    box-shadow:0 18px 44px -30px rgba(60,40,15,.45),0 2px 6px rgba(60,40,15,.06);
    margin:0 0 26px;
    padding:22px 26px 28px;
    scroll-margin-top:24px;
  }
  .chainpanel{
    background:var(--card);
    border:1px solid var(--line2);
    border-radius:14px;
    box-shadow:0 18px 44px -30px rgba(60,40,15,.45),0 2px 6px rgba(60,40,15,.06);
    margin:0 0 26px;
    padding:22px 26px 28px;
    scroll-margin-top:24px;
  }
  .pagelabel{
    display:block;
    font:8px/1 var(--mono);
    letter-spacing:2px;
    text-transform:uppercase;
    color:var(--dim);
    margin:0 0 10px;
  }
  .pagelabel b{color:var(--brand)}
  section#overview .pagelabel,.ledgerwrap .pagelabel,.chainpanel .pagelabel,
  .dash .pagelabel,.findings .pagelabel,footer#about .pagelabel{display:block}
  section#overview:last-child,section#ledger:last-child,section#dash:last-child,
  section#findings:last-child,.chainpanel:last-child,footer#about:last-child{margin-bottom:0}
</style>
</head>
<body>
<div class="shell">
<div class="app">
'@

    $iconLink = ''
    if ($hasIcon) {
        $iconLink = '<link rel="icon" type="image/png" href="' + $IconDataUri + '">'
    }
    $head = $head.Replace('__ICONLINK__', $iconLink)
    $head = $head.Replace('<meta charset="utf-8">',
        '<meta charset="utf-8">' + "`r`n" + '<meta name="generator" content="SecLite ' + (ConvertTo-HtmlText ([string]$Meta.Version)) + ' by CoryTech">')

    [void]$sb.AppendLine($head)

    # ---------- navigation rail ----------
    [void]$sb.AppendLine('<aside class="rail">')
    [void]$sb.AppendLine('  <div class="railbrand">')
    [void]$sb.AppendLine('    <div class="mark">')
    if ($hasIcon) {
        [void]$sb.AppendLine('      <img src="' + $IconDataUri + '" alt="CoryTech" width="40" height="40">')
    } else {
        [void]$sb.AppendLine('      <svg width="24" height="24" viewBox="0 0 24 24" fill="none" aria-hidden="true">')
        [void]$sb.AppendLine('        <path d="M12 2.6l7.4 3v6c0 4.5-3 8.1-7.4 9.8-4.4-1.7-7.4-5.3-7.4-9.8v-6l7.4-3z" stroke="#a9743b" stroke-width="1.5" stroke-linejoin="round"/>')
        [void]$sb.AppendLine('        <path d="M8.7 12.2l2.3 2.3 4.4-4.6" stroke="#2f7a4f" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>')
        [void]$sb.AppendLine('      </svg>')
    }
    [void]$sb.AppendLine('    </div>')
    [void]$sb.AppendLine('    <div class="railname"><b>SecLite</b><span>Baseline Audit</span></div>')
    [void]$sb.AppendLine('  </div>')
    [void]$sb.AppendLine('  <nav class="railnav" aria-label="Report sections">')
    [void]$sb.AppendLine('    <a href="#overview" class="on">Overview</a>')
    [void]$sb.AppendLine('    <a href="#ledger">Control ledger</a>')
    [void]$sb.AppendLine('    <a href="#dashboard">Device &amp; telemetry</a>')
    [void]$sb.AppendLine('    <a href="#findings">Findings<span class="navcount">' + $total + '</span></a>')
    [void]$sb.AppendLine('    <a href="#about">About this report</a>')
    [void]$sb.AppendLine('  </nav>')
    [void]$sb.AppendLine('  <div class="railcard" style="--score:' + $ringColor + ';--score-dark:' + $ringColorDark + '">')
    [void]$sb.AppendLine('    <span class="raillabel">Security score</span>')
    [void]$sb.AppendLine('    <div class="railscore">' + $Score + '<span>/100</span></div>')
    [void]$sb.AppendLine('    <div class="railbar"><i style="width:' + $Score + '%"></i></div>')
    [void]$sb.AppendLine('    <div class="railstats"><b class="tone-crit">' + $status.Fail + '</b> failing &middot; <b class="tone-act">' + $status.Warn + '</b> partial</div>')
    [void]$sb.AppendLine('    <div class="railstats"><b class="tone-' + $covTone + '">' + $coveragePct + '%</b> coverage &middot; <b>' + $total + '</b> controls</div>')
    [void]$sb.AppendLine('  </div>')
    [void]$sb.AppendLine('  <div class="railfoot">')
    [void]$sb.AppendLine('    <span>SecLite v' + (ConvertTo-HtmlText ([string]$Meta.Version)) + '</span>')
    [void]$sb.AppendLine('    <span>scan ' + (ConvertTo-HtmlText $scanShort) + '</span>')
    [void]$sb.AppendLine('    <span>&copy; 2026 CoryTech</span>')
    [void]$sb.AppendLine('  </div>')
    [void]$sb.AppendLine('</aside>')
    [void]$sb.AppendLine('<div class="workspace">')

    # ---------- title bar ----------
    [void]$sb.AppendLine('<header class="titlebar" data-aos="fade-down">')
    [void]$sb.AppendLine('  <div class="titletext">')
    [void]$sb.AppendLine('    <span class="eyebrow">CoryTech Field Audit &middot; Case ' + (ConvertTo-HtmlText $scanShort.ToUpperInvariant()) + '</span>')
    [void]$sb.AppendLine('    <h1>Baseline security report</h1>')
    [void]$sb.AppendLine('  </div>')
    [void]$sb.AppendLine('  <div class="titleactions">')
    [void]$sb.AppendLine('    <div class="titlemeta">')
    [void]$sb.AppendLine('      <div><span>Host</span><b>' + (ConvertTo-HtmlText $Meta.Hostname) + '</b><i>' + (ConvertTo-HtmlText $Meta.User) + '</i></div>')
    [void]$sb.AppendLine('      <div><span>Platform</span><b>' + (ConvertTo-HtmlText $Meta.OSCaption) + '</b><i>build ' + (ConvertTo-HtmlText ([string]$Meta.Build)) + '</i></div>')
    [void]$sb.AppendLine('      <div><span>Scanned</span><b>' + (ConvertTo-HtmlText $Meta.ScanTime) + '</b><i title="' + (ConvertTo-HtmlText $Meta.Context) + '">' + (ConvertTo-HtmlText ([string]$Meta.Duration)) + 's &middot; ' + (ConvertTo-HtmlText $contextShort) + '</i></div>')
    [void]$sb.AppendLine('    </div>')
    [void]$sb.AppendLine('    <button class="themebtn" id="themebtn" type="button" aria-label="Switch to dark theme" aria-pressed="false" title="Switch to dark theme">')
    [void]$sb.AppendLine('      <svg class="ic-moon" viewBox="0 0 24 24" aria-hidden="true"><path d="M20.2 14.6A8.2 8.2 0 0 1 9.4 3.8 7.2 7.2 0 1 0 20.2 14.6z"/></svg>')
    [void]$sb.AppendLine('      <svg class="ic-sun" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2.5v2M12 19.5v2M2.5 12h2M19.5 12h2M5.3 5.3l1.4 1.4M17.3 17.3l1.4 1.4M18.7 5.3l-1.4 1.4M6.7 17.3l-1.4 1.4"/></svg>')
    [void]$sb.AppendLine('    </button>')
    [void]$sb.AppendLine('  </div>')
    [void]$sb.AppendLine('</header>')
    [void]$sb.AppendLine('<div class="content">')

    # ---------- live wire ticker ----------
    $tickCpuPct = -1
    $tickMemPct = -1
    $tickDiskPct = -1
    $tickCpu = '—'
    $tickMem = '—'
    $tickDisk = '—'
    $tickUptime = '—'
    $tickNet = '—'
    $tickNetTone = ''
    if ($Telemetry) {
        if ($Telemetry.Cpu) {
            $tickCpuPct = [int]$Telemetry.Cpu.Percent
            $tickCpu = "$tickCpuPct%"
        }
        if ($Telemetry.Memory) {
            $tickMemPct = [int]$Telemetry.Memory.UsedPercent
            $tickMem = "$tickMemPct%"
        }
        if ($Telemetry.Specs -and $Telemetry.Specs.Uptime) {
            $tickUptime = [string]$Telemetry.Specs.Uptime
        }
        if ($Telemetry.Network -and $Telemetry.Network.Status) {
            $tickNetStatus = $Telemetry.Network.Status
            $tickNetKind = [string]$tickNetStatus['kind']
            if ($tickNetKind -eq 'wifi' -and $null -ne $tickNetStatus['signal']) {
                $tickNet = [string]$tickNetStatus['signal'] + '%'
            } elseif ($tickNetKind -eq 'wifi') {
                $tickNet = 'Wi-Fi'
            } elseif ($tickNetKind -eq 'ethernet') {
                $tickNet = 'Wired'
            } elseif ($tickNetKind -eq 'offline') {
                $tickNet = 'Offline'
            }
            $tickNetTone = switch ([string]$tickNetStatus['strength']) {
                'excellent' { 'safe' }
                'wired'     { 'safe' }
                'good'      { 'watch' }
                'fair'      { 'act' }
                'weak'      { 'crit' }
                'offline'   { 'crit' }
                default     { '' }
            }
        }
        if ($Telemetry.Storage) {
            $tickVols = @($Telemetry.Storage.Volumes)
            if ($tickVols.Count -gt 0) {
                $tickDiskPct = [int]$tickVols[0].UsedPercent
                $tickDisk = ([string]$tickVols[0].Name + ' ' + $tickDiskPct + '%')
            }
        }
    }
    $tickCpuTone = ''
    if ($tickCpuPct -ge 0) { $tickCpuTone = Get-ToneClass -Percent $tickCpuPct }
    $tickMemTone = ''
    if ($tickMemPct -ge 0) { $tickMemTone = Get-ToneClass -Percent $tickMemPct }
    $tickDiskTone = ''
    if ($tickDiskPct -ge 0) { $tickDiskTone = Get-ToneClass -Percent $tickDiskPct }
    $tickScoreTone = Get-ToneClass -Percent $Score -HigherIsBetter

    $tickItems = @(
        [pscustomobject]@{ Label = 'Host'; Value = [string]$Meta.Hostname; Key = ''; Tone = '' }
        [pscustomobject]@{ Label = 'Score'; Value = "$Score/100"; Key = ''; Tone = $tickScoreTone }
        [pscustomobject]@{ Label = 'Fail'; Value = [string]$status.Fail; Key = ''; Tone = 'crit' }
        [pscustomobject]@{ Label = 'Partial'; Value = [string]$status.Warn; Key = ''; Tone = 'act' }
        [pscustomobject]@{ Label = 'Pass'; Value = [string]$status.Pass; Key = ''; Tone = 'safe' }
        [pscustomobject]@{ Label = 'Coverage'; Value = "$coveragePct%"; Key = ''; Tone = $covTone }
        [pscustomobject]@{ Label = 'Network'; Value = $tickNet; Key = 'net'; Tone = $tickNetTone }
        [pscustomobject]@{ Label = 'CPU'; Value = $tickCpu; Key = 'cpu'; Tone = $tickCpuTone }
        [pscustomobject]@{ Label = 'Memory'; Value = $tickMem; Key = 'mem'; Tone = $tickMemTone }
        [pscustomobject]@{ Label = 'Processes'; Value = '—'; Key = 'proc'; Tone = '' }
        [pscustomobject]@{ Label = 'Net down'; Value = '—'; Key = 'netdown'; Tone = '' }
        [pscustomobject]@{ Label = 'Net up'; Value = '—'; Key = 'netup'; Tone = '' }
        [pscustomobject]@{ Label = 'Connections'; Value = '—'; Key = 'conn'; Tone = '' }
        [pscustomobject]@{ Label = 'Disk'; Value = $tickDisk; Key = 'disk'; Tone = $tickDiskTone }
        [pscustomobject]@{ Label = 'Uptime'; Value = $tickUptime; Key = 'uptime'; Tone = '' }
        [pscustomobject]@{ Label = 'Sample'; Value = '—'; Key = 'sample'; Tone = '' }
    )
    $tickGroup = ''
    foreach ($tickItem in $tickItems) {
        $tickAttrs = ''
        if ($tickItem.Tone) { $tickAttrs += ' class="tone-' + $tickItem.Tone + '"' }
        if ($tickItem.Key) { $tickAttrs += ' data-tick="' + $tickItem.Key + '"' }
        $tickGroup += '<span class="tick"><em>' + (ConvertTo-HtmlText ([string]$tickItem.Label)) + '</em><b' + $tickAttrs + '>' + (ConvertTo-HtmlText ([string]$tickItem.Value)) + '</b></span>'
    }
    [void]$sb.AppendLine('<div class="ticker" id="liveticker" data-state="snapshot" aria-label="Scrolling device telemetry">')
    [void]$sb.AppendLine('  <span class="tickerstate"><i aria-hidden="true"></i><b id="tickerstateword">Snapshot</b></span>')
    [void]$sb.AppendLine('  <div class="tickerwindow"><div class="tickertrack">')
    [void]$sb.AppendLine('    <div class="tickergroup">' + $tickGroup + '</div>')
    [void]$sb.AppendLine('    <div class="tickergroup" aria-hidden="true">' + $tickGroup + '</div>')
    [void]$sb.AppendLine('  </div></div>')
    [void]$sb.AppendLine('</div>')

    # ---------- hero ----------
    [void]$sb.AppendLine('<section class="hero" id="overview" data-view="overview" data-aos="fade-up" style="--score:' + $ringColor + ';--score-dark:' + $ringColorDark + '">')
    [void]$sb.AppendLine('  <div class="pagelabel"><b>PAGE 1</b> &middot; VERDICT</div>')
    [void]$sb.AppendLine('  <span class="readstamp" aria-hidden="true">READ-ONLY<i>EXAMINATION</i></span>')
    [void]$sb.AppendLine('  <div class="seal">')
    [void]$sb.AppendLine('    <svg viewBox="0 0 150 150" role="img" aria-label="Security score ' + $Score + ' out of 100. Verdict: ' + (ConvertTo-HtmlText $grade) + '.">')
    [void]$sb.AppendLine('      <defs>')
    [void]$sb.AppendLine('        <path id="sealArc" d="M 75,75 m -55,0 a 55,55 0 1,1 110,0"/>')
    [void]$sb.AppendLine('        <radialGradient id="sealGloss" cx="34%" cy="26%" r="82%">')
    [void]$sb.AppendLine('          <stop offset="0" stop-color="#fff" stop-opacity=".26"/>')
    [void]$sb.AppendLine('          <stop offset=".55" stop-color="#fff" stop-opacity="0"/>')
    [void]$sb.AppendLine('          <stop offset="1" stop-color="#000" stop-opacity=".2"/>')
    [void]$sb.AppendLine('        </radialGradient>')
    [void]$sb.AppendLine('      </defs>')
    [void]$sb.AppendLine('      <path class="seal-wax" d="' + $sealPath + '"/>')
    [void]$sb.AppendLine('      <circle class="seal-shade" cx="75" cy="76" r="59"/>')
    [void]$sb.AppendLine('      <circle class="seal-inner" cx="75" cy="75" r="57"/>')
    [void]$sb.AppendLine('      <circle class="seal-rim" cx="75" cy="75" r="57"/>')
    [void]$sb.AppendLine('      <circle cx="75" cy="75" r="57" fill="url(#sealGloss)"/>')
    [void]$sb.AppendLine('      <text class="seal-arc"><textPath href="#sealArc" startOffset="50%" text-anchor="middle">SECLITE &middot; BASELINE VERDICT</textPath></text>')
    [void]$sb.AppendLine('      <text class="seal-score" x="75" y="84" text-anchor="middle">' + $Score + '</text>')
    [void]$sb.AppendLine('      <text class="seal-of" x="75" y="99" text-anchor="middle">OUT OF 100</text>')
    [void]$sb.AppendLine('      <text class="seal-verdict" x="75" y="116" text-anchor="middle">' + (ConvertTo-HtmlText $grade.ToUpperInvariant()) + '</text>')
    [void]$sb.AppendLine('      <text class="seal-case" x="75" y="132" text-anchor="middle">CASE ' + (ConvertTo-HtmlText $scanShort.ToUpperInvariant()) + '</text>')
    [void]$sb.AppendLine('    </svg>')
    [void]$sb.AppendLine('  </div>')
    [void]$sb.AppendLine('  <div class="herotext">')
    [void]$sb.AppendLine('    <h1>' + (ConvertTo-HtmlText $grade) + ' <small>&mdash; ' + $total + ' controls checked</small></h1>')
    [void]$sb.AppendLine('    <p>' + (ConvertTo-HtmlText $gradeText) + '</p>')
    [void]$sb.AppendLine('    <div class="chips">')
    [void]$sb.AppendLine('      <span class="chip tone-crit"><i class="dot c"></i>' + $status.Fail + ' failing</span>')
    [void]$sb.AppendLine('      <span class="chip tone-act"><i class="dot h"></i>' + $status.Warn + ' partial</span>')
    [void]$sb.AppendLine('      <span class="chip tone-crit"><i class="dot c"></i>' + $counts.Critical + ' critical controls</span>')
    [void]$sb.AppendLine('      <span class="chip tone-act"><i class="dot h"></i>' + $counts.High + ' high</span>')
    [void]$sb.AppendLine('      <span class="chip tone-watch"><i class="dot m"></i>' + $counts.Medium + ' medium</span>')
    [void]$sb.AppendLine('      <span class="chip tone-low"><i class="dot l"></i>' + $counts.Low + ' low</span>')
    [void]$sb.AppendLine('      <span class="chip tone-safe"><i class="dot p"></i>' + $status.Pass + ' passing</span>')
    [void]$sb.AppendLine('      <span class="chip tone-' + $covTone + '"><i class="dot ' + $covDot + '"></i>' + (ConvertTo-HtmlText ([string]$coveragePct)) + '% coverage</span>')
    if ($status.Unknown -gt 0) {
        [void]$sb.AppendLine('      <span class="chip tone-unk"><i class="dot u"></i>' + $status.Unknown + ' unknown</span>')
    }
    [void]$sb.AppendLine('    </div>')
    [void]$sb.AppendLine('  </div>')
    [void]$sb.AppendLine('</section>')
    # ---------- executive summary + history ----------
    $actionableHere = @($Findings | Where-Object { $_.Status -in @('Fail','Warn') })
    $weightMap = @{ Critical = 25; High = 10; Medium = 4; Low = 1 }
    [void]$sb.AppendLine('<div class="panel execsummary" data-view="overview">')
    [void]$sb.AppendLine('  <h2>Executive summary <span>One page</span></h2>')
    [void]$sb.AppendLine('  <p class="sub">Score ' + $Score + '/100 (' + (ConvertTo-HtmlText $grade) + '), coverage ' + $coveragePct + '%, ' + $status.Fail + ' fail, ' + $status.Warn + ' warn, ' + $status.Unknown + ' unknown. Top actions: ' + (($actionableHere | Sort-Object @{Expression={ -($weightMap[$_.Severity]) }} | Select-Object -First 3 | ForEach-Object { $_.Id }) -join ', ') + '.</p>')
    [void]$sb.AppendLine('  <button type="button" class="printbtn" onclick="window.print()">Print / Save as PDF</button>')
    [void]$sb.AppendLine('</div>')
    if ($History -and $History.Count -gt 1) {
        [void]$sb.AppendLine('<div class="panel historychart" data-view="overview">')
        [void]$sb.AppendLine('  <h2>Score history</h2>')
        # build svg
        $pts = @()
        $i = 0
        $n = $History.Count
        foreach ($h in $History) {
            $x = 20 + ($i * (260 / [math]::Max(1,$n-1)))
            $y = 90 - ([math]::Round($h.Score * 0.8))
            $pts += "$x,$y"
            $i++
        }
        $poly = $pts -join ' '
        [void]$sb.AppendLine('  <svg viewBox="0 0 300 100" width="100%" height="100" role="img" aria-label="Score history">')
        [void]$sb.AppendLine('    <polyline points="' + $poly + '" fill="none" stroke="var(--brand)" stroke-width="2"/>')
        [void]$sb.AppendLine('  </svg>')
        [void]$sb.AppendLine('</div>')
    }

    # ---------- control ledger ----------
    [void]$sb.AppendLine('<section class="ledgerwrap" id="ledger" data-view="ledger" data-aos="fade-up">')
    [void]$sb.AppendLine('<div class="pagelabel"><b>PAGE 2</b> &middot; CONTROL LEDGER</div>')
    [void]$sb.AppendLine('<div class="ledger">')
    [void]$sb.AppendLine('  <div class="ledgerhead">')
    [void]$sb.AppendLine('    <div>')
    [void]$sb.AppendLine('      <span class="kicker">Control ledger</span>')
    [void]$sb.AppendLine('      <h2>Every check, one look</h2>')
    [void]$sb.AppendLine('      <p class="ledgerhint" id="ledgerhint">' + $total + ' marks, one per control. Click a mark to pull its evidence.</p>')
    [void]$sb.AppendLine('    </div>')
    [void]$sb.AppendLine('    <div class="ledgerlegend" aria-hidden="true">')
    [void]$sb.AppendLine('      <span class="lg"><i class="fail"></i>Fail</span>')
    [void]$sb.AppendLine('      <span class="lg"><i class="warn"></i>Partial</span>')
    [void]$sb.AppendLine('      <span class="lg"><i class="pass"></i>Pass</span>')
    [void]$sb.AppendLine('      <span class="lg"><i class="unk"></i>Unknown</span>')
    [void]$sb.AppendLine('      <span class="lg"><i class="info"></i>Info</span>')
    [void]$sb.AppendLine('    </div>')
    [void]$sb.AppendLine('  </div>')
    [void]$sb.AppendLine('  <div class="ledgerbody">')
    foreach ($cat in $categoryOrder) {
        $catItems = @($Findings | Where-Object { $_.Category -eq $cat })
        if ($catItems.Count -eq 0) { continue }
        $failCount = @($catItems | Where-Object { $_.Status -eq 'Fail' }).Count
        $warnCount = @($catItems | Where-Object { $_.Status -eq 'Warn' }).Count
        $passCount = @($catItems | Where-Object { $_.Status -eq 'Pass' }).Count
        $unkCount = @($catItems | Where-Object { $_.Status -eq 'Unknown' }).Count
        $infoCount = @($catItems | Where-Object { $_.Status -eq 'Info' }).Count
        $openCount = $failCount + $warnCount
        $zeroClass = ''
        if ($openCount -eq 0) { $zeroClass = 'zero' }
        $stat = '<b class="' + $zeroClass + '">' + $failCount + '</b>fail &middot; ' + $warnCount + ' partial &middot; ' + $passCount + ' pass'
        if ($unkCount -gt 0) { $stat += ' &middot; ' + $unkCount + ' unk' }
        if ($infoCount -gt 0) { $stat += ' &middot; ' + $infoCount + ' info' }
        [void]$sb.AppendLine('    <div class="ledgerrow">')
        [void]$sb.AppendLine('      <div class="ledgercat"><b>' + (ConvertTo-HtmlText $cat) + '</b><span>' + $catItems.Count + ' controls</span></div>')
        [void]$sb.AppendLine('      <div class="ledgercells">')
        foreach ($f in $catItems) {
            $sevCss = $sevVar[[string]$f.Severity]
            if (-not $sevCss) { $sevCss = 'var(--unk)' }
            $cellNum = [string]$f.Id
            if ($cellNum.Length -gt 2) { $cellNum = $cellNum.Substring($cellNum.Length - 2) }
            $aria = [string]$f.Id + ', ' + $f.Status + ', ' + $f.Title + ', ' + $f.Severity
            [void]$sb.AppendLine('        <button class="ledgercell jump" type="button" data-id="' + (ConvertTo-HtmlText $f.Id) + '" data-status="' + (ConvertTo-HtmlText $f.Status) + '" data-title="' + (ConvertTo-HtmlText $f.Title) + '" style="--sev:' + $sevCss + '" aria-label="' + (ConvertTo-HtmlText $aria) + '" title="' + (ConvertTo-HtmlText $aria) + '">' + (ConvertTo-HtmlText $cellNum) + '</button>')
        }
        [void]$sb.AppendLine('      </div>')
        [void]$sb.AppendLine('      <div class="ledgerstat">' + $stat + '</div>')
        [void]$sb.AppendLine('    </div>')
    }
    [void]$sb.AppendLine('  </div>')
    [void]$sb.AppendLine('</div>')

    # ---------- exposure chain ----------
    [void]$sb.AppendLine('<div class="panel chainpanel" data-view="overview" data-aos="fade-up">')
    [void]$sb.AppendLine('  <div class="pagelabel"><b>PAGE 3</b> &middot; EXPOSURE CHAIN</div>')
    [void]$sb.AppendLine('  <h2>Exposure chain <span>Derived narrative</span></h2>')
    [void]$sb.AppendLine('  <p class="sub">Failed and partial controls are mapped to the stage they weaken. This is a configuration narrative, not evidence of compromise.</p>')
    [void]$sb.AppendLine('  <div class="chain">')
    $stageNo = 0
    foreach ($stage in $chainStages) {
        $stageNo++
        $stageFindings = @($Findings | Where-Object { $stage.Ids -contains $_.Id })
        $active = @($stageFindings | Where-Object { $_.Status -eq 'Fail' -or $_.Status -eq 'Warn' } | Sort-Object { $script:SevRank[[string]$_.Severity] })
        $acc = 'var(--ok)'
        if ($active.Count -gt 0) {
            $acc = $sevVar[[string]$active[0].Severity]
            if (-not $acc) { $acc = 'var(--unk)' }
        }
        $countClass = 'chaincount'
        if ($active.Count -eq 0) { $countClass = 'chaincount clear' }
        [void]$sb.AppendLine('    <div class="chainstage" style="--acc:' + $acc + '">')
        [void]$sb.AppendLine('      <span class="chainnum">STAGE ' + $stageNo.ToString('00') + '</span>')
        [void]$sb.AppendLine('      <b>' + (ConvertTo-HtmlText $stage.Label) + '</b>')
        [void]$sb.AppendLine('      <p>' + (ConvertTo-HtmlText $stage.Blurb) + '</p>')
        [void]$sb.AppendLine('      <div class="chainlinks">')
        if ($active.Count -eq 0) {
            [void]$sb.AppendLine('        <span class="chainempty">No enabling gaps</span>')
        } else {
            foreach ($af in ($active | Select-Object -First 6)) {
                $linkTitle = [string]$af.Id + ' · ' + $af.Title + ' · ' + $af.Status
                [void]$sb.AppendLine('        <a class="chainlink jump" href="#c-' + (ConvertTo-HtmlText $af.Id) + '" data-id="' + (ConvertTo-HtmlText $af.Id) + '" title="' + (ConvertTo-HtmlText $linkTitle) + '">' + (ConvertTo-HtmlText $af.Id) + '</a>')
            }
            if ($active.Count -gt 6) {
                [void]$sb.AppendLine('        <span class="chainmore">+' + ($active.Count - 6) + ' more</span>')
            }
        }
        [void]$sb.AppendLine('      </div>')
        if ($active.Count -eq 0) {
            [void]$sb.AppendLine('      <span class="' + $countClass + '">clear</span>')
        } else {
            [void]$sb.AppendLine('      <span class="' + $countClass + '">' + $active.Count + ' active</span>')
        }
        [void]$sb.AppendLine('    </div>')
    }
    [void]$sb.AppendLine('  </div>')
    [void]$sb.AppendLine('  <div class="chainfoot"><b>Visibility gaps</b> &mdash; controls that decide whether the chain would be seen:')
    $visActive = @($Findings | Where-Object { ($visibilityIds -contains $_.Id) -and ($_.Status -eq 'Fail' -or $_.Status -eq 'Warn') })
    if ($visActive.Count -eq 0) {
        [void]$sb.AppendLine('    <span class="chainempty">none detected</span>')
    } else {
        foreach ($vf in $visActive) {
            [void]$sb.AppendLine('    <a class="chainlink jump" href="#c-' + (ConvertTo-HtmlText $vf.Id) + '" data-id="' + (ConvertTo-HtmlText $vf.Id) + '" title="' + (ConvertTo-HtmlText ([string]$vf.Id + ' · ' + $vf.Title + ' · ' + $vf.Status)) + '">' + (ConvertTo-HtmlText $vf.Id) + '</a>')
        }
    }
    [void]$sb.AppendLine('  </div>')
    [void]$sb.AppendLine('</div>')
    [void]$sb.AppendLine('</section>')

    # ---------- dashboard ----------
    if ($Telemetry) {
        $specs = $Telemetry.Specs
        $mem = $Telemetry.Memory
        $cpu = $Telemetry.Cpu
        $net = $Telemetry.Network
        $sto = $Telemetry.Storage

        $netStatus = $null
        if ($net.Status) { $netStatus = $net.Status }
        $netKind = 'unknown'; $netStrength = 'unknown'; $netSignal = $null
        $netAdapter = ''; $netSsid = ''; $netLink = ''; $netRadio = ''; $netChannel = ''
        if ($netStatus) {
            $netKind = [string]$netStatus['kind']
            $netStrength = [string]$netStatus['strength']
            $netSignal = $netStatus['signal']
            $netAdapter = [string]$netStatus['adapter']
            $netSsid = [string]$netStatus['ssid']
            $netLink = [string]$netStatus['link']
            $netRadio = [string]$netStatus['radio']
            $netChannel = [string]$netStatus['channel']
        }
        $netLevel = 0
        if ($netKind -eq 'ethernet') { $netLevel = 4 }
        elseif ($netKind -eq 'wifi' -and $null -ne $netSignal) {
            if ([int]$netSignal -ge 80) { $netLevel = 4 }
            elseif ([int]$netSignal -ge 60) { $netLevel = 3 }
            elseif ([int]$netSignal -ge 40) { $netLevel = 2 }
            else { $netLevel = 1 }
        }
        $netTone = switch ($netStrength) {
            'excellent' { 'safe' }
            'wired'     { 'safe' }
            'good'      { 'watch' }
            'fair'      { 'act' }
            'weak'      { 'crit' }
            'offline'   { 'crit' }
            default     { '' }
        }
        $netToneClass = ''
        if ($netTone) { $netToneClass = ' tone-' + $netTone }
        $netWord = switch ($netStrength) {
            'excellent' { 'Strong' }
            'good'      { 'Good' }
            'fair'      { 'Fair' }
            'weak'      { 'Weak' }
            'wired'     { 'Wired' }
            'offline'   { 'Offline' }
            default     { 'Unknown' }
        }
        $netLabel = switch ($netKind) {
            'wifi'     { $netWord + ' signal' }
            'ethernet' { 'Wired link' }
            'offline'  { 'No connection' }
            default    { 'Connection unknown' }
        }
        $netValue = '—'
        if ($netKind -eq 'wifi') {
            if ($null -ne $netSignal) { $netValue = [string][int]$netSignal + '%' }
            else { $netValue = 'Wi-Fi' }
        } elseif ($netKind -eq 'ethernet') { $netValue = 'Wired' }
        elseif ($netKind -eq 'offline') { $netValue = 'Down' }
        $netDetail = switch ($netKind) {
            'wifi'     { if ($netSsid) { 'Connected to ' + $netSsid + '. Every radio sample is compared for shifts.' } else { 'Wireless link is up. Windows did not report an SSID.' } }
            'ethernet' { if ($netAdapter) { 'Wired link on ' + $netAdapter + '. No radio signal to track.' } else { 'Wired link is up. No radio signal to track.' } }
            'offline'  { 'No adapter is reporting a link. The device is offline.' }
            default    { 'Waiting for a network adapter report.' }
        }
        $netRadioText = '—'
        if ($netKind -eq 'wifi') {
            $netRadioText = $netRadio
            if (-not $netRadioText) { $netRadioText = 'Wi-Fi' }
            if ($netChannel) { $netRadioText += ' · ch ' + $netChannel }
        } elseif ($netKind -eq 'ethernet') { $netRadioText = 'Ethernet' }
        $netSignalAttr = ''
        if ($null -ne $netSignal) { $netSignalAttr = ' data-signal="' + [string][int]$netSignal + '"' }
        $netTrendText = switch ($netKind) {
            'wifi'     { 'Baseline' }
            'ethernet' { 'Wired' }
            'offline'  { 'No link' }
            default    { 'Unknown' }
        }

        [void]$sb.AppendLine('<section class="dash" id="dashboard" data-view="dashboard" data-aos="fade-up">')
        [void]$sb.AppendLine('<div class="pagelabel"><b>PAGE 4</b> &middot; DEVICE &amp; TELEMETRY</div>')
        [void]$sb.AppendLine('<div class="livebar" id="livebar" data-state="snapshot">')
        [void]$sb.AppendLine('  <span class="livedot" aria-hidden="true"></span>')
        [void]$sb.AppendLine('  <b id="livestate">Snapshot</b>')
        [void]$sb.AppendLine('  <span id="livetime">Telemetry captured during the scan</span>')
        [void]$sb.AppendLine('  <span class="livehint" id="livehint">Live.cmd keeps this dashboard updating every second, even while the page is closed.</span>')
        [void]$sb.AppendLine('</div>')

        # connection watch
        [void]$sb.AppendLine('<article class="panel netwatch' + $netToneClass + '" id="netwatch" data-kind="' + (ConvertTo-HtmlText $netKind) + '" data-strength="' + (ConvertTo-HtmlText $netStrength) + '" data-level="' + $netLevel + '"' + $netSignalAttr + ' data-aos="fade-up">')
        [void]$sb.AppendLine('  <div class="netwatch-head">')
        [void]$sb.AppendLine('    <div class="netwatch-icon" aria-hidden="true">')
        [void]$sb.AppendLine('      <span class="netbars"><i></i><i></i><i></i><i></i></span>')
        [void]$sb.AppendLine('      <svg class="netplug" viewBox="0 0 32 32"><rect x="7" y="5" width="18" height="14" rx="2"/><path d="M12 10h8v4h-8z"/><path d="M11 19v6M16 19v6M21 19v6"/></svg>')
        [void]$sb.AppendLine('      <svg class="netoff" viewBox="0 0 32 32"><circle cx="16" cy="16" r="9"/><path d="M9.6 9.6l12.8 12.8"/></svg>')
        [void]$sb.AppendLine('      <span class="netring"></span>')
        [void]$sb.AppendLine('    </div>')
        [void]$sb.AppendLine('    <div class="netwatch-title">')
        [void]$sb.AppendLine('      <span class="netwatch-kicker">Connection watch <i id="netwatch-live">Scan sample</i></span>')
        [void]$sb.AppendLine('      <h2 id="netwatch-label" aria-live="polite">' + (ConvertTo-HtmlText $netLabel) + '</h2>')
        [void]$sb.AppendLine('      <p class="sub" id="netwatch-detail">' + (ConvertTo-HtmlText $netDetail) + '</p>')
        [void]$sb.AppendLine('    </div>')
        [void]$sb.AppendLine('    <div class="netwatch-readout">')
        [void]$sb.AppendLine('      <b id="netwatch-value">' + (ConvertTo-HtmlText $netValue) + '</b>')
        [void]$sb.AppendLine('      <span class="netwatch-trend" id="netwatch-trend">' + (ConvertTo-HtmlText $netTrendText) + '</span>')
        [void]$sb.AppendLine('    </div>')
        [void]$sb.AppendLine('  </div>')
        [void]$sb.AppendLine('  <div class="netwatch-grid">')
        [void]$sb.AppendLine('    <div><span>SSID</span><b id="netwatch-ssid">' + (ConvertTo-HtmlText $(if ($netSsid) { $netSsid } else { '—' })) + '</b></div>')
        [void]$sb.AppendLine('    <div><span>Adapter</span><b id="netwatch-adapter">' + (ConvertTo-HtmlText $(if ($netAdapter) { $netAdapter } else { '—' })) + '</b></div>')
        [void]$sb.AppendLine('    <div><span>Link</span><b id="netwatch-link">' + (ConvertTo-HtmlText $(if ($netLink) { $netLink } else { '—' })) + '</b></div>')
        [void]$sb.AppendLine('    <div><span>Radio / channel</span><b id="netwatch-radio">' + (ConvertTo-HtmlText $netRadioText) + '</b></div>')
        [void]$sb.AppendLine('    <div><span>Throughput</span><b><span id="netwatch-down">—</span> down &middot; <span id="netwatch-up">—</span> up</b></div>')
        [void]$sb.AppendLine('    <div><span>Connections</span><b id="netwatch-conn">' + [int]$net.Connections + '</b></div>')
        [void]$sb.AppendLine('  </div>')
        [void]$sb.AppendLine('  <div class="netwatch-foot">')
        [void]$sb.AppendLine('    <svg class="netspark" id="netwatch-spark" viewBox="0 0 300 40" preserveAspectRatio="none" aria-hidden="true">')
        [void]$sb.AppendLine('      <defs><linearGradient id="netsparkfill" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="currentColor" stop-opacity=".3"/><stop offset="1" stop-color="currentColor" stop-opacity="0"/></linearGradient></defs>')
        [void]$sb.AppendLine('      <path class="netspark-area" id="netwatch-spark-area" fill="url(#netsparkfill)"/>')
        [void]$sb.AppendLine('      <path class="netspark-line" id="netwatch-spark-line"/>')
        [void]$sb.AppendLine('    </svg>')
        [void]$sb.AppendLine('    <span id="netwatch-shift">Signal history appears once the live feed samples.</span>')
        [void]$sb.AppendLine('  </div>')
        [void]$sb.AppendLine('</article>')

        # device specifications
        [void]$sb.AppendLine('<article class="panel specs" data-aos="fade-up">')
        [void]$sb.AppendLine('  <h2>Device specifications <span>Host inventory</span></h2>')
        [void]$sb.AppendLine('  <p class="sub">Collected locally through WMI/CIM during this scan.</p>')
        [void]$sb.AppendLine('  <dl class="kv">')
        $specRows = [ordered]@{
            'Device'           = $specs['Device']
            'Type'             = $specs['Type']
            'Processor'        = $specs['CPU']
            'Architecture'     = $specs['Architecture']
            'Cores'            = $specs['Cores']
            'Memory'           = $specs['Memory']
            'Memory modules'   = $specs['MemoryStick']
            'Graphics'         = $specs['GPU']
            'Storage'          = $specs['Storage']
            'Operating system' = $specs['OS']
            'OS installed'     = $specs['OSInstall']
            'Motherboard'      = $specs['Board']
            'BIOS'             = $specs['BIOS']
            'Uptime'           = $specs['Uptime']
        }
        foreach ($label in $specRows.Keys) {
            $value = [string]$specRows[$label]
            if ([string]::IsNullOrWhiteSpace($value)) { continue }
            $ddId = ''
            if ($label -eq 'Uptime') { $ddId = ' id="live-uptime"' }
            [void]$sb.AppendLine('    <div><dt>' + (ConvertTo-HtmlText $label) + '</dt><dd' + $ddId + '>' + (ConvertTo-HtmlText $value) + '</dd></div>')
        }
        [void]$sb.AppendLine('  </dl>')
        [void]$sb.AppendLine('</article>')

        # memory
        $memPct = [int]$mem.UsedPercent
        $memTone = Get-ToneClass -Percent $memPct
        [void]$sb.AppendLine('<article class="panel" data-aos="fade-up">')
        [void]$sb.AppendLine('  <h2>Memory <span id="mem-src">Scan sample</span></h2>')
        [void]$sb.AppendLine('  <p class="sub">Physical RAM in use and the programs holding it, grouped per process name.</p>')
        [void]$sb.AppendLine('  <div class="statline">')
        [void]$sb.AppendLine('    <div><span>Used</span><b id="live-mem-pct" class="big pct tone-' + $memTone + '">' + $memPct + '%<span class="pctword" id="live-mem-word">' + $toneWord[$memTone] + '</span></b></div>')
        [void]$sb.AppendLine('    <div><span>In use</span><b><span id="live-mem-used">' + (ConvertTo-HtmlText $mem.UsedDisplay) + '</span> of <span id="live-mem-total">' + (ConvertTo-HtmlText $mem.TotalDisplay) + '</span></b></div>')
        [void]$sb.AppendLine('    <div><span>Free</span><b id="live-mem-free">' + (ConvertTo-HtmlText $mem.FreeDisplay) + '</b></div>')
        [void]$sb.AppendLine('    <div><span>Processes</span><b id="live-mem-procs">&mdash;</b></div>')
        [void]$sb.AppendLine('  </div>')
        [void]$sb.AppendLine('  <div class="barwrap"><i id="live-mem-bar" class="' + (Get-UseClass -Percent $memPct) + '" style="width:' + $memPct + '%"></i></div>')
        [void]$sb.AppendLine('  <h3 class="mini">Largest programs by memory</h3>')
        [void]$sb.AppendLine('  <div id="live-mem-list">')
        if (@($mem.Top).Count -eq 0) {
            [void]$sb.AppendLine('  <p class="empty">No process data available.</p>')
        }
        foreach ($p in @($mem.Top)) {
            [void]$sb.AppendLine('  <div class="row"><div class="lbl">' + (ConvertTo-HtmlText $p.Name) + '</div><div class="num">' + (ConvertTo-HtmlText $p.Display) + ' &middot; ' + [int]$p.Percent + '%</div><div class="meter"><i style="width:' + [int]$p.BarPercent + '%"></i></div></div>')
        }
        [void]$sb.AppendLine('  </div>')
        [void]$sb.AppendLine('</article>')

        # cpu
        $cpuPct = [int]$cpu.Percent
        $cpuTone = Get-ToneClass -Percent $cpuPct
        [void]$sb.AppendLine('<article class="panel" data-aos="fade-up">')
        [void]$sb.AppendLine('  <h2>CPU <span id="cpu-src">Scan sample</span></h2>')
        [void]$sb.AppendLine('  <p class="sub">Processor time per program, sampled over one second. Idle time is excluded, so this reflects real load.</p>')
        [void]$sb.AppendLine('  <div class="statline">')
        [void]$sb.AppendLine('    <div><span>Utilisation</span><b id="live-cpu-pct" class="big pct tone-' + $cpuTone + '">' + $cpuPct + '%<span class="pctword" id="live-cpu-word">' + $toneWord[$cpuTone] + '</span></b></div>')
        [void]$sb.AppendLine('    <div><span>Logical processors</span><b id="live-cpu-logical">' + [int]$cpu.Logical + '</b></div>')
        [void]$sb.AppendLine('  </div>')
        [void]$sb.AppendLine('  <div class="barwrap"><i id="live-cpu-bar" class="' + (Get-UseClass -Percent $cpuPct) + '" style="width:' + $cpuPct + '%"></i></div>')
        [void]$sb.AppendLine('  <h3 class="mini">Busiest programs</h3>')
        [void]$sb.AppendLine('  <div id="live-cpu-list">')
        if (@($cpu.Top).Count -eq 0) {
            [void]$sb.AppendLine('  <p class="empty">No CPU samples recorded during the scan.</p>')
        }
        foreach ($p in @($cpu.Top)) {
            [void]$sb.AppendLine('  <div class="row"><div class="lbl">' + (ConvertTo-HtmlText $p.Name) + '</div><div class="num">' + (ConvertTo-HtmlText $p.Display) + '</div><div class="meter"><i style="width:' + [int]$p.BarPercent + '%"></i></div></div>')
        }
        [void]$sb.AppendLine('  </div>')
        [void]$sb.AppendLine('</article>')

        # network
        [void]$sb.AppendLine('<article class="panel" data-aos="fade-up">')
        [void]$sb.AppendLine('  <h2>Network <span id="net-src">Since boot</span></h2>')
        [void]$sb.AppendLine('  <p class="sub">Adapter totals since boot plus established TCP connections by owning process. Windows does not expose per-app bandwidth, so connection counts are the honest proxy.</p>')
        [void]$sb.AppendLine('  <div class="statline">')
        [void]$sb.AppendLine('    <div><span>Received</span><b id="live-net-recv">' + (ConvertTo-HtmlText $net.ReceivedDisplay) + '</b></div>')
        [void]$sb.AppendLine('    <div><span>Sent</span><b id="live-net-sent">' + (ConvertTo-HtmlText $net.SentDisplay) + '</b></div>')
        [void]$sb.AppendLine('    <div><span>Rate</span><b><span id="live-net-down">&mdash;</span> down &middot; <span id="live-net-up">&mdash;</span> up</b></div>')
        [void]$sb.AppendLine('    <div><span>Established</span><b><span id="live-net-conn">' + [int]$net.Connections + '</span> connections</b></div>')
        [void]$sb.AppendLine('  </div>')
        [void]$sb.AppendLine('  <h3 class="mini">Connections by process</h3>')
        [void]$sb.AppendLine('  <div id="live-net-list">')
        if (@($net.Top).Count -eq 0) {
            [void]$sb.AppendLine('  <p class="empty">No established TCP connections at scan time.</p>')
        }
        foreach ($p in @($net.Top)) {
            [void]$sb.AppendLine('  <div class="row"><div class="lbl">' + (ConvertTo-HtmlText $p.Name) + '</div><div class="num">' + (ConvertTo-HtmlText $p.Display) + '</div><div class="meter"><i style="width:' + [int]$p.BarPercent + '%"></i></div></div>')
        }
        [void]$sb.AppendLine('  </div>')
        [void]$sb.AppendLine('  <h3 class="mini">Active adapters</h3>')
        [void]$sb.AppendLine('  <div id="live-net-adapters">')
        if (@($net.Adapters).Count -eq 0) {
            [void]$sb.AppendLine('  <p class="empty">No connected network adapters reported.</p>')
        }
        foreach ($a in @($net.Adapters)) {
            $bitsHtml = @()
            if ($a.Link) { $bitsHtml += (ConvertTo-HtmlText $a.Link) }
            $bitsHtml += ('sent ' + (ConvertTo-HtmlText $a.Sent))
            $bitsHtml += ('recv ' + (ConvertTo-HtmlText $a.Receive))
            [void]$sb.AppendLine('  <div class="row"><div class="lbl">' + (ConvertTo-HtmlText $a.Name) + '</div><div class="num">' + ($bitsHtml -join ' &middot; ') + '</div></div>')
        }
        [void]$sb.AppendLine('  </div>')
        [void]$sb.AppendLine('</article>')

        # storage
        [void]$sb.AppendLine('<article class="panel" data-aos="fade-up">')
        [void]$sb.AppendLine('  <h2>Storage <span>Volumes</span></h2>')
        [void]$sb.AppendLine('  <p class="sub">Per-volume usage, plus the largest installed programs from their uninstall entries. Sizes are registry estimates, not a disk scan.</p>')
        [void]$sb.AppendLine('  <h3 class="mini">Volumes</h3>')
        [void]$sb.AppendLine('  <div id="live-volumes">')
        if (@($sto.Volumes).Count -eq 0) {
            [void]$sb.AppendLine('  <p class="empty">No fixed volumes reported.</p>')
        }
        foreach ($v in @($sto.Volumes)) {
            $volPct = [int]$v.UsedPercent
            $volTone = Get-ToneClass -Percent $volPct
            [void]$sb.AppendLine('  <div class="row"><div class="lbl">' + (ConvertTo-HtmlText $v.Name) + ' &middot; ' + (ConvertTo-HtmlText $v.Display) + '</div><div class="num"><span class="pctmini tone-' + $volTone + '">' + $volPct + '% used</span></div><div class="meter"><i class="' + (Get-UseClass -Percent $volPct) + '" style="width:' + $volPct + '%"></i></div></div>')
        }
        [void]$sb.AppendLine('  </div>')
        [void]$sb.AppendLine('  <h3 class="mini">Largest installed programs</h3>')
        if (@($sto.Apps).Count -eq 0) {
            [void]$sb.AppendLine('  <p class="empty">No installed-program size estimates available.</p>')
        }
        foreach ($a in @($sto.Apps)) {
            [void]$sb.AppendLine('  <div class="row"><div class="lbl">' + (ConvertTo-HtmlText $a.Name) + '</div><div class="num">' + (ConvertTo-HtmlText $a.Display) + '</div><div class="meter"><i style="width:' + [int]$a.BarPercent + '%"></i></div></div>')
        }
        [void]$sb.AppendLine('</article>')

        [void]$sb.AppendLine('</section>')
    }

    # ---------- findings ----------
    [void]$sb.AppendLine('<section class="findings" id="findings" data-view="findings">')
    [void]$sb.AppendLine('<div class="pagelabel"><b>PAGE 5</b> &middot; FINDINGS</div>')
    # Score explained panel
    $unknowns = @($Findings | Where-Object { $_.Status -eq 'Unknown' })
    [void]$sb.AppendLine('<div class="scoreexplain">')
    [void]$sb.AppendLine('  <h3>How the score works</h3>')
    [void]$sb.AppendLine('  <p class="sub">Pass earns full weight, Warn earns half, Fail earns zero. Unknown and Info are excluded; coverage shows how much was measurable.</p>')
    [void]$sb.AppendLine('  <table class="weighttable"><tr><th>Severity</th><th>Weight</th></tr>')
    [void]$sb.AppendLine('    <tr><td>Critical</td><td>25</td></tr>')
    [void]$sb.AppendLine('    <tr><td>High</td><td>10</td></tr>')
    [void]$sb.AppendLine('    <tr><td>Medium</td><td>4</td></tr>')
    [void]$sb.AppendLine('    <tr><td>Low</td><td>1</td></tr>')
    [void]$sb.AppendLine('  </table>')
    if ($unknowns) {
        [void]$sb.AppendLine('  <p class="sub"><b>Checks that could not run (' + $unknowns.Count + '):</b> ' + (($unknowns | ForEach-Object { $_.Id }) -join ', ') + '</p>')
    }
    [void]$sb.AppendLine('</div>')
    $actionable = @($Findings | Where-Object { $_.Status -in @('Fail','Warn') })
    $weightMap = @{ Critical = 25; High = 10; Medium = 4; Low = 1 }
    $effortRank = @{ Low = 0; Medium = 1; High = 2 }
    $first = $actionable | Sort-Object @{Expression={ -($weightMap[$_.Severity]) }}, @{Expression={ $effortRank[$_.Effort] }} | Select-Object -First 6
    if ($first) {
        [void]$sb.AppendLine('<div class="firstfix">')
        [void]$sb.AppendLine('  <h3>Fix these first</h3>')
        [void]$sb.AppendLine('  <p class="sub">Highest score gain for least effort. Fixing all listed would recover roughly ' + ([math]::Round(($first | ForEach-Object { $weightMap[$_.Severity] } | Measure-Object -Sum).Sum)) + ' weighted points.</p>')
        [void]$sb.AppendLine('  <ol>')
        foreach ($ff in $first) {
            [void]$sb.AppendLine('    <li><b>' + (ConvertTo-HtmlText $ff.Id) + '</b> ' + (ConvertTo-HtmlText $ff.Title) + ' <span class="chip s-' + (ConvertTo-HtmlText $ff.Severity) + '">' + (ConvertTo-HtmlText $ff.Severity) + '</span> <span class="chip effort-' + (ConvertTo-HtmlText $ff.Effort) + '">' + (ConvertTo-HtmlText $ff.Effort) + ' effort</span></li>')
        }
        [void]$sb.AppendLine('  </ol>')
        [void]$sb.AppendLine('</div>')
    }
    [void]$sb.AppendLine('<div class="toolbar">')
    [void]$sb.AppendLine('  <div class="search">')
    [void]$sb.AppendLine('    <svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="M20 20l-3.6-3.6"/></svg>')
    [void]$sb.AppendLine('    <input id="q" type="text" placeholder="Search controls, IDs, evidence..." autocomplete="off" spellcheck="false" aria-label="Search findings">')
    [void]$sb.AppendLine('    <kbd>/</kbd>')
    [void]$sb.AppendLine('    <button class="qclear" id="qclear" type="button" aria-label="Clear search" hidden>&times;</button>')
    [void]$sb.AppendLine('  </div>')
    [void]$sb.AppendLine('  <div class="filters" role="group" aria-label="Filter findings">')
    [void]$sb.AppendLine('    <button class="f on" type="button" data-k="all" aria-pressed="true">All<b>' + $total + '</b></button>')
    [void]$sb.AppendLine('    <button class="f" type="button" data-k="act" aria-pressed="false">Actionable<b>' + ($status.Fail + $status.Warn) + '</b></button>')
    [void]$sb.AppendLine('    <button class="f" type="button" data-k="Critical" aria-pressed="false">Critical</button>')
    [void]$sb.AppendLine('    <button class="f" type="button" data-k="High" aria-pressed="false">High</button>')
    [void]$sb.AppendLine('    <button class="f" type="button" data-k="Medium" aria-pressed="false">Medium</button>')
    [void]$sb.AppendLine('    <button class="f" type="button" data-k="Low" aria-pressed="false">Low</button>')
    [void]$sb.AppendLine('    <button class="f" type="button" data-k="Pass" aria-pressed="false">Passing</button>')
    [void]$sb.AppendLine('  </div>')
    [void]$sb.AppendLine('  <select id="catfilter" aria-label="Filter by category" style="margin-left:8px;padding:6px 8px;border:1px solid var(--line);border-radius:6px;background:var(--card);color:var(--ink);font:12px var(--sans)">')
    [void]$sb.AppendLine('    <option value="">All categories</option>')
    foreach ($cat in $categoryOrder) {
        [void]$sb.AppendLine('    <option value="' + (ConvertTo-HtmlText $cat) + '">' + (ConvertTo-HtmlText $cat) + '</option>')
    }
    [void]$sb.AppendLine('  </select>')
    [void]$sb.AppendLine('  <button type="button" id="dlfixes" style="padding:6px 10px;border:1px solid var(--line);border-radius:6px;background:var(--card);cursor:pointer">Download selected fixes</button>')
    [void]$sb.AppendLine('  <span class="shown" id="shown" aria-live="polite">' + $total + ' controls shown</span>')
    [void]$sb.AppendLine('</div>')

    [void]$sb.AppendLine('<main>')

    $grouped = $Findings | Group-Object -Property Category
    $sortedGroups = @()
    foreach ($cat in $categoryOrder) {
        $g = $grouped | Where-Object { $_.Name -eq $cat }
        if ($g) { $sortedGroups += $g }
    }
    foreach ($g in $grouped) {
        if ($categoryOrder -notcontains $g.Name) { $sortedGroups += $g }
    }

    foreach ($g in $sortedGroups) {
        [void]$sb.AppendLine('<h2 class="cat">' + (ConvertTo-HtmlText $g.Name) + '</h2>')

        $items = $g.Group | Sort-Object -Property @{
            Expression = { $script:SevRank[$_.Severity] }
        }, @{
            Expression = { switch ($_.Status) { 'Fail' { 0 } 'Warn' { 1 } 'Unknown' { 2 } 'Info' { 3 } 'Pass' { 4 } default { 5 } } }
        }, @{
            Expression = { $_.Id }
        }

        foreach ($f in $items) {
            $cls = 'card'
            if ($f.Status -eq 'Pass') { $cls = 'card pass' }

            [void]$sb.AppendLine('<article class="' + $cls + '" id="c-' + (ConvertTo-HtmlText $f.Id) + '" data-sev="' + (ConvertTo-HtmlText $f.Severity) + '" data-status="' + (ConvertTo-HtmlText $f.Status) + '" data-cat="' + (ConvertTo-HtmlText $f.Category) + '" data-aos="fade-up">')
            [void]$sb.AppendLine('  <div class="cardhead">')
            [void]$sb.AppendLine('    <span class="badge s-' + (ConvertTo-HtmlText $f.Severity) + '">' + (ConvertTo-HtmlText $f.Severity) + '</span>')
            [void]$sb.AppendLine('    <span class="badge t-' + (ConvertTo-HtmlText $f.Status) + '">' + (ConvertTo-HtmlText $f.Status) + '</span>')
            [void]$sb.AppendLine('    <h3>' + (ConvertTo-HtmlText $f.Title) + '</h3>')
            [void]$sb.AppendLine('    <span class="id">' + (ConvertTo-HtmlText $f.Id) + '</span>')
            if ($f.Status -in @('Fail','Warn') -and $f.Fix -and -not $f.Fix.TrimStart().StartsWith('#')) {
                $cbEnc = ConvertTo-HtmlText $f.Fix
                [void]$sb.AppendLine('    <input type="checkbox" class="selfix" data-cmd="' + $cbEnc + '" data-id="' + (ConvertTo-HtmlText $f.Id) + '" title="Select for export" style="margin-left:auto">')
            }
            if ($frameworkMap.ContainsKey($f.Id)) {
                $fw = $frameworkMap[$f.Id]
                [void]$sb.AppendLine('    <span class="fw">' + (ConvertTo-HtmlText $fw) + '</span>')
            }
            [void]$sb.AppendLine('  </div>')
            [void]$sb.AppendLine('  <div class="cardbody">')
            [void]$sb.AppendLine('    <p class="ev">' + (ConvertTo-HtmlText $f.Evidence) + '</p>')
            [void]$sb.AppendLine('    <p class="why">' + (ConvertTo-HtmlText $f.Why) + '</p>')
            if ($f.Actual -or $f.Expected) {
                [void]$sb.AppendLine('    <p class="actual"><b>Actual:</b> ' + (ConvertTo-HtmlText $f.Actual) + '</p>')
                if ($f.Expected) {
                    [void]$sb.AppendLine('    <p class="expected"><b>Expected:</b> ' + (ConvertTo-HtmlText $f.Expected) + '</p>')
                }
            }
            if ($f.FixSteps -and $f.FixSteps -ne $f.Fix -and $f.Status -ne 'Pass') {
                [void]$sb.AppendLine('    <ol class="fixsteps">')
                foreach ($step in ($f.FixSteps -split ';')) {
                    $step = $step.Trim()
                    if ($step) { [void]$sb.AppendLine('      <li>' + (ConvertTo-HtmlText $step) + '</li>') }
                }
                [void]$sb.AppendLine('    </ol>')
            }
            if ($f.Fix -and $f.Status -ne 'Pass') {
                if ($f.Fix.TrimStart().StartsWith('#')) {
                    $advisory = $f.Fix.TrimStart().TrimStart('#').Trim()
                    [void]$sb.AppendLine('    <p class="adv">' + (ConvertTo-HtmlText $advisory) + '</p>')
                } else {
                    $fixEnc = ConvertTo-HtmlText $f.Fix
                    [void]$sb.AppendLine('    <div class="fix"><code>' + $fixEnc + '</code><button class="copy" type="button" data-cmd="' + $fixEnc + '" aria-label="Copy fix command">COPY</button></div>')
                }
            }
            if ($f.Undo -and $f.Status -ne 'Pass') {
                $undoEnc = ConvertTo-HtmlText $f.Undo
                [void]$sb.AppendLine('    <div class="undo"><span>Undo:</span><code>' + $undoEnc + '</code><button class="copy" type="button" data-cmd="' + $undoEnc + '" aria-label="Copy undo command">COPY</button></div>')
            }
            [void]$sb.AppendLine('  </div>')
            [void]$sb.AppendLine('</article>')
        }
    }

    [void]$sb.AppendLine('</main>')
    [void]$sb.AppendLine('<div class="empty-state" id="noresults" hidden><b>No matching controls</b>Try a different search term or filter.</div>')
    [void]$sb.AppendLine('</section>')

    $foot = @'
<footer id="about" data-view="about">
  <div class="pagelabel"><b>PAGE 6</b> &middot; ABOUT THIS REPORT</div>
  <p><b>SecLite v__VERSION__</b> &mdash; lightweight Windows baseline auditor. Read-only: it inspects configuration and never changes it.</p>
  <p class="datastatement"><b>Data collection statement:</b> SecLite reads local configuration only. No data is sent over the network. Reports are written to the local reports folder. Redact hostnames with -Redact.</p>
  <p>Scores are weighted by severity (Critical 25, High 10, Medium 4, Low 1) and deduct half credit for partial passes. Controls marked <b>Unknown</b> need an elevated run or a different platform and are excluded from scoring; the coverage figure shows how much of the baseline was measurable.</p>
  <p>This is a starting point, not a certification. It checks whether controls are <i>configured</i>, not whether the machine is uninfected.</p>
  <p class="tonekey">Badge colours: <span class="chip tone-safe">Safe</span><span class="chip tone-watch">Watch</span><span class="chip tone-act">Act now</span><span class="chip tone-crit">Critical</span><span class="chip tone-low">Low</span><span class="chip tone-unk">Unknown</span><span class="tonekeynote">Percentages are graded by how much attention they need.</span></p>
  <p class="credit">Case file <b>#__CASENO__</b> &middot; read-only examination &middot; evidence captured locally. Built by <b>CoryTech</b>. &copy; 2026 CoryTech. All rights reserved.</p>
</footer>
</div>
</div>
</div>
</div>
<button class="totop" id="totop" type="button" aria-label="Back to top" title="Back to top">&#8593;</button>

<script>
(function(){
  var cards = Array.prototype.slice.call(document.querySelectorAll('.card'));
  var cats = Array.prototype.slice.call(document.querySelectorAll('h2.cat'));
  var btns = Array.prototype.slice.call(document.querySelectorAll('button.f'));
  var nav = Array.prototype.slice.call(document.querySelectorAll('.railnav a'));
  var q = document.getElementById('q');
  var qc = document.getElementById('qclear');
  var shown = document.getElementById('shown');
  var nores = document.getElementById('noresults');
  var active = 'all';
  var timer;
  var themeBtn = document.getElementById('themebtn');
  var themeMeta = document.querySelector('meta[name="theme-color"]');

  function applyTheme(t, persist){
    if (t === 'dark') { document.documentElement.setAttribute('data-theme', 'dark'); }
    else { document.documentElement.removeAttribute('data-theme'); }
    var label = t === 'dark' ? 'Switch to light theme' : 'Switch to dark theme';
    themeBtn.setAttribute('aria-label', label);
    themeBtn.title = label;
    themeBtn.setAttribute('aria-pressed', t === 'dark' ? 'true' : 'false');
    if (themeMeta) { themeMeta.setAttribute('content', t === 'dark' ? '#14110e' : '#efe6d3'); }
    if (persist) { try { localStorage.setItem('seclite-theme', t); } catch(e) {} }
  }

  function toggleTheme(){
    applyTheme(document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark', true);
  }

  applyTheme(document.documentElement.getAttribute('data-theme') === 'dark' ? 'dark' : 'light', false);
  themeBtn.addEventListener('click', toggleTheme);

  cards.forEach(function(c){ c.setAttribute('data-text', (c.textContent || '').toLowerCase()); });

  function matches(c){
    var sev = c.getAttribute('data-sev'), st = c.getAttribute('data-status'), cat = c.getAttribute('data-cat');
    if (active === 'act') { if (st !== 'Fail' && st !== 'Warn') { return false; } }
    else if (active === 'Pass') { if (st !== 'Pass') { return false; } }
    else if (active !== 'all') { if (sev !== active) { return false; } }
    var cf = document.getElementById('catfilter');
    var catSel = cf ? cf.value : '';
    if (catSel && cat !== catSel) { return false; }
    var term = q.value.trim().toLowerCase();
    return !term || (c.getAttribute('data-text') || '').indexOf(term) !== -1;
  }

  function apply(){
    var n = 0;
    cards.forEach(function(c){
      var ok = matches(c);
      c.classList.toggle('hide', !ok);
      if (ok) { n++; }
    });
    cats.forEach(function(h){
      var el = h.nextElementSibling, any = false;
      while (el && el.classList && el.classList.contains('card')) {
        if (!el.classList.contains('hide')) { any = true; break; }
        el = el.nextElementSibling;
      }
      h.classList.toggle('hide', !any);
    });
    shown.textContent = n + (n === 1 ? ' control shown' : ' controls shown');
    nores.hidden = n !== 0;
    qc.hidden = !q.value;
  }

  function setFilter(k){
    active = k;
    btns.forEach(function(b){
      var on = b.getAttribute('data-k') === k;
      b.classList.toggle('on', on);
      b.setAttribute('aria-pressed', on ? 'true' : 'false');
    });
    apply();
  }

  btns.forEach(function(b){
    b.addEventListener('click', function(){ setFilter(b.getAttribute('data-k')); });
  });

  q.addEventListener('input', function(){
    clearTimeout(timer);
    timer = setTimeout(apply, 80);
  });

  var catf = document.getElementById('catfilter');
  if (catf) { catf.addEventListener('change', apply); }

  qc.addEventListener('click', function(){
    q.value = '';
    apply();
    q.focus();
  });

  document.addEventListener('keydown', function(e){
    var tag = (e.target && e.target.tagName || '').toLowerCase();
    var typing = tag === 'input' || tag === 'textarea';
    if (e.key === '/' && !typing) {
      e.preventDefault();
      q.focus();
      q.select();
      return;
    }
    if (e.key === 'Escape') {
      if (q.value) { q.value = ''; apply(); }
      if (typing) { q.blur(); }
      return;
    }
    if (typing) { return; }
    if (e.key === 't' || e.key === 'T') { toggleTheme(); return; }
    var map = { '1':'all', '2':'act', '3':'Critical', '4':'High', '5':'Medium', '6':'Low', '7':'Pass' };
    if (map[e.key]) { setFilter(map[e.key]); }
  });

  document.querySelectorAll('.copy').forEach(function(b){
    b.addEventListener('click', function(){
      var t = b.getAttribute('data-cmd');
      var done = function(){
        b.textContent = 'COPIED';
        setTimeout(function(){ b.textContent = 'COPY'; }, 1200);
      };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(t).then(done, done);
      } else {
        var ta = document.createElement('textarea');
        ta.value = t;
        document.body.appendChild(ta);
        ta.select();
        try { document.execCommand('copy'); } catch(e) {}
        document.body.removeChild(ta);
        done();
      }
    });
  });

  var hint = document.getElementById('ledgerhint');
  var hintDefault = hint ? hint.textContent : '';
  var hotId = null;
  function traceHover(id){
    var nodes = document.querySelectorAll('[data-id]');
    for (var i = 0; i < nodes.length; i++) {
      nodes[i].classList.toggle('hot', !!id && nodes[i].getAttribute('data-id') === id);
    }
    if (!hint) { return; }
    if (!id) {
      hint.textContent = hintDefault;
      hint.classList.remove('preview');
      return;
    }
    var cell = document.querySelector('.ledgercell[data-id="' + id + '"]');
    var title = cell ? cell.getAttribute('data-title') : '';
    hint.textContent = title ? 'Previewing ' + id + ' \u00b7 ' + title : hintDefault;
    hint.classList.add('preview');
  }
  document.addEventListener('pointerover', function(e){
    var t = e.target && e.target.closest ? e.target.closest('.ledgercell, .chainlink') : null;
    var id = t ? t.getAttribute('data-id') : null;
    if (id === hotId) { return; }
    hotId = id;
    traceHover(id);
  });

  var litCard = null, litX = 0, litY = 0, litQueued = false;
  function paintCardLight(){
    litQueued = false;
    if (!litCard) { return; }
    var r = litCard.getBoundingClientRect();
    litCard.style.setProperty('--mx', (litX - r.left) + 'px');
    litCard.style.setProperty('--my', (litY - r.top) + 'px');
  }
  document.addEventListener('pointermove', function(e){
    var c = e.target && e.target.closest ? e.target.closest('.card') : null;
    litCard = c;
    if (!c) { return; }
    litX = e.clientX;
    litY = e.clientY;
    if (!litQueued) {
      litQueued = true;
      requestAnimationFrame(paintCardLight);
    }
  });
  window.addEventListener('beforeprint', function(){
    hotId = null;
    traceHover(null);
  });

  document.querySelectorAll('.jump').forEach(function(a){
    a.addEventListener('click', function(e){
      e.preventDefault();
      q.value = a.getAttribute('data-id');
      setFilter('all');
      showView('findings', true);
      var target = document.getElementById(a.getAttribute('href').replace(/^#/, ''));
      if (target) {
        var reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
        setTimeout(function(){ target.scrollIntoView({ behavior: reduce ? 'auto' : 'smooth', block: 'center' }); }, 0);
      }
      if (window.innerWidth > 780) {
        try { q.focus({ preventScroll: true }); } catch(err) { q.focus(); }
      }
    });
  });

  (function(){
    var obs = new IntersectionObserver(function(entries){
      entries.forEach(function(entry){
        if (entry.isIntersecting) {
          entry.target.classList.add('aos-in');
          obs.unobserve(entry.target);
        }
      });
    }, { threshold: 0.08, rootMargin: '60px' });
    document.querySelectorAll('[data-aos]').forEach(function(el){ obs.observe(el); });
  })();

  var dlbtn = document.getElementById('dlfixes');
  if (dlbtn) {
    dlbtn.addEventListener('click', function(){
      var cmds = [];
      document.querySelectorAll('.selfix:checked').forEach(function(cb){ cmds.push('# ' + cb.getAttribute('data-id') + '\n' + cb.getAttribute('data-cmd')); });
      if (!cmds.length) { alert('Select at least one fix.'); return; }
      var blob = new Blob([cmds.join('\n\n') + '\n'], { type: 'text/plain' });
      var url = URL.createObjectURL(blob);
      var a = document.createElement('a');
      a.href = url; a.download = 'seclite-selected-fixes.ps1';
      document.body.appendChild(a); a.click(); document.body.removeChild(a);
      URL.revokeObjectURL(url);
    });
  }

  apply();

  function mark(id){
    nav.forEach(function(a){
      a.classList.toggle('on', a.getAttribute('href') === '#' + id);
    });
  }

  function viewOf(hash){
    var id = (hash || '').replace(/^#/, '');
    var valid = { overview:1, ledger:1, dashboard:1, findings:1, about:1 };
    if (!valid[id]) { id = 'overview'; }
    return id;
  }

  function showView(name, push){
    name = viewOf('#' + name);
    document.querySelectorAll('[data-view]').forEach(function(el){
      el.classList.toggle('active', el.getAttribute('data-view') === name);
    });
    mark(name);
    if (push !== false) {
      if (location.hash.replace(/^#/, '') !== name) {
        history.replaceState(null, '', '#' + name);
      }
    }
    window.scrollTo(0, 0);
  }

  nav.forEach(function(a){
    a.addEventListener('click', function(e){
      e.preventDefault();
      showView(a.getAttribute('href').replace(/^#/, ''), true);
    });
  });

  window.addEventListener('hashchange', function(){
    showView(location.hash.replace(/^#/, ''), false);
  });

  showView(location.hash.replace(/^#/, '') || 'overview', false);

  var top = document.getElementById('totop');
  top.addEventListener('click', function(){
    window.scrollTo({ top: 0, behavior: 'smooth' });
  });
  window.addEventListener('scroll', function(){
    top.classList.toggle('show', window.scrollY > 520);
  }, { passive: true });

  // ---------- live telemetry feed ----------
  // The feed is a plain local script file, so this works from file:// with no
  // server. The feed process keeps writing whether or not this page is open.
  var liveTimer = null, liveLoading = false;
  var liveLastTs = 0, liveGoodTs = 0, liveFailed = 0;
  var liveBar = document.getElementById('livebar');
  var liveStateEl = document.getElementById('livestate');
  var liveTimeEl = document.getElementById('livetime');
  var liveHintEl = document.getElementById('livehint');
  var liveHintDefault = liveHintEl ? liveHintEl.textContent : '';
  var tickerEl = document.getElementById('liveticker');
  var tickerWordEl = document.getElementById('tickerstateword');
  var netwatchEl = document.getElementById('netwatch');
  var netwatchTrendEl = document.getElementById('netwatch-trend');
  var netwatchSparkEl = document.getElementById('netwatch-spark');
  var netwatchSparkLine = document.getElementById('netwatch-spark-line');
  var netwatchSparkArea = document.getElementById('netwatch-spark-area');
  var netHistory = [];
  var netLastSignal = null;
  var netLastShiftAt = 0;
  var netLastDelta = 0;
  var netShiftTimer = null;
  var netToneClasses = ['tone-safe', 'tone-watch', 'tone-act', 'tone-crit'];
  if (netwatchEl) {
    var seedSignal = parseInt(netwatchEl.getAttribute('data-signal'), 10);
    if (!isNaN(seedSignal)) {
      seedSignal = Math.max(0, Math.min(100, seedSignal));
      netLastSignal = seedSignal;
      netHistory.push(seedSignal);
    }
  }
  var toneWords = { safe: 'Safe', watch: 'Watch', act: 'Act now', crit: 'Critical' };

  function clampPct(n){
    n = parseInt(n, 10);
    if (isNaN(n)) { return 0; }
    return Math.max(0, Math.min(100, n));
  }
  function toneFor(pct){
    if (pct >= 90) { return 'crit'; }
    if (pct >= 80) { return 'act'; }
    if (pct >= 60) { return 'watch'; }
    return 'safe';
  }
  function useFor(pct){
    if (pct >= 90) { return 'hot'; }
    if (pct >= 75) { return 'warm'; }
    return '';
  }
  function escHtml(s){
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }
  function liveText(id, value){
    var el = document.getElementById(id);
    if (el && value != null) { el.textContent = String(value); }
  }
  function liveHtml(id, value){
    var el = document.getElementById(id);
    if (el) { el.innerHTML = value; }
  }
  function setLivePct(id, wordId, pct){
    pct = clampPct(pct);
    var el = document.getElementById(id);
    if (!el) { return; }
    var word = wordId ? document.getElementById(wordId) : null;
    var tone = toneFor(pct);
    el.textContent = pct + '%';
    el.classList.remove('tone-safe', 'tone-watch', 'tone-act', 'tone-crit');
    el.classList.add('tone-' + tone);
    if (word) {
      word.textContent = toneWords[tone];
      el.appendChild(word);
    }
  }
  function setLiveBar(id, pct){
    pct = clampPct(pct);
    var el = document.getElementById(id);
    if (!el) { return; }
    el.className = useFor(pct);
    el.style.width = pct + '%';
  }
  function liveRow(label, numHtml, meterPct){
    var meter = '';
    if (meterPct != null) {
      meter = '<div class="meter"><i style="width:' + clampPct(meterPct) + '%"></i></div>';
    }
    return '<div class="row"><div class="lbl">' + escHtml(label) + '</div>' +
      '<div class="num">' + numHtml + '</div>' + meter + '</div>';
  }
  function liveEmpty(id, message){
    liveHtml(id, '<p class="empty">' + escHtml(message) + '</p>');
  }
  function clockOf(ts){
    try { return new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' }); }
    catch (e) { return ''; }
  }
  function setTickValue(key, value, tone){
    var nodes = document.querySelectorAll('[data-tick="' + key + '"]');
    for (var i = 0; i < nodes.length; i++) {
      nodes[i].textContent = String(value == null ? '\u2014' : value);
      nodes[i].classList.remove('tone-safe', 'tone-watch', 'tone-act', 'tone-crit');
      if (tone) { nodes[i].classList.add('tone-' + tone); }
    }
  }
  function netToneForStrength(strength){
    if (strength === 'excellent' || strength === 'wired') { return 'safe'; }
    if (strength === 'good') { return 'watch'; }
    if (strength === 'fair') { return 'act'; }
    if (strength === 'weak' || strength === 'offline') { return 'crit'; }
    return '';
  }
  function netWordForStrength(strength){
    return { excellent: 'Strong', good: 'Good', fair: 'Fair', weak: 'Weak', wired: 'Wired', offline: 'Offline' }[strength] || 'Unknown';
  }
  function netLevelFor(kind, signal){
    if (kind === 'ethernet') { return 4; }
    if (kind !== 'wifi' || signal == null) { return 0; }
    if (signal >= 80) { return 4; }
    if (signal >= 60) { return 3; }
    if (signal >= 40) { return 2; }
    return 1;
  }
  function pulseNetwatch(){
    if (!netwatchEl) { return; }
    netwatchEl.classList.remove('is-shift');
    void netwatchEl.offsetWidth;
    netwatchEl.classList.add('is-shift');
    if (netShiftTimer) { clearTimeout(netShiftTimer); }
    netShiftTimer = setTimeout(function(){ netwatchEl.classList.remove('is-shift'); }, 950);
  }
  function drawNetSpark(){
    if (!netwatchSparkEl || !netwatchSparkLine || !netwatchSparkArea) { return; }
    if (netHistory.length === 0) {
      netwatchSparkEl.classList.add('is-empty');
      return;
    }
    netwatchSparkEl.classList.remove('is-empty');
    var w = 300, h = 40, pad = 2;
    var lo = Math.min.apply(null, netHistory);
    var hi = Math.max.apply(null, netHistory);
    if (hi - lo < 10) {
      var mid = (hi + lo) / 2;
      lo = Math.max(0, mid - 5);
      hi = Math.min(100, mid + 5);
    }
    if (hi <= lo) { hi = lo + 10; }
    var pts = [];
    for (var i = 0; i < netHistory.length; i++) {
      var x = netHistory.length === 1 ? pad : pad + (w - pad * 2) * i / (netHistory.length - 1);
      var y = h - pad - (h - pad * 2) * (netHistory[i] - lo) / (hi - lo);
      pts.push(x.toFixed(1) + ',' + y.toFixed(1));
    }
    var d = 'M' + pts.join(' L');
    netwatchSparkLine.setAttribute('d', d);
    netwatchSparkArea.setAttribute('d', d + ' L' + (w - pad) + ',' + (h - pad) + ' L' + pad + ',' + (h - pad) + ' Z');
  }
  function netShiftText(ts){
    if (!netLastShiftAt) {
      return netHistory.length > 1 ? 'No signal shift in this window.' : 'Collecting signal history\u2026';
    }
    var secs = Math.max(0, Math.round(((ts || Date.now()) - netLastShiftAt) / 1000));
    var dir = netLastDelta > 0 ? '+' : '';
    return 'Last shift ' + (secs <= 1 ? 'just now' : secs + 's ago') + ' \u00b7 ' + dir + netLastDelta + '%';
  }
  function setNetTrend(text, dir, tone){
    if (!netwatchTrendEl) { return; }
    netwatchTrendEl.textContent = text;
    netwatchTrendEl.classList.remove('tone-safe', 'tone-watch', 'tone-act', 'tone-crit');
    if (tone) { netwatchTrendEl.classList.add('tone-' + tone); }
    netwatchTrendEl.setAttribute('data-dir', dir || 'flat');
  }
  function updateNetwatch(net, ts){
    if (!netwatchEl || !net || !net.status) { return; }
    var s = net.status;
    var kind = s.kind || 'unknown';
    var strength = s.strength || 'unknown';
    var signal = (s.signal == null ? null : parseInt(s.signal, 10));
    if (signal !== null && isNaN(signal)) { signal = null; }
    if (signal !== null) { signal = Math.max(0, Math.min(100, signal)); }
    var tone = netToneForStrength(strength);
    var word = netWordForStrength(strength);

    netwatchEl.setAttribute('data-kind', kind);
    netwatchEl.setAttribute('data-strength', strength);
    netwatchEl.setAttribute('data-level', String(netLevelFor(kind, signal)));
    for (var ti = 0; ti < netToneClasses.length; ti++) { netwatchEl.classList.remove(netToneClasses[ti]); }
    if (tone) { netwatchEl.classList.add('tone-' + tone); }

    var label = 'Connection unknown';
    if (kind === 'wifi') { label = word + ' signal'; }
    else if (kind === 'ethernet') { label = 'Wired link'; }
    else if (kind === 'offline') { label = 'No connection'; }
    var value = '\u2014';
    if (kind === 'wifi') { value = signal !== null ? signal + '%' : 'Wi-Fi'; }
    else if (kind === 'ethernet') { value = 'Wired'; }
    else if (kind === 'offline') { value = 'Down'; }
    var detail = 'Waiting for a network adapter report.';
    if (kind === 'wifi') {
      detail = s.ssid ? 'Connected to ' + s.ssid + '. Every radio sample is compared for shifts.' : 'Wireless link is up. Windows did not report an SSID.';
    } else if (kind === 'ethernet') {
      detail = s.adapter ? 'Wired link on ' + s.adapter + '. No radio signal to track.' : 'Wired link is up. No radio signal to track.';
    } else if (kind === 'offline') {
      detail = 'No adapter is reporting a link. The device is offline.';
    }
    liveText('netwatch-value', value);
    liveText('netwatch-detail', detail);
    var labelEl = document.getElementById('netwatch-label');
    if (labelEl && labelEl.textContent !== label) { labelEl.textContent = label; }
    liveText('netwatch-ssid', kind === 'wifi' && s.ssid ? s.ssid : '\u2014');
    liveText('netwatch-adapter', s.adapter || '\u2014');
    liveText('netwatch-link', s.link || '\u2014');
    var radio = '\u2014';
    if (kind === 'wifi') {
      radio = s.radio || 'Wi-Fi';
      if (s.channel) { radio += ' \u00b7 ch ' + s.channel; }
    } else if (kind === 'ethernet') { radio = 'Ethernet'; }
    liveText('netwatch-radio', radio);
    liveText('netwatch-down', net.downRate || '\u2014');
    liveText('netwatch-up', net.upRate || '\u2014');
    liveText('netwatch-conn', net.connections == null ? '\u2014' : net.connections);

    if (kind === 'wifi' && signal !== null) {
      var delta = netLastSignal === null ? 0 : signal - netLastSignal;
      if (delta !== 0) {
        netLastDelta = delta;
        netLastShiftAt = ts || Date.now();
        pulseNetwatch();
      }
      netLastSignal = signal;
      netHistory.push(signal);
      if (netHistory.length > 30) { netHistory.shift(); }
      drawNetSpark();
      if (delta > 0) { setNetTrend('\u25b2 +' + delta + '%', 'up', 'safe'); }
      else if (delta < 0) { setNetTrend('\u25bc ' + delta + '%', 'down', 'watch'); }
      else { setNetTrend('Steady', 'flat', ''); }
      liveText('netwatch-shift', netShiftText(ts));
    } else {
      netHistory = [];
      netLastSignal = null;
      netLastShiftAt = 0;
      netLastDelta = 0;
      if (netwatchSparkEl) { netwatchSparkEl.classList.add('is-empty'); }
      if (kind === 'ethernet') {
        setNetTrend('Wired', 'flat', 'safe');
        liveText('netwatch-shift', 'Wired link \u00b7 no radio signal to track.');
      } else if (kind === 'offline') {
        setNetTrend('No link', 'flat', 'crit');
        liveText('netwatch-shift', 'No link reported \u00b7 the client is offline.');
      } else {
        setNetTrend('Unknown', 'flat', '');
        liveText('netwatch-shift', 'Waiting for a wireless signal reading.');
      }
    }
  }

  function updateTicker(d){
    if (!d) { return; }
    if (d.cpu) {
      var cpuPct = clampPct(d.cpu.pct);
      setTickValue('cpu', cpuPct + '%', toneFor(cpuPct));
    }
    if (d.mem) {
      var memPct = clampPct(d.mem.usedPct);
      setTickValue('mem', memPct + '%', toneFor(memPct));
    }
    if (d.processes != null) { setTickValue('proc', d.processes, ''); }
    if (d.net) {
      setTickValue('netdown', d.net.downRate, '');
      setTickValue('netup', d.net.upRate, '');
      setTickValue('conn', d.net.connections, '');
      var ns = d.net.status;
      if (ns) {
        var netValue = '\u2014', netTone = netToneForStrength(ns.strength);
        if (ns.kind === 'wifi' && ns.signal != null) { netValue = clampPct(ns.signal) + '%'; }
        else if (ns.kind === 'wifi') { netValue = 'Wi-Fi'; }
        else if (ns.kind === 'ethernet') { netValue = 'Wired'; }
        else if (ns.kind === 'offline') { netValue = 'Offline'; }
        setTickValue('net', netValue, netTone);
      }
    }
    if (d.volumes && d.volumes.length) {
      var v = d.volumes[0];
      var diskPct = clampPct(v.usedPct);
      setTickValue('disk', v.name + ' ' + diskPct + '%', toneFor(diskPct));
    }
    if (d.uptime) { setTickValue('uptime', d.uptime, ''); }
    if (d.ts) { setTickValue('sample', clockOf(d.ts), ''); }
  }

  function renderLiveProcesses(id, list, kind){
    if (!list || !list.length) {
      liveEmpty(id, kind === 'cpu' ? 'No active CPU load in this sample.' : 'No process data available.');
      return;
    }
    var h = '';
    for (var i = 0; i < list.length; i++) {
      var p = list[i];
      var num = escHtml(p.display);
      if (kind === 'mem') { num += ' \u00b7 ' + clampPct(p.pct) + '%'; }
      h += liveRow(p.name, num, p.bar);
    }
    liveHtml(id, h);
  }
  function renderLiveConnections(list){
    if (!list || !list.length) {
      liveEmpty('live-net-list', 'No established TCP connections in this sample.');
      return;
    }
    var h = '';
    for (var i = 0; i < list.length; i++) {
      h += liveRow(list[i].name, escHtml(list[i].display), list[i].bar);
    }
    liveHtml('live-net-list', h);
  }
  function renderLiveAdapters(list){
    if (!list || !list.length) {
      liveEmpty('live-net-adapters', 'No connected network adapters reported.');
      return;
    }
    var h = '';
    for (var i = 0; i < list.length; i++) {
      var a = list[i];
      var bits = [];
      if (a.link) { bits.push(escHtml(a.link)); }
      bits.push(escHtml(a.downRate) + ' down');
      bits.push(escHtml(a.upRate) + ' up');
      h += liveRow(a.name, bits.join(' \u00b7 '), null);
    }
    liveHtml('live-net-adapters', h);
  }
  function renderLiveVolumes(list){
    if (!list || !list.length) {
      liveEmpty('live-volumes', 'No fixed volumes reported.');
      return;
    }
    var h = '';
    for (var i = 0; i < list.length; i++) {
      var v = list[i];
      var pct = clampPct(v.usedPct);
      h += '<div class="row"><div class="lbl">' + escHtml(v.name) + ' \u00b7 ' + escHtml(v.display) +
        '</div><div class="num"><span class="pctmini tone-' + toneFor(pct) + '">' + pct + '% used</span></div>' +
        '<div class="meter"><i class="' + useFor(pct) + '" style="width:' + pct + '%"></i></div></div>';
    }
    liveHtml('live-volumes', h);
  }

  function applyLiveSample(d){
    if (!d || typeof d !== 'object' || !d.ts) { return false; }
    if (d.ts <= liveLastTs) { return false; }

    liveLastTs = d.ts;
    liveGoodTs = d.ts;
    liveFailed = 0;

    if (d.mem) {
      setLivePct('live-mem-pct', 'live-mem-word', d.mem.usedPct);
      setLiveBar('live-mem-bar', d.mem.usedPct);
      liveText('live-mem-used', d.mem.used);
      liveText('live-mem-total', d.mem.total);
      liveText('live-mem-free', d.mem.free);
      renderLiveProcesses('live-mem-list', d.mem.top, 'mem');
    }
    if (d.cpu) {
      setLivePct('live-cpu-pct', 'live-cpu-word', d.cpu.pct);
      setLiveBar('live-cpu-bar', d.cpu.pct);
      liveText('live-cpu-logical', d.cpu.logical);
      renderLiveProcesses('live-cpu-list', d.cpu.top, 'cpu');
    }
    if (d.net) {
      liveText('live-net-recv', d.net.receivedDisplay);
      liveText('live-net-sent', d.net.sentDisplay);
      liveText('live-net-down', d.net.downRate);
      liveText('live-net-up', d.net.upRate);
      liveText('live-net-conn', d.net.connections);
      renderLiveConnections(d.net.top);
      renderLiveAdapters(d.net.adapters);
      updateNetwatch(d.net, d.ts);
    }
    if (d.volumes) { renderLiveVolumes(d.volumes); }
    if (d.uptime) { liveText('live-uptime', d.uptime); }
    liveText('live-mem-procs', d.processes);
    updateTicker(d);
    return true;
  }

  function updateLiveStatus(){
    var state = 'snapshot', label = 'Snapshot';
    var caption = 'Telemetry captured during the scan.';
    var hint = liveHintDefault;
    var memTag = 'Scan sample', netTag = 'Since boot';

    if (liveGoodTs) {
      var age = Math.max(0, Date.now() - liveGoodTs);
      if (age <= 5000) {
        state = 'live';
        label = 'Live';
        caption = 'Updated ' + clockOf(liveGoodTs) + ' \u00b7 refresh every second';
        hint = 'Feed is running \u00b7 updates continue even while this page is closed.';
        memTag = 'Live \u00b7 1s';
        netTag = 'Live \u00b7 since boot';
      } else {
        state = 'stale';
        label = 'Feed paused';
        caption = 'Last sample ' + clockOf(liveGoodTs) + ' \u00b7 ' + Math.round(age / 1000) + 's ago';
        hint = 'Reopen Live.cmd to resume real-time updates.';
        memTag = 'Last sample';
        netTag = 'Last sample';
      }
    } else if (liveFailed > 0) {
      state = 'stale';
      label = 'No feed';
      caption = 'Showing the scan snapshot.';
      hint = 'Run Live.cmd to stream updates into this page.';
    }

    if (liveBar) { liveBar.setAttribute('data-state', state); }
    if (liveStateEl) { liveStateEl.textContent = label; }
    if (liveTimeEl) { liveTimeEl.textContent = caption; }
    if (liveHintEl) { liveHintEl.textContent = hint; }
    if (tickerEl) { tickerEl.setAttribute('data-state', state); }
    if (tickerWordEl) {
      tickerWordEl.textContent = state === 'live' ? 'Live wire' : (state === 'stale' ? 'Paused' : 'Snapshot');
    }
    var netLiveTag = document.getElementById('netwatch-live');
    if (netLiveTag) {
      netLiveTag.textContent = state === 'live' ? 'Live \u00b7 2s' : (state === 'stale' ? 'Last sample' : 'Scan sample');
    }
    var memSrc = document.getElementById('mem-src');
    var cpuSrc = document.getElementById('cpu-src');
    var netSrc = document.getElementById('net-src');
    if (memSrc) { memSrc.textContent = memTag; }
    if (cpuSrc) { cpuSrc.textContent = memTag; }
    if (netSrc) { netSrc.textContent = netTag; }
  }

  function scheduleLive(ms){
    if (liveTimer) { clearTimeout(liveTimer); }
    liveTimer = setTimeout(loadLive, ms || 1000);
  }

  function loadLive(){
    if (liveLoading) { return; }
    liveLoading = true;
    var s = document.createElement('script');
    s.async = true;
    s.src = 'seclite-live.js?t=' + Date.now();
    var settled = false;
    function done(ok){
      if (settled) { return; }
      settled = true;
      liveLoading = false;
      if (s.parentNode) { s.parentNode.removeChild(s); }
      if (ok) {
        var feed = window.SecLiteLive;
        if (feed) { applyLiveSample(feed); }
        else { liveFailed = 0; }
      } else {
        liveFailed++;
      }
      updateLiveStatus();
      var wait = 1000;
      if (!ok) {
        // A report copied away from its feed folder should not retry every
        // second forever. Retry slowly until a feed appears.
        wait = (liveFailed >= 3 && !liveGoodTs) ? 30000 : 1500;
      }
      scheduleLive(document.hidden ? 5000 : wait);
    }
    s.onload = function(){ done(true); };
    s.onerror = function(){ done(false); };
    document.head.appendChild(s);
  }

  document.addEventListener('visibilitychange', function(){
    if (!document.hidden) {
      updateLiveStatus();
      loadLive();
    }
  });
  function tickLiveStatus(){
    updateLiveStatus();
    setTimeout(tickLiveStatus, 1000);
  }
  updateLiveStatus();
  loadLive();
  tickLiveStatus();

  apply();
})();
</script>
</body>
</html>
'@

    $foot = $foot.Replace('__VERSION__', (ConvertTo-HtmlText ([string]$Meta.Version)))
    $foot = $foot.Replace('__CASENO__', (ConvertTo-HtmlText $scanShort.ToUpperInvariant()))

    [void]$sb.AppendLine($foot)
    return $sb.ToString()
}

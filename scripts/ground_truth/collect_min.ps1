# collect_min.ps1 -- UNTESTED. Run as Administrator.
# Privacy-minimal collection for ONE session: only the Security 4688 events inside the session window
# and only the Prefetch files of the programs we launched. Nothing else from the laptop.
# Usage: .\collect_min.ps1 -SessionId S001            (normal)
#        .\collect_min.ps1 -SessionId S010 -OmitSecurity   (MissingEvidence: Security record left out of the export)
#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory=$true)][string]$SessionId,
    [switch]$OmitSecurity,
    [string]$LogDir = "C:\GT"
)
$out = Join-Path $LogDir "min_$SessionId"
New-Item -ItemType Directory -Force -Path "$out\prefetch" | Out-Null
$rows = @(Import-Csv (Join-Path $LogDir "ground_truth.csv") | Where-Object { $_.session_id -eq $SessionId })
if ($rows.Count -eq 0) { Write-Host "No ground-truth rows for $SessionId"; exit 1 }
$ci = [Globalization.CultureInfo]::InvariantCulture
$st = [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal
$times = @($rows | ForEach-Object { [datetime]::Parse($_.start_utc, $ci, $st) } | Sort-Object)
$from = $times[0].AddSeconds(-60)
$to   = $times[$times.Count-1].AddSeconds(120)
$fmt = "yyyy-MM-dd'T'HH:mm:ss.000'Z'"
if (-not $OmitSecurity) {
    $q = "*[System[(EventID=4688) and TimeCreated[@SystemTime>='" + $from.ToString($fmt, $ci) + "' and @SystemTime<='" + $to.ToString($fmt, $ci) + "']]]"
    wevtutil epl Security "$out\Security.evtx" "/q:$q"
} else {
    Write-Host "OmitSecurity: Security.evtx NOT exported (simulated missing evidence)."
    "omitted by design for MissingEvidence" | Out-File "$out\SECURITY_OMITTED.txt"
}
$progs = $rows | Where-Object { $_.event_type -eq "launch" } | ForEach-Object { $_.program.ToUpper() } | Sort-Object -Unique
foreach ($p in $progs) { Copy-Item "C:\Windows\Prefetch\$p-*.pf" "$out\prefetch" -ErrorAction SilentlyContinue }
$rows | Export-Csv "$out\ground_truth_session.csv" -NoTypeInformation -Encoding UTF8
Get-ChildItem $out -Recurse -File | Get-FileHash -Algorithm SHA256 |
    Select-Object Hash, @{n="File";e={$_.Path.Replace($out,"")}} | Export-Csv "$out\manifest_sha256.csv" -NoTypeInformation
Write-Host "Window UTC: $($from.ToString('o')) -> $($to.ToString('o'))"
Get-ChildItem $out -Recurse -File | Select FullName, Length

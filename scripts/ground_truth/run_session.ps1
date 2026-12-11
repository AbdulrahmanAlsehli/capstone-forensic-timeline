# run_session.ps1  -- UNTESTED: do a dry run on the VM first.
# Runs ONE ground-truth session and logs every action we performed (with UTC time).
# Usage (normal PowerShell on the VM, not necessarily admin):
#   .\run_session.ps1 -SessionId S001 -Scenario Normal
param(
    [Parameter(Mandatory=$true)][string]$SessionId,
    [Parameter(Mandatory=$true)][ValidateSet("Normal","Repeated","Negative","MissingEvidence")][string]$Scenario,
    [string]$Program = "C:\Windows\System32\charmap.exe",
    [string]$NegativeProgram = "C:\Windows\System32\winver.exe",   # logged as "never launched"
    [int]$Repeats = 5,
    [int]$GapSeconds = 10,
    [int]$WaitAfterSeconds = 15,
    [string]$LogDir = "C:\GT"
)

New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
New-Item -ItemType Directory -Force -Path "$LogDir\docs" | Out-Null
$Csv = Join-Path $LogDir "ground_truth.csv"
$script:n = 0

function Add-Row($EventType, $Prog, $ProgPath, $ProcId, $Notes) {
    $script:n++
    [PSCustomObject]@{
        session_id   = $SessionId
        scenario     = $Scenario
        action_id    = "{0}-A{1:D2}" -f $SessionId, $script:n
        event_type   = $EventType
        program      = $Prog
        program_path = $ProgPath
        start_utc    = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
        pid          = $ProcId
        notes        = $Notes
    } | Export-Csv -Path $Csv -Append -NoTypeInformation -Encoding UTF8
}

function Launch-App($Path) {
    $p = Start-Process -FilePath $Path -PassThru
    Add-Row "launch" (Split-Path $Path -Leaf) $Path $p.Id ""
    return $p
}
function Close-App($p) {
    Start-Sleep -Seconds 5
    try { Stop-Process -Id $p.Id -Force -ErrorAction Stop } catch {}
}

Write-Host "Session $SessionId / $Scenario  (do not touch anything else on the VM)"

switch ($Scenario) {
    "Normal" {
        $p = Launch-App $Program; Close-App $p
    }
    "Repeated" {
        for ($i = 1; $i -le $Repeats; $i++) {
            $p = Launch-App $Program; Close-App $p
            Start-Sleep -Seconds $GapSeconds
        }
    }
    "Negative" {
        # We launch NOTHING of the negative program: any link to it is a false link.
        Add-Row "not_launched" (Split-Path $NegativeProgram -Leaf) $NegativeProgram "" "negative control"
        $p = Launch-App $Program; Close-App $p
    }
    "MissingEvidence" {
        # Launch normally. The Security record is then LEFT OUT of the exported evidence
        # (collect_min.ps1 -OmitSecurity). The laptop's real Security log is NOT touched.
        $p = Launch-App $Program; Close-App $p
        Add-Row "security_omitted_in_export" "" "" "" "expected = Insufficient Evidence (orphan Prefetch)"
    }
}

Start-Sleep -Seconds $WaitAfterSeconds   # let Prefetch / Security log flush
Write-Host "Done. Rows appended to $Csv. Now run collect_min.ps1 as Administrator."

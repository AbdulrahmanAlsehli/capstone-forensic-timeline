# collect_evidence.ps1 -- UNTESTED: dry-run on the VM first. Run as Administrator.
# Usage: .\collect_evidence.ps1 -SessionId S001
#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory=$true)][string]$SessionId,
    [string]$LogDir = "C:\GT"
)

$out = Join-Path $LogDir "evidence_$SessionId"
New-Item -ItemType Directory -Force -Path "$out\prefetch","$out\recent" | Out-Null

# 1) Security log (contains 4688 if Process Creation auditing is on)
wevtutil epl Security "$out\Security.evtx"

# 2) Prefetch
Copy-Item "C:\Windows\Prefetch\*.pf" "$out\prefetch" -ErrorAction SilentlyContinue

# 3) Recent LNK
Copy-Item "$env:APPDATA\Microsoft\Windows\Recent\*.lnk" "$out\recent" -ErrorAction SilentlyContinue

# 4) Ground-truth log
Copy-Item (Join-Path $LogDir "ground_truth.csv") $out -ErrorAction SilentlyContinue

# 5) SHA-256 manifest (evidence integrity)
$files = @(Get-ChildItem $out -Recurse -File)
$files | Get-FileHash -Algorithm SHA256 |
    Select-Object Hash, @{n="File";e={$_.Path.Replace($out,"")}} |
    Export-Csv "$out\manifest_sha256.csv" -NoTypeInformation

Write-Host "Collected $($files.Count) files into $out"
Write-Host "Zip this folder and hand it to Abdulrahman."

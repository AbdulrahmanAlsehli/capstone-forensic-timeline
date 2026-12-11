# Ground-Truth Session Plan (DRAFT for team review)

Owner of the VM and sessions: Omar / Nidhal. Analysis: Abdulrahman. Status: scripts UNTESTED.

## Goal
Create Windows sessions where *we* know exactly which program was launched and when, so we can check
whether the correlation labels (High / Medium / Low / Insufficient) are right.

## One-time VM setup (do once, then take a snapshot "clean")
1. Windows VM (note the version: 10 or 11).
2. Enable process-creation auditing (admin cmd):
   `auditpol /set /subcategory:"Process Creation" /success:enable`
   `reg add HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f` (optional)
3. Check Prefetch is on: `reg query "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters" /v EnablePrefetcher` -> should be 3 (or 1/2 at least for applications).
   (If the VM has an SSD, Windows Server, or Prefetch is disabled, no .pf files will appear.)
4. Create `C:\GT` and copy `run_session.ps1`, `collect_evidence.ps1` there.
5. Allow scripts for this session: `Set-ExecutionPolicy -Scope Process Bypass`.

## Scenarios (what each tests)
| Scenario | What we do | Expected truth |
|---|---|---|
| Normal | Launch charmap.exe once | One 4688 + one Prefetch -> High |
| Repeated | Launch charmap.exe 5 times, 10 s apart | Competing candidates -> Medium/ambiguous |
| Negative | Launch charmap.exe; winver.exe is NEVER launched | Any link to winver = false link |
| MissingEvidence | Launch program; Security record left out of the export (collect_min -OmitSecurity) | Orphan Prefetch -> Insufficient Evidence (B0 silent) |

## Per-session procedure
1. Revert VM to snapshot "clean" (so each session starts from empty Prefetch).
2. `.\run_session.ps1 -SessionId S001 -Scenario Normal`
3. `.\collect_evidence.ps1 -SessionId S001` (as Administrator)
4. Copy `C:\GT\evidence_S001` out of the VM (zip). Keep the SHA-256 manifest.
5. Never edit `ground_truth.csv` by hand.

## Numbers
- Start with a **pilot of ~12 sessions** (3 per scenario) to debug the scripts and the pipeline.
- The A2 protocol said 60 sessions (20 calibration, 40 held-out). Scale up only after the pilot works.
- Thresholds/rules are **frozen before** the held-out sessions are analysed.

## Metrics (per held-out set)
Precision, recall, F1 of links vs ground truth; decision coverage; false-resolution rate
(B0 picks one candidate when several exist). Report B0 vs our assessment side by side.

## Dry-run checklist (before real sessions)
- [ ] Event 4688 appears in Security log and shows the full program path (Windows 11: some packaged apps show a different path).
- [ ] A `.pf` file for CHARMAP.EXE appears after the session.
- [ ] `ground_truth.csv` timestamps are within seconds of the 4688 time (VM clock = UTC sync).
- [ ] Collected folder opens with our Plaso/Python pipeline.

## Privacy
Use a clean VM with synthetic accounts only. No personal data in evidence files.

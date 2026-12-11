# Evidence-Aware Digital Forensic Timeline Reconstruction (CS299 Capstone, Project 4)

Status: **pilot proof of concept** (Semester 1). Small, single-machine pilot; results are not general.

## What this repo contains
| Folder | Content |
|---|---|
| `src/pilot/` | Python code: Plaso-output converter, B0 baseline, Phase I assessment/PoC, scoring |
| `scripts/ground_truth/` | PowerShell scripts that run controlled sessions and collect minimal evidence (`run_session.ps1`, `collect_min.ps1`) |
| `data/pilot/` | Ground truth, per-session CSV outputs and pilot results (5 sessions) |

## Idea
- **B0** (`correlate_security.py`): links a Prefetch run to a Security 4688 event when program name, directory and time (<= 60 s) match; keeps the nearest match; label "Unverified"; silent when no Security record exists.
- **Phase I** (`poc_pipeline.py`): same candidate rule, but counts competing candidates (High only if nothing competes, otherwise Medium/ambiguous) and gives every Prefetch observation an explicit decision (orphan Prefetch -> "Insufficient Evidence"). Each timeline row keeps source file, record id and hash.

## Pilot results (5 sessions: 2 Normal, 1 Repeated x5 launches, 1 Negative, 1 MissingEvidence)
| System | TP | FP | FN | Precision | Recall | Decision coverage |
|---|---|---|---|---|---|---|
| B0 | 8 | 0 | 0 | 1.00 | 1.00 | 0.889 |
| Phase I (High only) | 2 | 0 | 6 | 1.00 | 0.25 | 1.00 |

In this pilot B0 made no errors. Phase I adds transparency (flags ambiguity, explicit Insufficient Evidence), not accuracy, and abstains on all Repeated sessions. Source: `data/pilot/pilot_results.csv`.

## Limitations
5 sessions, one program (charmap.exe), one machine, no LNK in the pilot, no calibration/held-out split. The 60 s window is an initial design threshold, wider than the 15 s launch gap in the Repeated session. Ground truth is our own launch log. Scoring window: from 10 s before the first launch to 25 s after the last launch of a session. Plaso emitted each EVTX record twice; the converter removes duplicates.
Not implemented yet (Semester 2): timestamp-consistency checks, run-count vs log-coverage check, incident-pattern classification.

## Reproduce
Requirements: Python 3 + `pip install -r requirements.txt`; Plaso 20261027 (`pip install plaso` or Docker `log2timeline/plaso`) for the parsing step.
1. On a Windows machine with Process Creation auditing enabled (`auditpol /set /subcategory:"Process Creation" /success:enable`), run `scripts/ground_truth/run_session.ps1 -SessionId S001 -Scenario Normal`, then (as Administrator) `collect_min.ps1 -SessionId S001` (use `-OmitSecurity` for MissingEvidence).
2. Parse with Plaso: `log2timeline --parsers prefetch ...` and `--parsers winevtx ...`, then `psort -o json_line`.
3. Put `prefetch.jsonl` and `evtx.jsonl` in `work/raw/<SESSION>/`, copy `ground_truth.csv` to `work/`, then run `src/pilot/run_all.sh work` (needs bash). Output: `work/pilot_results.csv`.
4. Without Plaso/bash, re-run only the last stages on the published CSVs:
```
python src/pilot/poc_pipeline.py --input data/pilot/sessions/S002 --out out/S002
python src/pilot/score_pilot.py --gt data/pilot/ground_truth.csv --sessions data/pilot/sessions --out out/pilot_results.csv
```
Expected output: the table above.

## Data note
Raw evidence (`.evtx`, `.pf`) and raw Plaso JSON contain host name, user name and account identifiers of the author's laptop and are **not** published. Hashes of the collected evidence are in the collection manifests (kept locally). `security_events.csv` files contain only 4688 timestamp, record id and process path.

## Gen AI disclosure
Claude (Anthropic) was used to help write and debug the scripts and to run the Plaso conversion step in a separate environment. The author reviewed the outputs and re-ran the pipeline on the published CSVs.

## Team
Nidhal (planning), Omar (evidence collection / VM / ground truth), Abdulrahman (Python correlation and assessment), Abdullah (Streamlit dashboard). Only the Python correlation/assessment, ground-truth scripts and pilot are in this repo snapshot.


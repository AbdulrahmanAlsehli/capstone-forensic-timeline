#!/usr/bin/env python3
"""Mismatch test (derived from real pilot evidence, not new sessions).

Takes the real S002 CSV files, changes ONE matching condition of the charmap.exe
Security 4688 record (RecordId 399148) at a time, and runs B0 and Phase I.
Usage (from the repository root):
    python scripts/mismatch_test.py --pilot-dir data/pilot --src src/pilot --out out/mismatch
"""
import argparse, csv, os, shutil, subprocess, sys
import pandas as pd

RECORD = "399148"
TARGET_PF_TIME = "11:44:38"

def perturb(name, sec, mask):
    if name == "time_plus_90s":
        sec.loc[mask, "timestamp_utc"] = "2026-12-11T11:46:08.476280Z"
    elif name == "name_mismatch":
        sec.loc[mask, "Message"] = sec.loc[mask, "Message"].str.replace("charmap.exe", "charmapx.exe", regex=False)
    elif name == "path_mismatch":
        sec.loc[mask, "Message"] = sec.loc[mask, "Message"].str.replace(
            "C:\\Windows\\System32\\charmap.exe", "C:\\Users\\Public\\charmap.exe", regex=False)
    return sec

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pilot-dir", default="data/pilot")
    ap.add_argument("--src", default="src/pilot")
    ap.add_argument("--out", default="out/mismatch")
    a = ap.parse_args()
    s002 = os.path.join(a.pilot_dir, "sessions", "S002")
    src = os.path.abspath(a.src)
    rows = []
    for name in ("control", "time_plus_90s", "name_mismatch", "path_mismatch"):
        o = os.path.abspath(os.path.join(a.out, name)); os.makedirs(o, exist_ok=True)
        shutil.copy(os.path.join(s002, "consolidated_timeline.csv"), o)
        sec = pd.read_csv(os.path.join(s002, "security_events.csv"), dtype=str)
        sec = perturb(name, sec, sec["RecordId"] == RECORD)
        sec.to_csv(os.path.join(o, "security_events.csv"), index=False)
        shutil.copy(os.path.join(src, "correlate_security.py"), o)
        subprocess.run([sys.executable, "correlate_security.py"], cwd=o, capture_output=True, check=True)
        subprocess.run([sys.executable, os.path.join(src, "poc_pipeline.py"), "--input", o, "--out", o],
                       capture_output=True, check=True)
        f = os.path.join(o, "correlations_v2.csv")
        b0 = len(pd.read_csv(f)) if os.path.exists(f) else 0
        p1 = pd.read_csv(os.path.join(o, "phase1_decisions.csv"))
        r = p1[p1["prefetch_time_utc"].str.contains(TARGET_PF_TIME)].iloc[0]
        sid = "" if pd.isna(r["security_record_id"]) else str(int(float(r["security_record_id"])))
        rows.append({"change": name, "b0_links": b0, "phase1_label": r["label"], "phase1_security_record": sid})
    out = os.path.join(a.out, "mismatch_results.csv")
    with open(out, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
    print(pd.DataFrame(rows).to_string(index=False))
    print("written:", out)

if __name__ == "__main__":
    main()

"""
dummy_test.py - build a small DUMMY dataset with known answers, then check the pipeline.

Step 1 (make):   python dummy_test.py make
    Creates consolidated_timeline.csv, security_events.csv, untimed_evidence.csv
    and expected_results.csv in the current folder (or --dir).
    WARNING: it overwrites files with those names, so use a separate empty folder
    (do NOT run it inside the folder that holds the real course data).

Step 2: in the same folder run, in this order:
    python correlate_security.py
    python correlate_recent.py
    python assess_links.py

Step 3 (check):  python dummy_test.py check
    Compares the pipeline output with expected_results.csv and prints PASS / FAIL.

All data is invented. Nothing here is real evidence.
"""
import argparse
import csv
import os
import sys
from datetime import datetime, timedelta, timezone

import pandas as pd

T0 = datetime(2026, 1, 10, 10, 0, 0, tzinfo=timezone.utc)


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S+00:00")


def sec_message(path):
    return ("A new process has been created.\n\nProcess Information:\n"
            f"\tNew Process ID:\t\t0x100\n\tNew Process Name:\t{path}\n"
            "\tToken Elevation Type:\tTokenElevationTypeDefault (1)\n")


def build():
    pf = []   # Prefetch observations
    sec = []  # Security 4688 events
    exp = []  # expected results

    def add_pf(t, program, directory, file):
        pf.append({"timestamp_utc": iso(t), "evidence_file": file, "program": program,
                   "program_path": directory, "evidence_type": "Prefetch",
                   "source_dataset": "DUMMY", "timestamp_fields": "dummy_field",
                   "reference_count": 1})

    def add_sec(rec, t, path):
        sec.append({"timestamp_utc": t.strftime("%Y-%m-%dT%H:%M:%S.0000000Z"), "Id": 4688,
                    "ProviderName": "Microsoft-Windows-Security-Auditing",
                    "RecordId": rec, "Message": sec_message(path)})

    # 1. Clean single match -> High
    t = T0 + timedelta(hours=1)
    add_pf(t, "NOTEPAD.EXE", "/WINDOWS/SYSTEM32", "NOTEPAD.EXE-AAAA0001.pf")
    add_sec(1001, t + timedelta(seconds=20), r"C:\Windows\System32\notepad.exe")
    exp.append(("1_clean_match", "security", 1001, "High", "one Prefetch, one Security event, path matches"))

    # 2. Three Security events compete for one Prefetch -> Medium / Ambiguous
    t = T0 + timedelta(hours=2)
    add_pf(t, "CALC.EXE", "/WINDOWS/SYSTEM32", "CALC.EXE-BBBB0002.pf")
    for i, s in enumerate((10, 20, 30)):
        add_sec(2001 + i, t + timedelta(seconds=s), r"C:\Windows\System32\calc.exe")
        exp.append(("2_repeated_execution", "security", 2001 + i, "Medium", "3 Security events compete (ambiguous)"))

    # 3. Security event with no Prefetch of that name -> no candidate
    add_sec(3001, T0 + timedelta(hours=3), r"C:\Temp\evil.exe")
    exp.append(("3_no_prefetch_name", "unmatched", 3001, "No matching Prefetch program name", "negative control"))

    # 4. Same program but too far in time -> no candidate
    t = T0 + timedelta(hours=4)
    add_pf(t, "CMD.EXE", "/WINDOWS/SYSTEM32", "CMD.EXE-CCCC0004.pf")
    add_sec(4001, t + timedelta(seconds=600), r"C:\Windows\System32\cmd.exe")
    exp.append(("4_time_too_far", "unmatched", 4001, "No Prefetch timestamp within 60 seconds", "600 s apart"))

    # 5. Same name and time but different directory -> no candidate
    t = T0 + timedelta(hours=5)
    add_pf(t, "POWERSHELL.EXE", "/WINDOWS/SYSTEM32/WINDOWSPOWERSHELL/V1.0", "POWERSHELL.EXE-DDDD0005.pf")
    add_sec(5001, t + timedelta(seconds=15), r"C:\Users\Public\powershell.exe")
    exp.append(("5_path_mismatch", "unmatched", 5001, "Directory mismatch or unavailable path", "same name, different folder"))

    # 6. KNOWN LIMITATION: two Prefetch observations compete for one Security event.
    t = T0 + timedelta(hours=6)
    add_pf(t, "MSPAINT.EXE", "/WINDOWS/SYSTEM32", "MSPAINT.EXE-EEEE0006.pf")
    add_pf(t + timedelta(seconds=20), "MSPAINT.EXE", "/WINDOWS/SYSTEM32", "MSPAINT.EXE-EEEE0006.pf")
    add_sec(6001, t + timedelta(seconds=5), r"C:\Windows\System32\mspaint.exe")
    exp.append(("6_two_prefetch_compete", "security", 6001, "Medium",
                "IDEAL: ambiguous. B0 keeps only the nearest Prefetch, so competition is hidden"))

    # Recent documents (no timestamps)
    recent = [
        ("notes.txt.lnk", r"C:\Users\Test\Documents\notes.txt", "Low (compatibility only)", "NOTEPAD.EXE seen in Prefetch"),
        ("photo.jpg.lnk", r"C:\Users\Test\Pictures\photo.jpg", "Insufficient Evidence", "no Photos app in Prefetch"),
        ("No preferred path found.lnk", "No preferred path found", "Insufficient Evidence", "missing path"),
        ("data.xyz.lnk", r"C:\Users\Test\Documents\data.xyz", "Insufficient Evidence", "no rule for .xyz"),
    ]
    rec_rows = []
    for name, path, label, note in recent:
        rec_rows.append({"timestamp_utc": "", "event_type": "Recent Document", "document": name,
                         "document_path": path, "evidence_type": "Recent Documents",
                         "source_dataset": "DUMMY", "timestamp_status": "Missing/Invalid"})
        exp.append(("R_" + name, "recent", name, label, note))
    return pf, sec, rec_rows, exp


def make(folder):
    pf, sec, rec, exp = build()
    pd.DataFrame(pf).to_csv(os.path.join(folder, "consolidated_timeline.csv"), index=False)
    pd.DataFrame(sec).to_csv(os.path.join(folder, "security_events.csv"), index=False,
                             encoding="utf-8-sig", quoting=csv.QUOTE_NONNUMERIC)
    pd.DataFrame(rec).to_csv(os.path.join(folder, "untimed_evidence.csv"), index=False)
    pd.DataFrame(exp, columns=["case", "kind", "key", "expected", "note"]).to_csv(
        os.path.join(folder, "expected_results.csv"), index=False)
    print("Dummy files created in", os.path.abspath(folder))
    print("Now run: correlate_security.py, correlate_recent.py, assess_links.py, then: dummy_test.py check")


def check(folder):
    def need(name):
        p = os.path.join(folder, name)
        if not os.path.exists(p):
            sys.exit(f"Missing {name}. Run the three pipeline scripts first.")
        return pd.read_csv(p)

    exp = need("expected_results.csv")
    sec = need("assessment_security.csv")
    unm = need("assessment_security_unmatched.csv")
    rec = need("assessment_recent.csv")

    rows, ok_count = [], 0
    for _, e in exp.iterrows():
        kind, key, want = e["kind"], e["key"], e["expected"]
        if kind == "security":
            m = sec[sec["security_record_id"] == int(key)]
            got = m["support_label"].iloc[0] if len(m) else "NOT FOUND"
            amb = bool(m["ambiguous"].iloc[0]) if len(m) else False
            got = f"{got}{' / Ambiguous' if amb else ''}"
            want_full = want + (" / Ambiguous" if "ambiguous" in e["note"].lower() else "")
        elif kind == "unmatched":
            m = unm[unm["security_record_id"] == int(key)]
            got = m["reason"].iloc[0] if len(m) else "NOT FOUND"
            want_full = want
        else:
            m = rec[rec["document"] == key]
            got = m["support_label"].iloc[0] if len(m) else "NOT FOUND"
            want_full = want
        ok = (got == want_full)
        ok_count += ok
        rows.append((e["case"], str(key)[:22], want_full, got, "PASS" if ok else "FAIL", e["note"]))

    width = max(len(r[0]) for r in rows)
    print(f"{'case'.ljust(width)}  expected -> got   [result]")
    for case, key, want, got, res, note in rows:
        print(f"{case.ljust(width)}  {want}  ->  {got}   [{res}]")
        if res == "FAIL":
            print(f"{' ' * width}  note: {note}")
    print(f"\n{ok_count}/{len(rows)} checks passed.")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["make", "check"])
    ap.add_argument("--dir", default=".")
    a = ap.parse_args()
    (make if a.mode == "make" else check)(a.dir)

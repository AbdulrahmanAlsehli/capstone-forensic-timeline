#!/usr/bin/env python3
"""Synthetic self-test (NOT real data): fake Plaso json_line + ground_truth.csv in the real formats."""
import json, os, sys, csv
from datetime import datetime, timedelta, timezone
out = sys.argv[1]
base = datetime(2026, 12, 10, 8, 0, 0, tzinfo=timezone.utc)
gt = []; 
def us(t): return int(t.timestamp() * 1e6)
def sec_ev(rid, t, path):
    xml = f'<Event><System><EventID>4688</EventID></System><EventData><Data Name="NewProcessName">{path}</Data></EventData></Event>'
    return {"data_type": "windows:evtx:record", "event_identifier": 4688, "record_number": rid, "timestamp": us(t), "xml_string": xml, "sha256_hash": "aa"}
def pf_ev(t, exe, n=1):
    return {"data_type": "windows:prefetch:execution", "executable": exe, "path_hints": ["\\WINDOWS\\SYSTEM32\\" + exe], "timestamp": us(t),
            "timestamp_desc": "Last Time Executed", "run_count": n, "pathspec": {"location": f"/C/Windows/Prefetch/{exe}-AAAA1111.pf"}, "sha256_hash": "bb"}
plan = [("S001", "Normal", 1, False), ("S002", "Repeated", 5, False), ("S003", "Negative", 1, False), ("S004", "MissingEvidence", 1, True)]
rid = 100
for k, (sid, scen, n, clear) in enumerate(plan):
    t0 = base + timedelta(minutes=10 * k)
    pf, sec = [], []
    if scen == "Negative":
        gt.append([sid, scen, f"{sid}-A01", "not_launched", "winver.exe", "", t0.isoformat(), "", ""])
    for i in range(n):
        t = t0 + timedelta(seconds=15 * i + 2)
        gt.append([sid, scen, f"{sid}-A{len(gt)+1:02d}", "launch", "charmap.exe", "C:\\Windows\\System32\\charmap.exe", t.isoformat(), "", ""])
        pf.append(pf_ev(t + timedelta(seconds=1), "CHARMAP.EXE", i + 1))
        if not clear:
            rid += 1; sec.append(sec_ev(rid, t + timedelta(seconds=0.4), "C:\\Windows\\System32\\charmap.exe"))
    if clear:
        gt.append([sid, scen, f"{sid}-A99", "security_log_cleared", "wevtutil.exe", "", (t0 + timedelta(seconds=40)).isoformat(), "", ""])
    d = os.path.join(out, "raw", sid); os.makedirs(d, exist_ok=True)
    for name, ev in (("prefetch.jsonl", pf), ("evtx.jsonl", sec)):
        with open(os.path.join(d, name), "w") as f:
            for e in ev: f.write(json.dumps(e) + "\n")
with open(os.path.join(out, "ground_truth.csv"), "w", newline="") as f:
    w = csv.writer(f); w.writerow("session_id,scenario,action_id,event_type,program,program_path,start_utc,pid,notes".split(","))
    w.writerows(gt)

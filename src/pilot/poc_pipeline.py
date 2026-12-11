#!/usr/bin/env python3
"""Phase I PoC: evidence-aware decision for EVERY Prefetch observation + traceable timeline.

Input  (folder): consolidated_timeline.csv, security_events.csv   (from plaso_to_csv.py)
Output (folder): phase1_decisions.csv  one row per Prefetch observation:
                    High / Medium (ambiguous) / Insufficient Evidence (orphan Prefetch)
                 phase1_timeline.csv   merged timeline, each row traceable to its source
Same candidate rule as B0 (name + directory + |dt| <= 60 s). What is new vs B0:
  1. competing candidates are counted -> ambiguous links are NOT presented as resolved;
  2. a Prefetch observation with NO Security candidate gets an explicit
     'Insufficient Evidence' decision (B0 is silent there).
"""
import argparse, os
import pandas as pd
from assess_links import (normalize_path, program_name, program_directory,
                          label_candidate, TIME_WINDOW)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    pf = pd.read_csv(os.path.join(a.input, "consolidated_timeline.csv"))
    sec = pd.read_csv(os.path.join(a.input, "security_events.csv"), encoding="utf-8-sig")
    sec = sec[sec["Id"] == 4688].copy()
    sec["process_path"] = sec["Message"].fillna("").str.extract(
        r"New Process Name:[ \t]*([^\r\n]+)", expand=False).fillna("").str.strip()
    sec["pk"] = sec["process_path"].apply(program_name)
    sec["dk"] = sec["process_path"].apply(program_directory)
    sec["time"] = pd.to_datetime(sec["timestamp_utc"], utc=True, errors="coerce")
    pf["pk"] = pf["program"].apply(program_name)
    pf["dk"] = pf["program_path"].apply(normalize_path)
    pf["time"] = pd.to_datetime(pf["timestamp_utc"], utc=True, errors="coerce")
    pf = pf.dropna(subset=["time"]).reset_index(drop=True)
    sec = sec.dropna(subset=["time"]).reset_index(drop=True)
    pf["obs"] = pf["evidence_file"].astype(str) + " @ " + pf["time"].dt.strftime("%Y-%m-%dT%H:%M:%S+00:00")

    pairs = []
    for i, s in sec.iterrows():
        if not s["pk"]:
            continue
        m = pf[(pf["pk"] == s["pk"]) & (pf["dk"] == s["dk"]) &
               ((pf["time"] - s["time"]).dt.total_seconds().abs() <= TIME_WINDOW)]
        for j in m.index:
            pairs.append((j, i))
    pairs = pd.DataFrame(pairs, columns=["pf_i", "sec_i"])
    n_sec_per_pf = pairs.groupby("pf_i").size() if len(pairs) else pd.Series(dtype=int)
    n_pf_per_sec = pairs.groupby("sec_i").size() if len(pairs) else pd.Series(dtype=int)

    dec = []
    for j, p in pf.iterrows():
        mine = pairs[pairs["pf_i"] == j] if len(pairs) else pairs
        if mine.empty:
            dec.append({"prefetch_obs": p["obs"], "program": p["program"], "prefetch_time_utc": p["time"].isoformat(),
                        "security_record_id": "", "label": "Insufficient Evidence", "ambiguous": False,
                        "n_competing_security": 0, "n_competing_prefetch": 0,
                        "reason": "Prefetch observation with no matching Security 4688 candidate (orphan)."})
            continue
        for _, r in mine.iterrows():
            ns, npf = int(n_sec_per_pf[j]), int(n_pf_per_sec[r["sec_i"]])
            label, amb, why = label_candidate(3, ns, npf)
            s = sec.loc[r["sec_i"]]
            dec.append({"prefetch_obs": p["obs"], "program": p["program"], "prefetch_time_utc": p["time"].isoformat(),
                        "security_record_id": s["RecordId"], "label": label, "ambiguous": amb,
                        "n_competing_security": ns, "n_competing_prefetch": npf, "reason": why})
    dec = pd.DataFrame(dec)
    dec.to_csv(os.path.join(a.out, "phase1_decisions.csv"), index=False)

    # timeline with traceability (source file / record id / hash)
    t = []
    for _, p in pf.iterrows():
        t.append({"timestamp_utc": p["time"].isoformat(), "source": "Prefetch", "program": p["program"],
                  "source_file": p["evidence_file"], "record_id": "", "sha256": p.get("sha256", "")})
    for _, s in sec.iterrows():
        t.append({"timestamp_utc": s["time"].isoformat(), "source": "Security 4688", "program": s["pk"],
                  "source_file": "Security.evtx", "record_id": s["RecordId"], "sha256": s.get("sha256", "")})
    t = pd.DataFrame(t).sort_values("timestamp_utc")
    t.to_csv(os.path.join(a.out, "phase1_timeline.csv"), index=False)
    print(dec["label"].value_counts().to_string())
    print(f"decisions -> {a.out}/phase1_decisions.csv ; timeline rows: {len(t)}")

if __name__ == "__main__":
    main()

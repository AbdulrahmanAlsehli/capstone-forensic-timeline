#!/usr/bin/env python3
"""Score B0 (correlate_security.py) vs Phase I against our own ground truth.

--gt         ground_truth.csv (run_session.ps1)
--sessions   folder with one sub-folder per session id (S001, S002 ...), each holding
             consolidated_timeline.csv, security_events.csv (plaso_to_csv.py output),
             correlations_v2.csv (B0 output) and phase1_decisions.csv (poc_pipeline.py)
True pair for a 'launch' action = (Prefetch obs of that program nearest to start_utc, within 30 s,
  Security 4688 of that program nearest to start_utc, within 5 s). Only events inside the session
  window are scored. If the session cleared the Security log, no Security record is expected.
Systems: Plaso-sessionize (existing tool; every same-session, same-program pair counted as a link), B0 (every B0 link asserted), Phase I-High (only High asserted), Phase I-High+Medium.
Metrics: precision, recall, F1 over asserted links; false links; false-resolution rate on
  sessions with no true Security record; decision coverage = share of Prefetch observations that
  receive an explicit decision (a link or 'Insufficient Evidence').
"""
import argparse, os
import pandas as pd

PF_TOL, SEC_TOL = 30, 5

def utc(x): return pd.to_datetime(x, utc=True, errors="coerce")

def key(file, t):  # observation key, second precision
    return f"{file}@{utc(t).strftime('%Y-%m-%dT%H:%M:%S')}"

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--gt", required=True); ap.add_argument("--sessions", required=True)
    ap.add_argument("--out", default="pilot_results.csv")
    a = ap.parse_args()
    gt = pd.read_csv(a.gt); gt["t"] = utc(gt["start_utc"])
    rows, per = [], []
    tot = {k: dict(neg=0, tp=0, fp=0, fn=0, nolink_fp=0, nolink_n=0, dec=0, obs=0) for k in ("Plaso-sessionize", "B0", "P1-High", "P1-High+Medium")}
    for sid, g in gt.groupby("session_id"):
        d = os.path.join(a.sessions, sid)
        if not os.path.isdir(d):
            print(f"skip {sid}: no folder"); continue
        pf = pd.read_csv(os.path.join(d, "consolidated_timeline.csv")); pf["t"] = utc(pf["timestamp_utc"])
        sec = pd.read_csv(os.path.join(d, "security_events.csv"), encoding="utf-8-sig")
        sec["process_path"] = sec["Message"].fillna("").str.extract(r"New Process Name:[ \t]*([^\r\n]+)", expand=False).fillna("")
        sec["prog"] = sec["process_path"].str.replace("\\", "/").str.rsplit("/", n=1).str[-1].str.upper()
        sec["t"] = utc(sec["timestamp_utc"])
        launches = g[g["event_type"] == "launch"]
        lo, hi = g["t"].min() - pd.Timedelta(seconds=10), g["t"].max() + pd.Timedelta(seconds=25)  # scoring window (neighbour sessions excluded)
        pf = pf[(pf["t"] >= lo) & (pf["t"] <= hi)]
        sec = sec[(sec["t"] >= lo) & (sec["t"] <= hi)]
        cleared = g["event_type"].isin(["security_log_cleared", "security_omitted_in_export"]).any()
        truth, truth_obs_nosec = set(), set()
        for _, L in launches.iterrows():
            prog = str(L["program"]).upper()
            cp = pf[pf["program"].str.upper() == prog].copy()
            cp["dt"] = (cp["t"] - L["t"]).abs().dt.total_seconds()
            cp = cp[cp["dt"] <= PF_TOL].sort_values("dt")
            if cp.empty: continue
            o = key(cp.iloc[0]["evidence_file"], cp.iloc[0]["t"])
            cs = sec[sec["prog"] == prog].copy()
            cs["dt"] = (cs["t"] - L["t"]).abs().dt.total_seconds()
            cs = cs[cs["dt"] <= SEC_TOL].sort_values("dt")
            if cs.empty or cleared: truth_obs_nosec.add(o)
            else: truth.add((o, str(cs.iloc[0]["RecordId"])))
        pf_keys = {key(r.evidence_file, r.t) for r in pf.itertuples()}
        # system outputs
        b0 = pd.read_csv(os.path.join(d, "correlations_v2.csv"))
        b0_links = {(key(r.prefetch_file, r.prefetch_time_utc), str(r.security_record_id)) for r in b0.itertuples()
                    if key(r.prefetch_file, r.prefetch_time_utc) in pf_keys}
        p1 = pd.read_csv(os.path.join(d, "phase1_decisions.csv"))
        p1["k"] = p1["prefetch_obs"].apply(lambda s: s.split(" @ ")[0] + "@" + utc(s.split(" @ ")[1]).strftime("%Y-%m-%dT%H:%M:%S"))
        p1 = p1[p1["k"].isin(pf_keys)]
        def links(labels): 
            x = p1[p1["label"].isin(labels)]
            return {(r.k, str(r.security_record_id).replace(".0", "")) for r in x.itertuples()}
        pl_path = os.path.join(d, "plaso_links.csv")
        pl = pd.read_csv(pl_path) if os.path.exists(pl_path) else pd.DataFrame(columns=["prefetch_file", "prefetch_time_utc", "security_record_id"])
        pl_links = {(key(r.prefetch_file, r.prefetch_time_utc), str(r.security_record_id)) for r in pl.itertuples()
                    if key(r.prefetch_file, r.prefetch_time_utc) in pf_keys}
        systems = {"Plaso-sessionize": (pl_links, {l[0] for l in pl_links}),
                   "B0": (b0_links, {l[0] for l in b0_links}),
                   "P1-High": (links(["High"]), {k for k in p1["k"]}),
                   "P1-High+Medium": (links(["High", "Medium"]), {k for k in p1["k"]})}
        neg = {str(x).upper() for x in g.loc[g["event_type"] == "not_launched", "program"]}
        for name, (L, decided) in systems.items():
            tp = len(L & truth); fp = len(L - truth); fn = len(truth - L)
            nolink_fp = len([l for l in L if l[0] in truth_obs_nosec])
            negfp = len([l for l in L if l[0].split("-")[0].upper() in neg])
            t = tot[name]
            t["neg"] += negfp; t["tp"] += tp; t["fp"] += fp; t["fn"] += fn
            t["nolink_fp"] += nolink_fp; t["nolink_n"] += len(truth_obs_nosec)
            t["dec"] += len(decided & pf_keys); t["obs"] += len(pf_keys)
            per.append({"session": sid, "scenario": g["scenario"].iloc[0], "system": name, "TP": tp, "FP": fp, "FN": fn,
                        "false_resolutions": nolink_fp, "negative_false_links": negfp, "obs": len(pf_keys), "decided": len(decided & pf_keys)})
    pd.DataFrame(per).to_csv(a.out.replace(".csv", "_per_session.csv"), index=False)
    for name, t in tot.items():
        p = t["tp"] / (t["tp"] + t["fp"]) if t["tp"] + t["fp"] else float("nan")
        r = t["tp"] / (t["tp"] + t["fn"]) if t["tp"] + t["fn"] else float("nan")
        f = 2 * p * r / (p + r) if p == p and r == r and p + r else float("nan")
        if name == "P1-High+Medium":
            name = "P1-candidate-set (flags ambiguity, asserts nothing)"; p = f = float("nan")
        rows.append({"system": name, "negative_false_links": t["neg"], "TP": t["tp"], "FP": t["fp"], "FN": t["fn"],
                     "precision": round(p, 3), "recall": round(r, 3), "F1": round(f, 3),
                     "false_resolution_rate": round(t["nolink_fp"] / t["nolink_n"], 3) if t["nolink_n"] else "n/a",
                     "decision_coverage": round(t["dec"] / t["obs"], 3) if t["obs"] else "n/a"})
    res = pd.DataFrame(rows); res.to_csv(a.out, index=False)
    print(res.to_string(index=False))

if __name__ == "__main__":
    main()

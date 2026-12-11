"""
assess_links.py - Phase I evidence-support assessment (proposed 3/2/1 rules)

Reads the OUTPUTS of the existing B0 scripts (correlate_security.py and
correlate_recent.py) and adds, per candidate link:
  - conditions met (name / time / path)
  - number of competing candidates (both directions)
  - a proposed support label: High / Medium / Low / Insufficient Evidence
  - an ambiguity flag and a plain-language reason

It does NOT modify the original files. The labels are PROPOSED and have not been
validated against ground truth.

Usage (same folder as the CSV files):
    python assess_links.py
or:
    python assess_links.py --input <folder with CSVs> --out <output folder>
"""
import argparse
import os
import re
import sys

import pandas as pd

# ---- Proposed rules (freeze these BEFORE looking at held-out results) --------
FULL_MATCH = 3          # name + time + path
TIME_WINDOW = 60        # seconds; MUST be the same value as in correlate_security.py
# -----------------------------------------------------------------------------


def normalize_path(value):
    # same normalisation as correlate_security.py
    if pd.isna(value):
        return ""
    path = str(value).strip().replace("\\", "/").rstrip("/").upper()
    return re.sub(r"^[A-Z]:", "", path)


def program_name(value):
    path = normalize_path(value)
    return path.rsplit("/", 1)[-1] if path else ""


def program_directory(value):
    path = normalize_path(value)
    return path.rsplit("/", 1)[0] if "/" in path else ""


def eligible_pairs(input_dir):
    """All (Prefetch observation, Security event) pairs that satisfy name + path + time.

    correlate_security.py (B0) keeps only the NEAREST Prefetch observation for each
    Security event, so competing Prefetch observations are not visible in its output.
    Here we rebuild the full set from the raw inputs to count the competition.
    """
    pf_path = os.path.join(input_dir, "consolidated_timeline.csv")
    sec_path = os.path.join(input_dir, "security_events.csv")
    if not (os.path.exists(pf_path) and os.path.exists(sec_path)):
        return None
    pf = pd.read_csv(pf_path)
    sec = pd.read_csv(sec_path, encoding="utf-8-sig")
    sec = sec[sec["Id"] == 4688].copy()
    sec["process_path"] = (sec["Message"].fillna("").str.extract(
        r"New Process Name:[ \t]*([^\r\n]+)", expand=False).fillna("").str.strip())
    sec["program_key"] = sec["process_path"].apply(program_name)
    sec["directory_key"] = sec["process_path"].apply(program_directory)
    pf["program_key"] = pf["program"].apply(program_name)
    pf["directory_key"] = pf["program_path"].apply(normalize_path)
    pf["time"] = pd.to_datetime(pf["timestamp_utc"], utc=True, errors="coerce")
    sec["time"] = pd.to_datetime(sec["timestamp_utc"], utc=True, errors="coerce")
    pf = pf.dropna(subset=["time"])
    sec = sec.dropna(subset=["time"])
    pf["prefetch_obs"] = pf["evidence_file"].astype(str) + " @ " + pf["time"].apply(lambda t: t.isoformat())

    rows = []
    for _, s in sec.iterrows():
        if not s["program_key"] or not s["directory_key"]:
            continue
        m = pf[(pf["program_key"] == s["program_key"]) & (pf["directory_key"] == s["directory_key"])]
        m = m[(m["time"] - s["time"]).dt.total_seconds().abs() <= TIME_WINDOW]
        for obs in m["prefetch_obs"].unique():
            rows.append({"prefetch_obs": obs, "security_record_id": s["RecordId"]})
    return pd.DataFrame(rows, columns=["prefetch_obs", "security_record_id"])


def label_candidate(conditions_met, n_competing_security, n_competing_prefetch):
    """Return (label, ambiguous, reason) for one candidate link."""
    ambiguous = n_competing_security > 1 or n_competing_prefetch > 1

    if conditions_met == FULL_MATCH and not ambiguous:
        return "High", False, "All 3 conditions met and no competing candidate."
    if conditions_met == FULL_MATCH and ambiguous:
        parts = []
        if n_competing_security > 1:
            parts.append(f"{n_competing_security} Security events compete for the same Prefetch observation")
        if n_competing_prefetch > 1:
            parts.append(f"{n_competing_prefetch} Prefetch observations compete for the same Security event")
        return "Medium", True, "All 3 conditions met but ambiguous: " + "; ".join(parts) + "."
    if conditions_met == 2:
        return "Medium", ambiguous, "2 of 3 conditions met."
    if conditions_met == 1:
        return "Low", ambiguous, "Only 1 of 3 conditions met."
    return "Insufficient Evidence", False, "No matching condition."


def load(path):
    if not os.path.exists(path):
        sys.exit(f"Missing file: {path}")
    return pd.read_csv(path)


def to_bool(series):
    return series.astype(str).str.strip().str.lower().eq("true")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", default=".", help="folder with correlations_v2.csv etc.")
    ap.add_argument("--out", default=".", help="folder for the new output files")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)

    # ------------------------------------------------------------------ Security
    corr = load(os.path.join(args.input, "correlations_v2.csv"))
    unmatched = load(os.path.join(args.input, "unmatched_events_v2.csv"))

    for col in ("name_match", "time_match", "path_match"):
        corr[col] = to_bool(corr[col])
    corr["conditions_met"] = corr[["name_match", "time_match", "path_match"]].sum(axis=1)

    # one Prefetch observation = a Prefetch file at a given time
    corr["prefetch_obs"] = corr["prefetch_file"].astype(str) + " @ " + corr["prefetch_time_utc"].astype(str)
    pairs = eligible_pairs(args.input)
    if pairs is None:
        print("WARNING: raw inputs not found; competition is counted from B0 output only,")
        print("         so competing Prefetch observations may be hidden.")
        pairs = corr[["prefetch_obs", "security_record_id"]]
    corr["n_competing_security"] = corr["prefetch_obs"].map(
        pairs.groupby("prefetch_obs")["security_record_id"].nunique()).fillna(1).astype(int)
    corr["n_competing_prefetch"] = corr["security_record_id"].map(
        pairs.groupby("security_record_id")["prefetch_obs"].nunique()).fillna(1).astype(int)

    labels = corr.apply(
        lambda r: label_candidate(r["conditions_met"], r["n_competing_security"], r["n_competing_prefetch"]),
        axis=1, result_type="expand")
    labels.columns = ["support_label", "ambiguous", "assessment_reason"]
    result = pd.concat([corr, labels], axis=1)

    keep = ["program", "prefetch_obs", "security_record_id", "security_time_utc",
            "time_difference_seconds", "conditions_met", "n_competing_security",
            "n_competing_prefetch", "support_label", "ambiguous", "assessment_reason"]
    result[keep].to_csv(os.path.join(args.out, "assessment_security.csv"), index=False)

    # one row per Prefetch observation
    summary = (result.groupby("prefetch_obs")
               .agg(program=("program", "first"),
                    n_candidates=("security_record_id", "nunique"),
                    security_record_ids=("security_record_id", lambda s: ",".join(map(str, sorted(set(s))))),
                    min_diff_s=("time_difference_seconds", "min"),
                    max_diff_s=("time_difference_seconds", "max"),
                    support_label=("support_label", "first"),
                    ambiguous=("ambiguous", "any"))
               .reset_index())
    summary.to_csv(os.path.join(args.out, "assessment_security_summary.csv"), index=False)

    # events with no candidate: reported separately, NOT labelled as a support level
    unmatched = unmatched.assign(support_label="No candidate (not assessed)")
    unmatched.to_csv(os.path.join(args.out, "assessment_security_unmatched.csv"), index=False)

    # -------------------------------------------------------------------- Recent
    rec = load(os.path.join(args.input, "recent_assessment.csv"))
    def recent_label(c):
        if str(c).strip() == "Compatibility Candidate":
            return "Low (compatibility only)"
        if str(c).strip() == "Insufficient Evidence":
            return "Insufficient Evidence"
        return "Unclassified"
    rec["support_label"] = rec["classification"].map(recent_label)
    rec.to_csv(os.path.join(args.out, "assessment_recent.csv"), index=False)

    # -------------------------------------------------------------------- Report
    print("=" * 46)
    print(" Phase I assessment (PROPOSED labels, unvalidated)")
    print("=" * 46)
    print("Prefetch <-> Security 4688")
    print("  Candidate links:", len(result))
    print("  Prefetch observations with candidates:", len(summary))
    print("  Labels per link:", result["support_label"].value_counts().to_dict())
    print("  Ambiguous links:", int(result["ambiguous"].sum()))
    print("  Security events with no candidate:", len(unmatched))
    print("Prefetch <-> Recent Documents")
    print("  Records:", len(rec))
    print("  Labels:", rec["support_label"].value_counts().to_dict())
    print()
    print("Saved to:", os.path.abspath(args.out))
    for f in ("assessment_security.csv", "assessment_security_summary.csv",
              "assessment_security_unmatched.csv", "assessment_recent.csv"):
        print("  -", f)


if __name__ == "__main__":
    main()

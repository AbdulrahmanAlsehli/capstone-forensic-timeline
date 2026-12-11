#!/usr/bin/env python3
"""Plaso baseline: what the existing tool gives for the linking question.

Input: json_line output of `psort --analysis sessionize` run on ONE storage file that holds both the
Prefetch and the Security (4688) events of a session (log2timeline --parsers prefetch,winevtx).
Plaso itself asserts no link between artifacts. The most generous reading of its output is used here:
a Prefetch run and a Security 4688 event are 'linked' when Plaso put them in the same session
(sessionize label, 5-minute default gap) and an analyst reading the two rows sees the same program name.
Output: plaso_links.csv (prefetch_file, prefetch_time_utc, security_record_id, session_label).
"""
import argparse, json, os, re
import pandas as pd

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--jsonl", required=True); ap.add_argument("--out", required=True)
    a = ap.parse_args()
    pf, sec, seen = [], [], set()
    for line in open(a.jsonl, encoding="utf-8"):
        e = json.loads(line)
        labels = (e.get("tag") or {}).get("labels") or []
        sess = next((x for x in labels if x.startswith("session_")), "")
        ts = pd.to_datetime(e["timestamp"], unit="us", utc=True)
        if e.get("data_type") == "windows:prefetch:execution":
            fn = os.path.basename(e["pathspec"]["location"] if "pathspec" in e else e["display_name"])
            k = ("pf", fn, ts)
            if k in seen: continue
            seen.add(k)
            pf.append(dict(prefetch_file=fn, prefetch_time_utc=ts.strftime("%Y-%m-%dT%H:%M:%S+00:00"),
                           program=str(e.get("executable", "")).upper(), session=sess))
        elif e.get("event_identifier") == 4688:
            xml = e.get("xml_string", "")
            rid = re.search(r"<EventRecordID>(\d+)</EventRecordID>", xml)
            npn = re.search(r'Name="NewProcessName">([^<]+)<', xml)
            if not rid or not npn: continue
            k = ("sec", rid.group(1))
            if k in seen: continue
            seen.add(k)
            prog = npn.group(1).replace("\\", "/").rsplit("/", 1)[-1].upper()
            sec.append(dict(record=rid.group(1), program=prog, session=sess))
    rows = []
    for p in pf:
        for s in sec:
            if p["session"] and p["session"] == s["session"] and p["program"] == s["program"]:
                rows.append(dict(prefetch_file=p["prefetch_file"], prefetch_time_utc=p["prefetch_time_utc"],
                                 security_record_id=s["record"], session_label=p["session"]))
    cols = ["prefetch_file", "prefetch_time_utc", "security_record_id", "session_label"]
    pd.DataFrame(rows, columns=cols).to_csv(os.path.join(a.out, "plaso_links.csv"), index=False)
    print(os.path.basename(a.out), "prefetch obs", len(pf), "4688 events", len(sec), "plaso-session pairs", len(rows))

if __name__ == "__main__":
    main()

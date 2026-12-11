#!/usr/bin/env python3
"""Convert Plaso json_line output into the two CSVs our pipeline reads.

  psort -o json_line -w prefetch.jsonl prefetch.plaso     (log2timeline --parsers prefetch)
  psort -o json_line -w evtx.jsonl     evtx.plaso         (log2timeline --parsers winevtx)
  python plaso_to_csv.py --jsonl prefetch.jsonl evtx.jsonl --out data/S001 --dataset S001

Writes  consolidated_timeline.csv  (Prefetch rows, one per run time)
        security_events.csv        (Security 4688 only, Message has "New Process Name:")
Verified on Plaso 2026 sample files: Prefetch (windows:prefetch:execution) and EVTX record
fields. The 4688 field names (NewProcessName) are read from xml_string and NOT yet verified
on a real Security.evtx -- check the printed counts on your first session.
"""
import argparse, csv, json, os, re, sys
from datetime import datetime, timezone

def iso(us):
    return datetime.fromtimestamp(us / 1e6, tz=timezone.utc)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--jsonl", nargs="+", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--dataset", default="pilot")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    pf_rows, sec_rows = [], []
    seen = set()   # Plaso may emit the same record several times (one per timestamp type)
    for path in a.jsonl:
        if not os.path.exists(path):
            print(f"note: {path} missing -> treated as empty"); continue
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                e = json.loads(line)
                dt = e.get("data_type", "")
                if dt == "windows:prefetch:execution":
                    ts = e.get("timestamp")
                    if not ts:
                        continue
                    hints = e.get("path_hints") or []
                    exe = (e.get("executable") or "").upper()
                    full = ""
                    for h in hints:
                        if h.upper().rstrip("\\").endswith("\\" + exe):
                            full = h
                            break
                    directory = full.rsplit("\\", 1)[0].replace("\\", "/") if full else ""
                    src = (e.get("pathspec") or {}).get("location") or e.get("display_name", "")
                    pf_rows.append({
                        "timestamp_utc": iso(ts).strftime("%Y-%m-%dT%H:%M:%S+00:00"),
                        "evidence_file": os.path.basename(str(src).replace("\\", "/")),
                        "program": exe, "program_path": directory,
                        "evidence_type": "Prefetch", "source_dataset": a.dataset,
                        "timestamp_fields": e.get("timestamp_desc", ""),
                        "reference_count": e.get("run_count", ""),
                        "sha256": e.get("sha256_hash", "")})
                elif dt == "windows:evtx:record" and e.get("event_identifier") == 4688:
                    xml = e.get("xml_string", "")
                    m = re.search(r'<Data Name="NewProcessName">([^<]*)</Data>', xml)
                    if not m:
                        continue
                    ts = e.get("timestamp")
                    mr = re.search(r"<EventRecordID>(\d+)</EventRecordID>", xml)
                    rec = mr.group(1) if mr else e.get("record_number")
                    k = (rec, ts)
                    if k in seen: continue
                    seen.add(k)
                    sec_rows.append({
                        "timestamp_utc": iso(ts).strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z",
                        "Id": 4688, "ProviderName": "Microsoft-Windows-Security-Auditing",
                        "RecordId": rec,
                        "Message": "New Process Name:\t" + m.group(1).strip(),
                        "sha256": e.get("sha256_hash", "")})
    pf_rows.sort(key=lambda r: r["timestamp_utc"])
    sec_rows.sort(key=lambda r: r["timestamp_utc"])
    def write(name, rows, cols):
        with open(os.path.join(a.out, name), "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=cols); w.writeheader(); w.writerows(rows)
    write("consolidated_timeline.csv", pf_rows,
          ["timestamp_utc","evidence_file","program","program_path","evidence_type","source_dataset","timestamp_fields","reference_count","sha256"])
    write("security_events.csv", sec_rows,
          ["timestamp_utc","Id","ProviderName","RecordId","Message","sha256"])
    print(f"Prefetch rows: {len(pf_rows)} | Security 4688 rows: {len(sec_rows)} -> {a.out}")
    if not sec_rows:
        print("WARNING: no 4688 events (is 'Audit Process Creation' enabled and the Security log exported?)")
    if not pf_rows:
        print("WARNING: no Prefetch events (is Prefetch enabled? check the .pf files were copied)")

if __name__ == "__main__":
    main()

#!/usr/bin/env bash
# usage: ./run_all.sh <workdir>   (workdir has raw/<SID>/{prefetch.jsonl,evtx.jsonl} and ground_truth.csv)
set -e
W="$1"; HERE="$(cd "$(dirname "$0")" && pwd)"
for d in "$W"/raw/*/; do
  S=$(basename "$d"); O="$W/sessions/$S"; mkdir -p "$O"
  python3 -I "$HERE/plaso_to_csv.py" --jsonl "$d/prefetch.jsonl" "$d/evtx.jsonl" --out "$O" --dataset "$S"
  cp "$HERE/correlate_security.py" "$O/"            # B0, unchanged
  (cd "$O" && python3 correlate_security.py >/dev/null)
  (cd "$HERE" && python3 poc_pipeline.py --input "$O" --out "$O" >/dev/null)
done
(cd "$HERE" && python3 score_pilot.py --gt "$W/ground_truth.csv" --sessions "$W/sessions" --out "$W/pilot_results.csv")

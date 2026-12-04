
from pathlib import Path
import pandas as pd
import re

# ==================================================
# Automated Forensic Evidence Correlation Engine V2
# Prefetch vs Windows Security Event Logs (4688)
# ==================================================

project = Path(__file__).resolve().parent
TIME_WINDOW = 60

# 1. Load evidence
prefetch = pd.read_csv(project / "consolidated_timeline.csv")
security = pd.read_csv(project / "security_events.csv")

# Keep only process creation events
security = security[security["Id"] == 4688].copy()

# 2. Extract the NEW process path
# Avoid confusing the new process with its parent
security["process_path"] = (
    security["Message"]
    .fillna("")
    .str.extract(
        r"New Process Name:[ \t]*([^\r\n]+)",
        expand=False
    )
    .fillna("")
    .str.strip()
)

# 3. Normalize paths for comparison
def normalize_path(value):
    if pd.isna(value):
        return ""

    path = str(value).strip()
    path = path.replace("\\", "/")
    path = path.rstrip("/").upper()

    # Remove drive letter for comparison only
    # Example: C:/WINDOWS/SYSTEM32 -> /WINDOWS/SYSTEM32
    path = re.sub(r"^[A-Z]:", "", path)

    return path


def program_name(value):
    path = normalize_path(value)
    return path.rsplit("/", 1)[-1] if path else ""


def program_directory(value):
    path = normalize_path(value)
    return path.rsplit("/", 1)[0] if "/" in path else ""


# 4. Prepare matching fields
prefetch["program_key"] = prefetch["program"].apply(program_name)

security["program_key"] = security["process_path"].apply(program_name)

# Prefetch contains a directory path
prefetch["directory_key"] = prefetch["program_path"].apply(normalize_path)

# Security contains the full executable path
security["directory_key"] = security["process_path"].apply(program_directory)

# 5. Normalize timestamps to UTC
prefetch["time"] = pd.to_datetime(
    prefetch["timestamp_utc"],
    utc=True,
    errors="coerce"
).astype("datetime64[ns, UTC]")

security["time"] = pd.to_datetime(
    security["timestamp_utc"],
    utc=True,
    errors="coerce"
).astype("datetime64[ns, UTC]")

prefetch = prefetch.dropna(subset=["time"])
security = security.dropna(subset=["time"])

# 6. Correlate evidence
candidates = []
unmatched = []

for _, sec in security.iterrows():

    key = sec["program_key"]

    # Rule 1: Program name must exist
    if not key:
        unmatched.append({
            "security_record_id": sec["RecordId"],
            "program": "",
            "reason": "Missing process name"
        })
        continue

    matching = prefetch[
        prefetch["program_key"] == key
    ].copy()

    if matching.empty:
        unmatched.append({
            "security_record_id": sec["RecordId"],
            "program": key,
            "reason": "No matching Prefetch program name"
        })
        continue

    # Rule 2: Timestamp difference <= 60 seconds
    matching["difference_seconds"] = (
        matching["time"] - sec["time"]
    ).dt.total_seconds().abs()

    matching = matching[
        matching["difference_seconds"] <= TIME_WINDOW
    ].copy()

    if matching.empty:
        unmatched.append({
            "security_record_id": sec["RecordId"],
            "program": key,
            "reason": "No Prefetch timestamp within 60 seconds"
        })
        continue

    # Rule 3: Program directory must match
    matching = matching[
        (matching["directory_key"] != "") &
        (matching["directory_key"] == sec["directory_key"]) &
        (sec["directory_key"] != "")
    ].sort_values("difference_seconds")

    if matching.empty:
        unmatched.append({
            "security_record_id": sec["RecordId"],
            "program": key,
            "reason": "Directory mismatch or unavailable path"
        })
        continue

    # Select nearest matching Prefetch observation
    pf = matching.iloc[0]

    candidates.append({
        "program": key,
        "prefetch_time_utc": pf["time"].isoformat(),
        "security_time_utc": sec["time"].isoformat(),
        "prefetch_file": pf["evidence_file"],
        "prefetch_timestamp_fields": pf["timestamp_fields"],
        "prefetch_directory": pf["program_path"],
        "security_process_path": sec["process_path"],
        "security_event_id": sec["Id"],
        "security_record_id": sec["RecordId"],
        "time_difference_seconds": round(
            float(pf["difference_seconds"]), 3
        ),
        "name_match": True,
        "time_match": True,
        "path_match": True,
        "confidence": "Unverified",
        "validation_status": "Candidate - further validation required"
    })

# 7. Save correlations
candidate_columns = [
    "program",
    "prefetch_time_utc",
    "security_time_utc",
    "prefetch_file",
    "prefetch_timestamp_fields",
    "prefetch_directory",
    "security_process_path",
    "security_event_id",
    "security_record_id",
    "time_difference_seconds",
    "name_match",
    "time_match",
    "path_match",
    "confidence",
    "validation_status"
]

results = pd.DataFrame(candidates, columns=candidate_columns)

results.to_csv(
    project / "correlations_v2.csv",
    index=False
)

# 8. Save unmatched events
unmatched_results = pd.DataFrame(
    unmatched,
    columns=[
        "security_record_id",
        "program",
        "reason"
    ]
)

unmatched_results.to_csv(
    project / "unmatched_events_v2.csv",
    index=False
)

# 9. Display results
print("======================================")
print(" Automated Correlation Engine V2")
print("======================================")
print("Prefetch observations:", len(prefetch))
print("Security 4688 events:", len(security))
print("Candidate correlations:", len(results))
print("Security events without a candidate:", len(unmatched_results))
print()
print("Saved: correlations_v2.csv")
print("Saved: unmatched_events_v2.csv")

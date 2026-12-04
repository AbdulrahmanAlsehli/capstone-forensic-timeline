
from pathlib import Path
import pandas as pd
import ntpath

# ==========================================
# Recent Documents Correlation Engine
# Recent Documents vs Prefetch
# ==========================================

project = Path(__file__).resolve().parent

# Load evidence
recent = pd.read_csv(project / "untimed_evidence.csv")
prefetch = pd.read_csv(project / "consolidated_timeline.csv")

# File types and compatible applications
# Compatibility does NOT prove a file was opened.
extension_apps = {
    ".pdf": ["MICROSOFTEDGE.EXE"],
    ".rtf": ["WORDPAD.EXE"],
    ".txt": ["NOTEPAD.EXE", "WORDPAD.EXE"],
    ".png": ["MICROSOFT.PHOTOS.EXE"],
    ".jpg": ["MICROSOFT.PHOTOS.EXE"],
    ".msc": ["MMC.EXE"]
}

available_programs = set(
    prefetch["program"]
    .dropna()
    .astype(str)
    .str.upper()
    .str.strip()
)

def normalize_target(value):
    if pd.isna(value):
        return ""
    return str(value).strip().replace("/", "\\").lower()

results = []

for index, row in recent.iterrows():

    original_path = row.get("document_path", "")
    target_path = normalize_target(original_path)

    target_name = ntpath.basename(target_path)
    extension = Path(target_name).suffix.lower()

    possible_apps = extension_apps.get(extension, [])

    found_apps = [
        app for app in possible_apps
        if app in available_programs
    ]

    if not target_path or target_path == "no preferred path found":
        status = "Insufficient Evidence"
        reason = "Missing or invalid target path"

    elif found_apps:
        status = "Compatibility Candidate"
        reason = (
            "Compatible application observed in Prefetch; "
            "actual file opening not established"
        )

    elif extension and extension not in extension_apps:
        status = "Insufficient Evidence"
        reason = "No configured rule for this file extension"

    else:
        status = "Insufficient Evidence"
        reason = "No supported application match or file extension"

    results.append({
        "recent_record": index + 1,
        "document": row.get("document", ""),
        "document_path": original_path,
        "extension": extension,
        "compatible_prefetch_programs": "; ".join(found_apps),
        "classification": status,
        "reason": reason,
        "timestamp_available": pd.notna(
            row.get("timestamp_utc")
        ),
        "source_dataset": row.get("source_dataset", ""),
        "confidence": "Unverified"
    })

# Create assessment
assessment = pd.DataFrame(results)

# Identify repeated document targets
assessment["normalized_target"] = (
    assessment["document_path"]
    .fillna("")
    .astype(str)
    .apply(normalize_target)
)

assessment["same_target_record_count"] = (
    assessment.groupby("normalized_target")["recent_record"]
    .transform("count")
)

# Save all records
assessment.to_csv(
    project / "recent_assessment.csv",
    index=False
)

# Save compatibility candidates
candidates = assessment[
    assessment["classification"] == "Compatibility Candidate"
]

candidates.to_csv(
    project / "recent_compatibility_candidates.csv",
    index=False
)

# Save insufficient evidence records
insufficient = assessment[
    assessment["classification"] == "Insufficient Evidence"
]

insufficient.to_csv(
    project / "recent_insufficient_evidence.csv",
    index=False
)

print("====================================")
print(" Recent Documents Correlation Engine")
print("====================================")
print("Total Recent Records:", len(assessment))
print("Compatibility Candidates:", len(candidates))
print("Insufficient Evidence:", len(insufficient))
print("Unique Target Paths:", assessment["normalized_target"].nunique())
print("Available Prefetch Programs:", len(available_programs))
print()
print("Saved: recent_assessment.csv")
print("Saved: recent_compatibility_candidates.csv")
print("Saved: recent_insufficient_evidence.csv")

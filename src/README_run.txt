# Forensic Evidence Correlation Engine
## Testing Instructions — Version 2

### 1. Project Overview

This project analyzes three Windows forensic artifact types:

- Windows Prefetch
- Windows Security Event Logs (Event ID 4688)
- Recent Documents (LNK)

The package contains two automated Python scripts for processing previously extracted CSV evidence.

### 2. Requirements

- Windows 10 or Windows 11
- Python 3.10 or newer
- Pandas library

Install Pandas using:

`python -m pip install pandas`

### 3. Included Input Files

- `consolidated_timeline.csv` — processed Prefetch observations
- `security_events.csv` — extracted Windows Security events
- `untimed_evidence.csv` — extracted Recent Documents records

### 4. Running the System

Open PowerShell inside the extracted project folder.

Run the Prefetch and Security correlation engine:

`python .\correlate_security.py`

Run the Recent Documents compatibility engine:

`python .\correlate_recent.py`

### 5. Expected Results

**Prefetch and Security Logs**

- Prefetch observations: 698
- Security 4688 events: 111
- Candidate correlations: 6
- Security events without a candidate: 105

**Recent Documents**

- Total records: 50
- Compatibility candidates: 23
- Insufficient evidence: 27
- Unique target paths: 41

### 6. Generated Output Files

Security correlation results:

- `correlations_v2.csv`
- `unmatched_events_v2.csv`

Recent Documents results:

- `recent_assessment.csv`
- `recent_compatibility_candidates.csv`
- `recent_insufficient_evidence.csv`

### 7. Correlation Rules

The Prefetch and Security correlation engine checks:

1. Matching executable names.
2. Timestamp differences of 60 seconds or less.
3. Compatible executable directories.

The Recent Documents engine identifies possible application compatibility based on file extensions and applications observed in Prefetch.

### 8. Important Limitations

- All identified correlations remain unverified forensic candidates.
- File-extension compatibility does not prove that an application opened a document.
- Some evidence records are duplicated.
- Missing Recent Documents timestamps prevent temporal correlation.
- The package accepts processed CSV files with the expected structure; it does not directly parse E01 disk images or arbitrary new artifacts.

### 9. Tester Feedback

Please report:

- Whether both scripts execute successfully.
- Whether the expected record counts are reproduced.
- Any errors or unexpected behavior.
- Any inconsistencies found in the generated CSV results.

Do not modify the original evidence files. Perform additional tests on copies only.

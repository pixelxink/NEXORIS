import json
from collections import Counter
from pathlib import Path

from .detection_intelligence import (
    load_reports,
    get_type,
    classify,
    get_ratio,
    get_findings,
    get_subject,
    get_timestamp,
    is_local_analysis,
    get_local_risk,
    get_source,
    get_explanation
)

ROOT = Path(__file__).resolve().parent.parent
QUARANTINE_RECORDS = ROOT / "quarantine" / "records"


def load_quarantine_records():
    records = []

    if not QUARANTINE_RECORDS.exists():
        return records

    for path in QUARANTINE_RECORDS.glob("*.json"):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                records.append(data)
        except (OSError, ValueError):
            continue

    return sorted(
        records,
        key=lambda item: item.get("quarantined_at", ""),
        reverse=True
    )


def show_quarantine(records):
    quarantined = [
        item for item in records
        if item.get("status") == "QUARANTINED"
    ]

    restored = [
        item for item in records
        if item.get("status") == "RESTORED"
    ]

    print("\n--- QUARANTINE INTELLIGENCE ---")
    print("Total Quarantine Records :", len(records))
    print("Currently Quarantined    :", len(quarantined))
    print("Successfully Restored    :", len(restored))

    print("\n--- LATEST QUARANTINE EVENT ---")

    if records:
        latest = records[0]
        print("File   :", latest.get("file_name", "Unknown"))
        print("Status :", latest.get("status", "UNKNOWN"))
        print(
            "Time   :",
            latest.get("restored_at")
            if latest.get("status") == "RESTORED"
            else latest.get("quarantined_at", "Unknown")
        )
    else:
        print("No quarantine events recorded.")

    print("\n--- RECENT QUARANTINE ACTIVITY ---")

    if not records:
        print("No quarantine activity recorded.")
        return

    for item in records[:5]:
        print("\nFile   :", item.get("file_name", "Unknown"))
        print("Status :", item.get("status", "UNKNOWN"))
        print(
            "Date   :",
            item.get("restored_at")
            if item.get("status") == "RESTORED"
            else item.get("quarantined_at", "Unknown")
        )


def security_status(vt_results, local_results, quarantined_count):
    print("\n--- OVERALL SECURITY STATUS ---")

    if sum(vt_results.values()) == 0 and sum(local_results.values()) == 0:
        status = "NO SCAN DATA AVAILABLE"
    elif vt_results["MALICIOUS"] > 0:
        status = "MALICIOUS DETECTIONS REPORTED"
    elif vt_results["SUSPICIOUS"] > 0:
        status = "SUSPICIOUS ACTIVITY REPORTED"
    elif vt_results["SCAN ERROR"] > 0:
        status = "SOME SCANS FAILED"
    elif vt_results["UNKNOWN"] > 0:
        status = "INCOMPLETE REPUTATION DATA"
    else:
        status = "NO MALICIOUS DETECTIONS REPORTED"

    print("Reputation Status :", status)
    print("Quarantined Files :", quarantined_count)
    print("Local HIGH Risk   :", local_results["HIGH"])
    print("Important         : This is not a device safety guarantee.")


def show_verdict_details(data):
    try:
        print("  Source      :", get_source(data))
    except Exception:
        print("  Source      : UNKNOWN SOURCE")

    try:
        print("  Explanation:", get_explanation(data))
    except Exception:
        print("  Explanation: No explanation available.")

    findings = get_findings(data)

    if findings:
        print("  Findings:")
        for finding in findings[:3]:
            print("    -", finding)


def main():
    records = load_reports()

    scans = [
        (path, data)
        for path, data in records
        if get_type(path, data) != "OTHER"
    ]

    local_scans = [
        (path, data)
        for path, data in scans
        if is_local_analysis(data)
    ]

    reputation_scans = [
        (path, data)
        for path, data in scans
        if not is_local_analysis(data)
    ]

    reputation_results = Counter()
    reputation_types = Counter()

    for path, data in reputation_scans:
        reputation_results[classify(data)] += 1
        reputation_types[get_type(path, data)] += 1

    local_results = Counter()

    for path, data in local_scans:
        local_results[get_local_risk(data)] += 1

    quarantine_records = load_quarantine_records()

    quarantined_count = sum(
        item.get("status") == "QUARANTINED"
        for item in quarantine_records
    )

    restored_count = sum(
        item.get("status") == "RESTORED"
        for item in quarantine_records
    )

    print("\n" + "=" * 56)
    print("             NEXORIS SECURITY DASHBOARD")
    print("                       NEXORIS V1.0")
    print("=" * 56)

    security_status(
        reputation_results,
        local_results,
        quarantined_count
    )

    print("\n--- SECURITY OVERVIEW ---")
    print("Total Malware Reports     :", len(scans))
    print("Reputation Reports        :", len(reputation_scans))
    print("Local Analysis Reports    :", len(local_scans))
    print("Files in Quarantine       :", quarantined_count)
    print("Files Restored            :", restored_count)

    print("\n--- REPUTATION INTELLIGENCE ---")
    print("Malicious                 :", reputation_results["MALICIOUS"])
    print("Suspicious                :", reputation_results["SUSPICIOUS"])
    print("Heuristic Warnings        :", reputation_results["HEURISTIC WARNING"])
    print("No Detections             :", reputation_results["NO DETECTIONS"])
    print("Unknown                   :", reputation_results["UNKNOWN"])
    print("Scan Errors               :", reputation_results["SCAN ERROR"])

    print("\n--- REPUTATION SCAN BREAKDOWN ---")
    print("File Scans                :", reputation_types["FILE"])
    print("URL Scans                 :", reputation_types["URL"])
    print("APK Inspections           :", reputation_types["APK"])

    print("\n--- LOCAL FILE INTELLIGENCE ---")
    print("Total Local Reports       :", len(local_scans))
    print("LOW Risk                  :", local_results["LOW"])
    print("MEDIUM Risk               :", local_results["MEDIUM"])
    print("HIGH Risk                 :", local_results["HIGH"])
    print("Unknown Risk              :", local_results["UNKNOWN"])

    show_quarantine(quarantine_records)

    print("\n--- RECENT LOCAL ANALYSIS ---")

    if not local_scans:
        print("No local analysis reports available.")

    for path, data in local_scans[:5]:
        print("\n" + path.name)
        print("  File   :", get_subject(data, path))
        print("  Risk   :", get_local_risk(data))
        print("  Source : LOCAL ANALYSIS")
        print("  Time   :", get_timestamp(data))

        findings = get_findings(data)
        for finding in findings[:3]:
            print("  Finding:", finding)

    print("\n--- LATEST SCAN ---")

    if scans:
        latest_path, latest_data = scans[0]

        print("Item   :", get_subject(latest_data, latest_path))
        print("Type   :", get_type(latest_path, latest_data))
        print("Result :", classify(latest_data))
        print("Time   :", get_timestamp(latest_data))

        show_verdict_details(latest_data)

        if not is_local_analysis(latest_data):
            ratio = get_ratio(latest_data)
            if ratio is not None:
                print("  VT Ratio    :", ratio)
    else:
        print("No scan activity recorded.")

    print("\n--- RECENT SCAN ACTIVITY ---")

    for path, data in scans[:5]:
        print("\n" + path.name)
        print("  Item   :", get_subject(data, path))
        print("  Type   :", get_type(path, data))
        print("  Result :", classify(data))
        print("  Source :", get_source(data))
        print("  Time   :", get_timestamp(data))

        if not is_local_analysis(data):
            ratio = get_ratio(data)
            if ratio is not None:
                print("  VT Ratio:", ratio)

    print("\n--- SECURITY INTERPRETATION ---")
    print("MALICIOUS       = VirusTotal reported malicious detections.")
    print("SUSPICIOUS      = VirusTotal reported suspicious detections.")
    print("NO DETECTIONS   = No detections reported by the provider.")
    print("UNKNOWN         = Reputation has not been established.")
    print("LOCAL LOW/MEDIUM/HIGH = Local heuristic assessment.")
    print("QUARANTINED     = Manually isolated file.")
    print("RESTORED        = File returned to its original path.")

    print("\nIMPORTANT LIMITATIONS")
    print("- Local analysis is not a full antivirus engine.")
    print("- No detections does not guarantee safety.")
    print("- Quarantine does not prove a file is malicious.")
    print("- NEXORIS is not real-time antivirus software.")

    print("=" * 56)
    input("\nPress Enter to return...")


if __name__ == "__main__":
    main()

import json
from datetime import datetime
from pathlib import Path

from .detection_intelligence import (
    load_reports,
    get_type,
    classify,
    get_ratio,
    get_findings,
    get_subject,
    get_timestamp
)

ROOT = Path(__file__).resolve().parent.parent
EXPORT_DIR = ROOT / "exports"


def build_record(path, data):
    vt = data.get("virustotal", {})
    result = data.get("result", {})

    message = ""
    if isinstance(vt, dict):
        message = vt.get("message", "")
    if not message and isinstance(result, dict):
        message = result.get("message", "")

    return {
        "report_file": path.name,
        "scan_type": get_type(path, data),
        "subject": get_subject(data, path),
        "classification": classify(data),
        "virustotal_ratio": get_ratio(data),
        "timestamp": get_timestamp(data),
        "findings": get_findings(data),
        "provider_message": str(message)[:500]
    }


def make_text(records):
    lines = [
        "=" * 58,
        "              NEXORIS SECURITY REPORT",
        "                 DETECT • ANALYSE • PROTECT",
        "=" * 58,
        "",
        "Generated: " + datetime.now().astimezone().isoformat(),
        "Reports included: " + str(len(records)),
        "",
        "IMPORTANT:",
        "This report summarises previously saved scan results.",
        "It is not a real-time antivirus assessment.",
        "No detections does not guarantee safety.",
        "",
        "=" * 58
    ]

    for index, record in enumerate(records, 1):
        lines.extend([
            "",
            f"SCAN {index}",
            "-" * 58,
            "Report       : " + record["report_file"],
            "Type         : " + record["scan_type"],
            "Subject      : " + str(record["subject"]),
            "Classification: " + record["classification"],
            "VT Ratio     : " + str(record["virustotal_ratio"] or "Not available"),
            "Timestamp    : " + str(record["timestamp"]),
            "",
            "Findings:"
        ])

        if record["findings"]:
            for finding in record["findings"]:
                lines.append(" - " + finding)
        else:
            lines.append(" - No saved findings.")

        if record["provider_message"]:
            lines.extend([
                "",
                "Provider message:",
                " " + record["provider_message"]
            ])

        lines.append("-" * 58)

    lines.extend([
        "",
        "NEXORIS INTELLIGENCE LABS",
        "Report generated locally.",
        "=" * 58
    ])

    return "\n".join(lines)


def save_export(records, file_format):
    EXPORT_DIR.mkdir(parents=True, exist_ok=True)

    stamp = datetime.now().astimezone().strftime("%Y%m%d_%H%M%S")
    path = EXPORT_DIR / f"nexoris_report_{stamp}.{file_format}"

    if file_format == "txt":
        path.write_text(make_text(records), encoding="utf-8")
    else:
        payload = {
            "project": "NEXORIS",
            "report_version": "1.0",
            "generated_at": datetime.now().astimezone().isoformat(),
            "report_count": len(records),
            "notice": (
                "Saved scan summaries only. "
                "No detections does not guarantee safety."
            ),
            "scans": records
        }

        path.write_text(
            json.dumps(payload, indent=4, ensure_ascii=False),
            encoding="utf-8"
        )

    return path


def main():
    print("\n" + "=" * 48)
    print("          NEXORIS REPORT EXPORTER")
    print("=" * 48)

    available = [
        (path, data)
        for path, data in load_reports()
        if get_type(path, data) != "OTHER"
    ]

    if not available:
        print("\nNo malware scan reports available.")
        input("\nPress Enter to return...")
        return

    print("\nAvailable scan reports:")

    for index, (path, data) in enumerate(available, 1):
        print(
            f"{index}. {path.name} "
            f"[{classify(data)}]"
        )

    print("\n0. Export all reports")
    choice = input("\nSelect report number (0 = all): ").strip()

    if not choice.isdigit():
        print("Invalid selection.")
        input("\nPress Enter to return...")
        return

    number = int(choice)

    if number == 0:
        selected = available
    elif 1 <= number <= len(available):
        selected = [available[number - 1]]
    else:
        print("Invalid report number.")
        input("\nPress Enter to return...")
        return

    records = [
        build_record(path, data)
        for path, data in selected
    ]

    print("\nExport format:")
    print("1. TXT")
    print("2. JSON")
    print("3. Both")

    fmt = input("\nChoose format: ").strip()

    formats = {
        "1": ["txt"],
        "2": ["json"],
        "3": ["txt", "json"]
    }

    if fmt not in formats:
        print("Invalid format.")
        input("\nPress Enter to return...")
        return

    try:
        for file_format in formats[fmt]:
            output = save_export(records, file_format)
            print("\nExport created:")
            print(output)

        print("\nBUILD 012 — EXPORT SUCCESSFUL")

    except OSError as error:
        print("\nExport failed:", error)

    input("\nPress Enter to return...")


if __name__ == "__main__":
    main()

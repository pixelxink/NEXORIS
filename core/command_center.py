import json
import importlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPORTS = ROOT / "reports"
KEY_FILE = Path.home() / ".config/nexoris/virustotal.key"

def line():
    print("=" * 44)

def header():
    print()
    line()
    print("          N E X O R I S")
    print("       MALWARE DEFENSE CENTER")
    print("       DETECT • ANALYSE • PROTECT")
    line()

def launch(module_name, label):
    print(f"\nOpening {label}...")
    try:
        module = importlib.import_module(module_name)
        module.main()
    except Exception as error:
        print(f"Module error: {error}")
        input("\nPress Enter to continue...")

def api_status():
    print("\n--- VIRUSTOTAL CONFIGURATION ---")

    if not KEY_FILE.is_file():
        print("API key: NOT CONFIGURED")
        print("Use option 6 to configure it.")
        return

    try:
        key = KEY_FILE.read_text(encoding="utf-8").strip()
        if key:
            print("API key: CONFIGURED")
            print("Storage: Local Termux configuration")
            print("Key display: Hidden")
            print("API validation: Not tested here")
        else:
            print("API key: EMPTY")
    except OSError:
        print("API key: Cannot read configuration")

def show_reports():
    print("\n--- NEXORIS SCAN HISTORY ---")

    if not REPORTS.exists():
        print("No reports directory found.")
        return

    files = sorted(
        REPORTS.glob("*.json"),
        key=lambda p: p.stat().st_mtime,
        reverse=True
    )

    if not files:
        print("No scan reports available.")
        return

    print(f"Reports found: {len(files)}")

    for index, path in enumerate(files[:20], 1):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            scanner = data.get("scanner", data.get("tool", "Unknown"))
            timestamp = data.get(
                "timestamp",
                data.get("created_at", "Unknown time")
            )
            result = (
                data.get("virustotal", {}).get("status")
                or data.get("result", {}).get("status")
                or data.get("risk")
                or "Report saved"
            )
            subject = (
                data.get("file_name")
                or data.get("url")
                or data.get("domain")
                or "Unknown item"
            )

            print(f"\n{index}. {path.name}")
            print("   Scanner:", scanner)
            print("   Item:", subject)
            print("   Result:", result)
            print("   Time:", timestamp)

        except (OSError, ValueError, TypeError):
            print(f"\n{index}. {path.name} — unreadable report")

    print("\nEnter a report number to view its details.")
    print("Enter B to return.")

    choice = input("Select: ").strip()

    if choice.lower() == "b" or not choice.isdigit():
        return

    number = int(choice)
    if number < 1 or number > min(len(files), 20):
        print("Invalid report number.")
        return

    try:
        data = json.loads(files[number - 1].read_text(encoding="utf-8"))
        print("\n--- REPORT DETAILS ---")
        print(json.dumps(data, indent=4))
    except (OSError, ValueError):
        print("Could not read this report.")

def configure_key():
    try:
        from . import file_scanner
        file_scanner.setup_key()
    except Exception as error:
        print("Configuration error:", error)

def about():
    print("""
NEXORIS INTELLIGENCE LABS
A Pixel Ink Studio project
Malware Defense Edition

Modules:
- Security Dashboard
- Local file hashing and reputation checks
- URL threat analysis
- Android APK static inspection
- JSON report history

UNKNOWN does not mean CLEAN.
No automatic deletion or installation.
No real-time antivirus protection.
""")

def main():
    while True:
        header()
        print("""
1. Security Dashboard
2. File Malware Scanner
3. URL Threat Checker
4. Android APK Inspector
5. Scan History & Reports
6. Configure VirusTotal API Key
7. VirusTotal Configuration Status
8. About NEXORIS
9. Export Security Reports
10. Local File Analyzer
11. Quarantine Manager
12. Compare Scan Reports

0. Exit
""")
        line()

        choice = input("NEXORIS >> ").strip()

        if choice == "1":
            launch("core.security_dashboard", "Security Dashboard")
        elif choice == "2":
            launch("core.file_scanner", "File Scanner")
        elif choice == "3":
            launch("core.url_scanner", "URL Threat Checker")
        elif choice == "4":
            launch("core.apk_inspector", "APK Inspector")
        elif choice == "5":
            launch("core.scan_history", "Scan History Intelligence")
        elif choice == "6":
            configure_key()
            input("\nPress Enter to continue...")
        elif choice == "7":
            api_status()
            input("\nPress Enter to continue...")
        elif choice == "8":
            about()
            input("\nPress Enter to continue...")
        elif choice == "9":
            launch("core.report_exporter", "Report Exporter")
        elif choice == "10":
            launch("core.local_file_analysis", "Local File Analyzer")
        elif choice == "11":
            launch("core.quarantine_manager", "Quarantine Manager")
        elif choice == "12":
            launch("core.scan_comparison", "Scan Comparison Intelligence")
        elif choice == "0":
            print("\nNEXORIS shutting down.")
            break
        else:
            print("Invalid selection.")

if __name__ == "__main__":
    main()

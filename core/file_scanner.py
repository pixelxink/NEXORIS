import os
import json
import hashlib
import mimetypes
import getpass
import urllib.request
import urllib.error
from pathlib import Path
from datetime import datetime

ROOT = Path(__file__).resolve().parent.parent
REPORTS = ROOT / "reports"
KEY_FILE = Path.home() / ".config/nexoris/virustotal.key"
VT_URL = "https://www.virustotal.com/api/v3/files/"

def timestamp():
    return datetime.now().astimezone().isoformat(timespec="seconds")

def setup_key():
    print("\nVirusTotal API key setup")
    print("Get your key from your VirusTotal account.")
    key = getpass.getpass("Paste API key (hidden): ").strip()

    if not key:
        print("No key entered.")
        return

    KEY_FILE.parent.mkdir(parents=True, exist_ok=True)
    KEY_FILE.write_text(key, encoding="utf-8")
    os.chmod(KEY_FILE, 0o600)
    print("API key saved locally with restricted permissions.")

def get_key():
    if not KEY_FILE.exists():
        return None
    try:
        return KEY_FILE.read_text(encoding="utf-8").strip()
    except OSError:
        return None

def calculate_hash(path):
    sha256 = hashlib.sha256()
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            sha256.update(chunk)
    return sha256.hexdigest()

def lookup_virustotal(sha256):
    key = get_key()
    if not key:
        return {
            "status": "UNKNOWN",
            "message": "VirusTotal API key not configured."
        }

    request = urllib.request.Request(
        VT_URL + sha256,
        headers={
            "x-apikey": key,
            "accept": "application/json"
        }
    )

    try:
        with urllib.request.urlopen(request, timeout=25) as response:
            data = json.loads(response.read().decode("utf-8"))

        attrs = data.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})

        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        harmless = int(stats.get("harmless", 0))
        undetected = int(stats.get("undetected", 0))

        if malicious > 0:
            status = "MALICIOUS"
        elif suspicious > 0:
            status = "SUSPICIOUS"
        elif stats:
            status = "NO DETECTIONS REPORTED"
        else:
            status = "UNKNOWN"

        return {
            "status": status,
            "message": "Existing VirusTotal file report retrieved.",
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "undetected": undetected,
            "total": sum(stats.values())
        }

    except urllib.error.HTTPError as error:
        if error.code == 404:
            return {
                "status": "UNKNOWN",
                "message": "No existing VirusTotal report found for this hash."
            }
        if error.code == 401:
            message = "API key rejected. Check your key."
        elif error.code == 429:
            message = "VirusTotal rate limit reached. Try later."
        elif error.code == 403:
            message = "VirusTotal access denied for this API request."
        else:
            message = f"VirusTotal HTTP error: {error.code}"

        return {"status": "UNKNOWN", "message": message}

    except urllib.error.URLError:
        return {
            "status": "UNKNOWN",
            "message": "Network connection or VirusTotal service unavailable."
        }
    except (ValueError, KeyError, TypeError):
        return {
            "status": "UNKNOWN",
            "message": "Could not interpret the VirusTotal response."
        }

def save_report(report):
    REPORTS.mkdir(parents=True, exist_ok=True)
    filename = "file_scan_" + datetime.now().strftime("%Y%m%d_%H%M%S") + ".json"
    destination = REPORTS / filename
    destination.write_text(json.dumps(report, indent=4), encoding="utf-8")
    return destination

def scan_file():
    raw_path = input("\nEnter file path: ").strip().strip('"').strip("'")
    path = Path(os.path.expandvars(raw_path)).expanduser()

    if not path.is_file():
        print("File not found or not a regular file.")
        return

    try:
        print("\nCalculating SHA-256...")
        sha256 = calculate_hash(path)
        mime, _ = mimetypes.guess_type(path.name)

        print("\n--- FILE INFORMATION ---")
        print("Name:", path.name)
        print("Size:", path.stat().st_size, "bytes")
        print("Type guess:", mime or "Unknown")
        print("SHA-256:", sha256)

        print("\nPRIVACY NOTICE:")
        print("VirusTotal reputation queries may disclose an indicator")
        print("to its service and community dataset.")
        print("Do not query hashes of confidential or private files.")

        consent = input("\nQuery this hash with VirusTotal? (y/N): ").lower()
        if consent != "y":
            result = {
                "status": "LOCAL HASH ONLY",
                "message": "VirusTotal lookup not requested."
            }
        else:
            print("\nChecking VirusTotal...")
            result = lookup_virustotal(sha256)

        report = {
            "scanner": "NEXORIS BUILD 005",
            "timestamp": timestamp(),
            "file_name": path.name,
            "file_size": path.stat().st_size,
            "mime_guess": mime or "Unknown",
            "sha256": sha256,
            "virustotal": result
        }

        print("\n--- SCAN RESULT ---")
        print("Status:", result["status"])
        print("Details:", result["message"])

        if "malicious" in result:
            print("Malicious:", result["malicious"])
            print("Suspicious:", result["suspicious"])
            print("Harmless:", result["harmless"])
            print("Undetected:", result["undetected"])

        print("\nNote: No detections does not prove a file is safe.")

        saved = save_report(report)
        print("\nReport saved:", saved)

    except (OSError, PermissionError) as error:
        print("File access error:", error)

def main():
    while True:
        print("""
====================================
       NEXORIS FILE DEFENSE
====================================
1. Scan a file
2. Configure VirusTotal API key
3. Return
====================================
""")
        choice = input("Select: ").strip()

        if choice == "1":
            scan_file()
        elif choice == "2":
            setup_key()
        elif choice == "3":
            break
        else:
            print("Invalid selection.")

if __name__ == "__main__":
    main()

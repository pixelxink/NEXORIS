import os
import json
import time
import base64
import urllib.parse
import urllib.request
import urllib.error
from pathlib import Path
from datetime import datetime

KEY_FILE = Path.home() / ".config/nexoris/virustotal.key"
REPORT_DIR = Path(__file__).resolve().parent.parent / "reports"
BASE = "https://www.virustotal.com/api/v3"

def get_key():
    try:
        return KEY_FILE.read_text().strip()
    except OSError:
        return None

def request_api(url, key, data=None):
    headers = {
        "x-apikey": key,
        "accept": "application/json"
    }

    if data is not None:
        headers["content-type"] = "application/x-www-form-urlencoded"

    req = urllib.request.Request(
        url,
        data=data,
        headers=headers,
        method="POST" if data is not None else "GET"
    )

    with urllib.request.urlopen(req, timeout=25) as response:
        return json.loads(response.read().decode())

def validate_url(value):
    try:
        parsed = urllib.parse.urlsplit(value)
        if parsed.scheme not in ("http", "https"):
            return False
        if not parsed.hostname:
            return False
        if parsed.username or parsed.password:
            return False
        if len(value) > 2048:
            return False
        return True
    except ValueError:
        return False

def save_report(report):
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    name = "url_scan_" + datetime.now().strftime("%Y%m%d_%H%M%S") + ".json"
    path = REPORT_DIR / name
    path.write_text(json.dumps(report, indent=4), encoding="utf-8")
    return path

def scan_url():
    key = get_key()
    if not key:
        print("VirusTotal API key missing. Configure it in File Defense.")
        return

    url = input("\nEnter URL to check: ").strip()

    if not validate_url(url):
        print("Invalid URL. Enter a complete HTTP or HTTPS URL.")
        return

    print("\nURL:", url)
    print("\nPRIVACY WARNING:")
    print("Submitting this URL sends it to VirusTotal.")
    print("It may be added to the shared community dataset.")
    print("Do not submit private, confidential, or personal URLs.")
    print("Never submit password-reset links or links containing tokens.")

    consent = input("\nSubmit URL to VirusTotal? (y/N): ").strip().lower()
    if consent != "y":
        print("Submission cancelled.")
        return

    report = {
        "scanner": "NEXORIS BUILD 006",
        "timestamp": datetime.now().astimezone().isoformat(),
        "url": url,
        "provider": "VirusTotal",
    }

    try:
        print("\nSubmitting URL for analysis...")
        body = urllib.parse.urlencode({"url": url}).encode()
        result = request_api(BASE + "/urls", key, body)

        analysis_id = result.get("data", {}).get("id")
        if not analysis_id:
            print("No analysis ID returned.")
            return

        print("Analysis submitted. Waiting for results...")

        analysis = None
        for attempt in range(8):
            time.sleep(3)
            analysis = request_api(
                BASE + "/analyses/" + urllib.parse.quote(analysis_id, safe=""),
                key
            )
            attrs = analysis.get("data", {}).get("attributes", {})
            if attrs.get("status") == "completed":
                break

        attrs = analysis.get("data", {}).get("attributes", {})
        stats = attrs.get("stats", {})

        if attrs.get("status") != "completed":
            status = "PENDING"
            message = "Analysis has not completed yet. Check VirusTotal later."
        else:
            malicious = int(stats.get("malicious", 0))
            suspicious = int(stats.get("suspicious", 0))

            if malicious > 0:
                status = "MALICIOUS"
            elif suspicious > 0:
                status = "SUSPICIOUS"
            elif stats:
                status = "NO DETECTIONS REPORTED"
            else:
                status = "UNKNOWN"

            message = "VirusTotal URL analysis completed."

        report["result"] = {
            "status": status,
            "message": message,
            "stats": stats,
            "analysis_id": analysis_id
        }

        print("\n========== URL RESULT ==========")
        print("Status:", status)
        print("Details:", message)
        if stats:
            for name, count in stats.items():
                print(name.capitalize() + ":", count)

        print("\nNo detections does not guarantee a safe website.")
        print("NEXORIS did not open the submitted URL.")

        saved = save_report(report)
        print("\nReport saved:", saved)

    except urllib.error.HTTPError as error:
        if error.code == 401:
            message = "API key rejected."
        elif error.code == 403:
            message = "API access denied."
        elif error.code == 429:
            message = "VirusTotal rate limit reached."
        else:
            message = "VirusTotal HTTP error: " + str(error.code)
        print(message)

    except (urllib.error.URLError, TimeoutError):
        print("Network connection or VirusTotal service unavailable.")

    except (ValueError, KeyError, TypeError):
        print("Could not interpret the VirusTotal response.")

def main():
    while True:
        print("""
====================================
       NEXORIS URL DEFENSE
====================================
1. Check URL with VirusTotal
2. Return
====================================
""")
        choice = input("Select: ").strip()

        if choice == "1":
            scan_url()
        elif choice == "2":
            break
        else:
            print("Invalid selection.")

if __name__ == "__main__":
    main()

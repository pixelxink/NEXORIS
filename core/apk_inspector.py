import os
import re
import json
import hashlib
import zipfile
import subprocess
import urllib.request
import urllib.error

from pathlib import Path
from datetime import datetime

KEY_FILE = Path.home() / ".config/nexoris/virustotal.key"
REPORT_DIR = Path(__file__).resolve().parent.parent / "reports"
VT_URL = "https://www.virustotal.com/api/v3/files/"

MAX_APK_SIZE = 250 * 1024 * 1024
MAX_UNCOMPRESSED_SIZE = 1024 * 1024 * 1024

def get_key():
    try:
        return KEY_FILE.read_text(encoding="utf-8").strip()
    except OSError:
        return None

def calculate_hash(path):
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()

def inspect_apk_structure(path):
    result = {
        "valid_zip": False,
        "manifest_present": False,
        "dex_files": [],
        "certificate_files": [],
        "native_libraries": [],
        "entry_count": 0,
        "structure_notes": []
    }

    try:
        with zipfile.ZipFile(path, "r") as apk:
            entries = apk.infolist()
            result["entry_count"] = len(entries)

            total_size = sum(item.file_size for item in entries)
            if total_size > MAX_UNCOMPRESSED_SIZE:
                result["structure_notes"].append(
                    "Uncompressed archive size exceeds inspection limit."
                )
                return result

            names = [item.filename for item in entries]

            result["valid_zip"] = True
            result["manifest_present"] = (
                "AndroidManifest.xml" in names
            )

            result["dex_files"] = [
                name for name in names
                if re.fullmatch(r"classes(?:\d+)?\.dex", name)
            ]

            result["certificate_files"] = [
                name for name in names
                if name.startswith("META-INF/")
                and name.upper().endswith(
                    (".RSA", ".DSA", ".EC")
                )
            ]

            result["native_libraries"] = [
                name for name in names
                if name.startswith("lib/")
                and name.endswith(".so")
            ]

            if not result["manifest_present"]:
                result["structure_notes"].append(
                    "AndroidManifest.xml not found."
                )

            if not result["dex_files"]:
                result["structure_notes"].append(
                    "No standard DEX file found."
                )

    except (zipfile.BadZipFile, OSError, RuntimeError):
        result["structure_notes"].append(
            "Could not read APK as a valid ZIP archive."
        )

    return result

def inspect_android_metadata(path):
    result = {
        "aapt_available": False,
        "package_name": None,
        "app_label": None,
        "version_name": None,
        "version_code": None,
        "permissions": [],
        "note": "Install aapt separately if deeper metadata is needed."
    }

    import shutil
    aapt = shutil.which("aapt")

    if not aapt:
        return result

    result["aapt_available"] = True

    try:
        badging = subprocess.run(
            [aapt, "dump", "badging", str(path)],
            capture_output=True,
            text=True,
            timeout=15
        ).stdout

        patterns = {
            "package_name": r"^package: name='([^']+)'",
            "app_label": r"^application-label:'([^']*)'",
            "version_name": r"versionName='([^']*)'",
            "version_code": r"versionCode='([^']*)'"
        }

        for field, pattern in patterns.items():
            match = re.search(pattern, badging, re.MULTILINE)
            if match:
                result[field] = match.group(1)

        permissions = subprocess.run(
            [aapt, "dump", "permissions", str(path)],
            capture_output=True,
            text=True,
            timeout=15
        ).stdout

        result["permissions"] = sorted(set(
            re.findall(
                r"uses-permission:\s*name='([^']+)'",
                permissions
            )
        ))

        result["note"] = "Metadata read using aapt."

    except (OSError, subprocess.TimeoutExpired):
        result["note"] = "aapt could not inspect this APK."

    return result

def virus_total_lookup(sha256):
    key = get_key()

    if not key:
        return {
            "status": "UNKNOWN",
            "message": "VirusTotal API key is not configured."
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
            data = json.loads(response.read().decode())

        attrs = data.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})

        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))

        if malicious:
            status = "MALICIOUS"
        elif suspicious:
            status = "SUSPICIOUS"
        elif stats:
            status = "NO DETECTIONS REPORTED"
        else:
            status = "UNKNOWN"

        return {
            "status": status,
            "message": "Existing VirusTotal report retrieved.",
            "stats": stats,
            "file_type": attrs.get("type_description"),
            "meaningful_name": attrs.get("meaningful_name")
        }

    except urllib.error.HTTPError as error:
        if error.code == 404:
            message = "No existing VirusTotal report for this hash."
        elif error.code == 401:
            message = "API key rejected."
        elif error.code == 429:
            message = "VirusTotal rate limit reached."
        elif error.code == 403:
            message = "VirusTotal access denied."
        else:
            message = "VirusTotal HTTP error: " + str(error.code)

        return {"status": "UNKNOWN", "message": message}

    except (urllib.error.URLError, TimeoutError):
        return {
            "status": "UNKNOWN",
            "message": "Network or VirusTotal unavailable."
        }

    except (ValueError, KeyError, TypeError):
        return {
            "status": "UNKNOWN",
            "message": "Could not interpret VirusTotal response."
        }

def save_report(report):
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    filename = (
        "apk_scan_" +
        datetime.now().strftime("%Y%m%d_%H%M%S") +
        ".json"
    )

    destination = REPORT_DIR / filename
    destination.write_text(
        json.dumps(report, indent=4),
        encoding="utf-8"
    )

    return destination

def scan_apk():
    raw_path = input("\nEnter APK file path: ").strip()
    path = Path(os.path.expandvars(raw_path)).expanduser()

    if not path.is_file():
        print("APK file not found.")
        return

    if path.suffix.lower() != ".apk":
        print("Please select an APK file.")
        return

    size = path.stat().st_size

    if size == 0 or size > MAX_APK_SIZE:
        print("File is empty or exceeds the 250 MB inspection limit.")
        return

    print("\nInspecting APK metadata...")

    sha256 = calculate_hash(path)
    structure = inspect_apk_structure(path)

    if not structure["valid_zip"]:
        print("This file is not a readable APK archive.")
        return

    print("\n--- APK INFORMATION ---")
    print("Name:", path.name)
    print("Size:", size, "bytes")
    print("SHA-256:", sha256)
    print("Manifest:", structure["manifest_present"])
    print("DEX files:", len(structure["dex_files"]))
    print("Certificate files:", len(structure["certificate_files"]))
    print("Native libraries:", len(structure["native_libraries"]))

    metadata = inspect_android_metadata(path)

    print("\n--- ANDROID METADATA ---")
    print("Package:", metadata["package_name"] or "Unavailable")
    print("App label:", metadata["app_label"] or "Unavailable")
    print("Version:", metadata["version_name"] or "Unavailable")

    if metadata["permissions"]:
        print("\nDeclared permissions:")
        for permission in metadata["permissions"]:
            print("-", permission)
    else:
        print("\nPermissions unavailable.")

    print("\nPRIVACY NOTICE:")
    print("VirusTotal hash lookup sends the file hash, not the APK.")
    print("The hash query may be added to its shared dataset.")
    print("Do not query confidential or private application files.")

    consent = input(
        "\nCheck this hash with VirusTotal? (y/N): "
    ).strip().lower()

    if consent == "y":
        print("\nChecking VirusTotal...")
        reputation = virus_total_lookup(sha256)
    else:
        reputation = {
            "status": "LOCAL INSPECTION ONLY",
            "message": "VirusTotal lookup not requested."
        }

    report = {
        "scanner": "NEXORIS BUILD 007",
        "timestamp": datetime.now().astimezone().isoformat(),
        "file_name": path.name,
        "file_size": size,
        "sha256": sha256,
        "apk_structure": structure,
        "android_metadata": metadata,
        "virustotal": reputation
    }

    print("\n--- APK SECURITY RESULT ---")
    print("VirusTotal:", reputation["status"])
    print("Details:", reputation["message"])

    if "stats" in reputation:
        for name, count in reputation["stats"].items():
            print(name.capitalize() + ":", count)

    print("\nStatic inspection cannot guarantee app safety.")
    print("NEXORIS did not install or execute this APK.")

    saved = save_report(report)
    print("\nReport saved:", saved)

def main():
    while True:
        print("""
====================================
       NEXORIS APK INSPECTOR
====================================
1. Inspect APK
2. Return
====================================
""")
        choice = input("Select: ").strip()

        if choice == "1":
            scan_apk()
        elif choice == "2":
            break
        else:
            print("Invalid selection.")

if __name__ == "__main__":
    main()

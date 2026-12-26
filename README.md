# NEXORIS V1.0

### NEXORIS INTELLIGENCE LABS
**A Pixel Ink Studio project**
**DETECT • ANALYSE • PROTECT**

NEXORIS is an Android-first defensive security toolkit designed
to help users inspect files, review reputation information,
analyse Android APK structure, and manage scan reports.

## Release Information

- Version: 1.0.0
- Release: V1.0
- Planned public launch: 1 January 2027
- Platform: Android + Termux
- Language: Python
- Security mode: Defensive

## Features

1. Security Dashboard
2. File Malware Scanner
3. URL Threat Checker
4. Android APK Inspector
5. Scan History and Reports
6. VirusTotal API Configuration
7. VirusTotal Configuration Status
8. About NEXORIS
9. Security Report Export
10. Local File Analyzer
11. Quarantine Manager
12. Scan Comparison

## Requirements

- Android device
- Termux
- Python 3
- Internet connection for VirusTotal reputation checks
- Optional VirusTotal API key

The core Malware Defense Center uses Python standard-library
modules. No third-party Python package is required.

## Installation

Install Termux from a trusted source.

In Termux, install Python:

    pkg update
    pkg install python

Place the NEXORIS project folder in your Termux home directory:

    ~/NEXORIS

Open the project:

    cd ~/NEXORIS

Start NEXORIS:

    python nexoris.py

Alternatively, use the startup script:

    chmod +x start_nexoris.sh
    ./start_nexoris.sh

## VirusTotal Configuration

1. Obtain your own VirusTotal API key.
2. Start NEXORIS.
3. Select option 6.
4. Follow the on-screen configuration instructions.
5. Select option 7 to inspect configuration status.

The API key is stored in the local Termux configuration
directory, not in the project source.

Never share your API key or commit it to a public repository.

## Feature Details

### File Malware Scanner
Calculates file hashes and can check existing VirusTotal
reputation information. It does not upload the file itself.

### URL Threat Checker
Checks URL reputation using VirusTotal. URL submission can
make the submitted URL available to the provider's community.
Never submit private links, authentication tokens, or
password-reset links.

### Android APK Inspector
Performs static APK structure and metadata inspection.
It does not install or execute APK files.

### Local File Analyzer
Performs local signature, format, and structure checks.
Its heuristic assessment is not a full antivirus scan.

### Scan History and Reports
Displays saved scan information and classifications.

### Report Exporter
Exports supported scan information into TXT and JSON formats.

### Quarantine Manager
Allows the user to manually isolate and restore selected files.
Quarantine is not proof that a file is malicious.

### Scan Comparison
Compares selected scan reports and available analysis results.

## Understanding Results

- MALICIOUS: VirusTotal reported malicious detections.
- SUSPICIOUS: VirusTotal reported suspicious detections.
- HEURISTIC WARNING: A local indicator or heuristic warning exists.
- NO DETECTIONS: The provider reported no detections.
- UNKNOWN: Reputation has not been established.
- SCAN ERROR: The reputation check did not complete successfully.
- LOCAL LOW / MEDIUM / HIGH: Local heuristic assessment.

UNKNOWN does not mean CLEAN.

NO DETECTIONS does not guarantee that a file or URL is safe.
A LOCAL LOW result is not antivirus certification.

## Security and Privacy

- Use NEXORIS only on devices and data you own or have
  explicit permission to assess.
- Review consent prompts before submitting URLs to VirusTotal.
- Do not submit confidential or personal URLs.
- Keep API keys private.
- Review files before manually quarantining or restoring them.
- Keep backups of important data.

## Important Limitations

NEXORIS V1.0 is a defensive inspection toolkit.

It is not:
- A full antivirus engine.
- Real-time malware protection.
- A guarantee that a device or file is safe.
- An automatic malware removal system.

Local analysis uses configured indicators and file structure
checks. It cannot identify every malicious file.

## Project Structure

    NEXORIS_V1.0_RELEASE/
    ├── core/
    │   ├── __init__.py
    │   ├── command_center.py
    │   ├── security_dashboard.py
    │   ├── file_scanner.py
    │   ├── url_scanner.py
    │   ├── apk_inspector.py
    │   ├── detection_intelligence.py
    │   ├── scan_history.py
    │   ├── report_exporter.py
    │   ├── local_file_analysis.py
    │   ├── quarantine_manager.py
    │   └── scan_comparison.py
    ├── nexoris.py
    ├── start_nexoris.sh
    ├── requirements.txt
    ├── README.md
    ├── LICENSE
    └── .gitignore

## License and Distribution

NEXORIS V1.0 is distributed under the MIT License.
See the LICENSE file for the complete license text.

Third-party services, including VirusTotal, remain subject
to their own terms and policies.

## Project

**NEXORIS INTELLIGENCE LABS**

Owned by **Pixel Ink Studio**.

DETECT • ANALYSE • PROTECT

Planned public launch: 1 January 2027.

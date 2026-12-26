import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPORTS = ROOT / "reports"

ENGINE_VERSION = "BUILD 023"


def load_reports():
    records = []

    if not REPORTS.exists():
        return records

    for path in REPORTS.glob("*.json"):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))

            if isinstance(data, dict):
                records.append((path, data))

        except (OSError, ValueError):
            continue

    return sorted(
        records,
        key=lambda item: item[0].stat().st_mtime,
        reverse=True
    )


def is_local_analysis(data):
    scanner = str(data.get("scanner", "")).lower()
    local = data.get("local_analysis")

    return (
        "local file analyzer" in scanner
        or (
            isinstance(local, dict)
            and local.get("analysis_scope") == "Local static inspection only"
        )
    )


def get_local_risk(data):
    local = data.get("local_analysis", {})

    if not isinstance(local, dict):
        local = {}

    risk = str(
        local.get("risk", data.get("risk", "UNKNOWN"))
    ).upper()

    if risk not in ("LOW", "MEDIUM", "HIGH"):
        return "UNKNOWN"

    return risk


def get_type(path, data):
    text = (
        str(data.get("scanner", "")) + " "
        + str(data.get("tool", "")) + " "
        + path.name
    ).lower()

    if "apk" in text or "apk_structure" in data:
        return "APK"

    if "url" in text or data.get("url"):
        return "URL"

    if "file" in text or data.get("file_name"):
        return "FILE"

    return "OTHER"


def get_vt_data(data):
    for key in ("virustotal", "result"):
        value = data.get(key)

        if isinstance(value, dict):
            return value

    return {}


def get_stats(data):
    vt = get_vt_data(data)
    stats = vt.get("stats", {})

    return stats if isinstance(stats, dict) else {}


def _safe_count(value):
    try:
        number = int(value or 0)
        return max(0, number)
    except (ValueError, TypeError, OverflowError):
        return 0


def get_ratio(data):
    stats = get_stats(data)

    if not stats:
        return None

    flagged = (
        _safe_count(stats.get("malicious"))
        + _safe_count(stats.get("suspicious"))
    )

    total = sum(_safe_count(value) for value in stats.values())

    if total <= 0:
        return None

    return f"{flagged}/{total}"


def get_source(data):
    if is_local_analysis(data):
        return "LOCAL ANALYSIS"

    vt = get_vt_data(data)

    if vt:
        return "VIRUSTOTAL REPUTATION"

    if data.get("heuristic_score") is not None or data.get("score") is not None:
        return "LOCAL HEURISTIC"

    return "UNKNOWN SOURCE"


def classify(data):
    # Local analysis must never be presented as a VirusTotal verdict.
    if is_local_analysis(data):
        risk = get_local_risk(data)

        if risk in ("LOW", "MEDIUM", "HIGH"):
            return "LOCAL " + risk

        return "LOCAL UNKNOWN"

    vt = get_vt_data(data)
    stats = get_stats(data)

    status = str(vt.get("status", "")).upper()
    error = str(vt.get("error", "")).upper()

    if error or any(word in status for word in (
        "ERROR", "FAILED", "FAILURE", "TIMEOUT"
    )):
        return "SCAN ERROR"

    if stats:
        malicious = _safe_count(stats.get("malicious"))
        suspicious = _safe_count(stats.get("suspicious"))

        if malicious > 0:
            return "MALICIOUS"

        if suspicious > 0:
            return "SUSPICIOUS"

        total = sum(_safe_count(value) for value in stats.values())

        if total > 0:
            return "NO DETECTIONS"

        return "UNKNOWN"

    if status == "UNKNOWN":
        return "UNKNOWN"

    risk = str(data.get("risk", "")).upper()

    if risk in ("HIGH", "MEDIUM", "MALICIOUS", "SUSPICIOUS"):
        return "HEURISTIC WARNING"

    return "UNKNOWN"


def get_explanation(data):
    verdict = classify(data)

    explanations = {
        "MALICIOUS": (
            "The reputation provider reported one or more malicious "
            "detections. Treat the result as a serious warning."
        ),
        "SUSPICIOUS": (
            "The reputation provider reported suspicious detections. "
            "Further investigation is recommended."
        ),
        "NO DETECTIONS": (
            "The available reputation results reported no malicious "
            "or suspicious detections. This does not guarantee safety."
        ),
        "HEURISTIC WARNING": (
            "A local or legacy heuristic indicator raised a warning. "
            "This is not a confirmed malware detection."
        ),
        "SCAN ERROR": (
            "The scan encountered an error or timeout. No reliable "
            "verdict could be established."
        ),
        "UNKNOWN": (
            "There is insufficient reputation information to establish "
            "a verdict. An unknown result is not a clean result."
        ),
        "LOCAL LOW": (
            "No configured local warning indicators were found. "
            "This is not antivirus certification."
        ),
        "LOCAL MEDIUM": (
            "The local analyzer found a format mismatch or structural "
            "warning that should be investigated."
        ),
        "LOCAL HIGH": (
            "The local analyzer found an executable signature or "
            "potentially misleading filename pattern."
        ),
        "LOCAL UNKNOWN": (
            "The local analyzer could not determine a supported risk level."
        )
    }

    return explanations.get(
        verdict,
        "No reliable classification explanation is available."
    )


def get_findings(data):
    findings = data.get("findings", [])

    if isinstance(findings, list):
        return [str(item) for item in findings]

    if isinstance(findings, str):
        return [findings]

    local = data.get("local_analysis", {})

    if isinstance(local, dict):
        nested = local.get("findings", [])

        if isinstance(nested, list):
            return [str(item) for item in nested]

        if isinstance(nested, str):
            return [nested]

    return []


def get_subject(data, path):
    return (
        data.get("file_name")
        or data.get("url")
        or data.get("domain")
        or path.name
    )


def get_timestamp(data):
    return (
        data.get("timestamp")
        or data.get("created_at")
        or data.get("checked_at")
        or data.get("generated_at")
        or "Unknown time"
    )


def get_verdict_details(data):
    return {
        "verdict": classify(data),
        "source": get_source(data),
        "explanation": get_explanation(data),
        "ratio": get_ratio(data),
        "findings": get_findings(data)
    }

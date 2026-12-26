from .detection_intelligence import (
    load_reports,
    get_type,
    classify,
    get_ratio,
    get_stats,
    get_findings,
    get_subject,
    get_timestamp,
    is_local_analysis,
    get_local_risk,
    get_source,
)

RISK_LEVELS = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
}


def get_hash(data):
    candidates = [data]

    for key in ("local_analysis", "apk_structure", "file"):
        value = data.get(key)
        if isinstance(value, dict):
            candidates.append(value)

    for item in candidates:
        for key in ("sha256", "file_hash", "hash"):
            value = item.get(key)
            if isinstance(value, str):
                value = value.strip().lower()
                if len(value) == 64 and all(
                    char in "0123456789abcdef" for char in value
                ):
                    return value

    return None


def get_reputation_fraction(data):
    stats = get_stats(data)

    if not stats:
        return None

    def safe(value):
        try:
            return max(0, int(value or 0))
        except (ValueError, TypeError, OverflowError):
            return 0

    flagged = safe(stats.get("malicious")) + safe(stats.get("suspicious"))
    total = sum(safe(value) for value in stats.values())

    if total <= 0:
        return None

    return flagged, total


def compare_reputation(first, second):
    a = get_reputation_fraction(first)
    b = get_reputation_fraction(second)

    print("\n--- REPUTATION COMPARISON ---")
    print("Earlier ratio :", get_ratio(first) or "Unavailable")
    print("Later ratio   :", get_ratio(second) or "Unavailable")

    if a is None or b is None:
        print("Trend         : INSUFFICIENT DATA")
        return

    old_fraction = a[0] / a[1]
    new_fraction = b[0] / b[1]

    if new_fraction > old_fraction:
        trend = "HIGHER FLAGGED PROPORTION"
    elif new_fraction < old_fraction:
        trend = "LOWER FLAGGED PROPORTION"
    else:
        trend = "UNCHANGED FLAGGED PROPORTION"

    print("Trend         :", trend)
    print("Earlier flagged:", f"{a[0]}/{a[1]}")
    print("Later flagged  :", f"{b[0]}/{b[1]}")
    print("Note: Provider results can change independently of file contents.")


def compare_local(first, second):
    old = get_local_risk(first)
    new = get_local_risk(second)

    print("\n--- LOCAL ASSESSMENT COMPARISON ---")
    print("Earlier risk :", old)
    print("Later risk   :", new)

    if old not in RISK_LEVELS or new not in RISK_LEVELS:
        print("Trend        : INSUFFICIENT DATA")
    elif RISK_LEVELS[new] > RISK_LEVELS[old]:
        print("Trend        : HIGHER LOCAL RISK")
    elif RISK_LEVELS[new] < RISK_LEVELS[old]:
        print("Trend        : LOWER LOCAL RISK")
    else:
        print("Trend        : UNCHANGED LOCAL RISK")

    old_findings = set(get_findings(first))
    new_findings = set(get_findings(second))

    added = sorted(new_findings - old_findings)
    removed = sorted(old_findings - new_findings)

    print("\nNew findings:")
    for finding in added:
        print(" +", finding)
    if not added:
        print(" None")

    print("\nFindings no longer present:")
    for finding in removed:
        print(" -", finding)
    if not removed:
        print(" None")


def show_report(label, path, data):
    print(f"\n--- {label} REPORT ---")
    print("File           :", path.name)
    print("Subject        :", get_subject(data, path))
    print("Type           :", get_type(path, data))
    print("Classification :", classify(data))
    print("Source         :", get_source(data))
    print("Timestamp      :", get_timestamp(data))
    print("SHA-256        :", get_hash(data) or "Unavailable")
    print("VT Ratio       :", get_ratio(data) or "Unavailable")


def compare_reports(first, second):
    path_a, data_a = first
    path_b, data_b = second

    print("\n" + "=" * 58)
    print("          NEXORIS SCAN COMPARISON")
    print("                 NEXORIS V1.0")
    print("=" * 58)

    show_report("EARLIER / FIRST", path_a, data_a)
    show_report("LATER / SECOND", path_b, data_b)

    print("\n--- FILE IDENTITY CHECK ---")

    hash_a = get_hash(data_a)
    hash_b = get_hash(data_b)

    if hash_a and hash_b:
        if hash_a == hash_b:
            print("SHA-256 result: MATCH")
            print("The recorded file contents have matching hashes.")
            same_file = True
        else:
            print("SHA-256 result: DIFFERENT")
            print("The recorded file contents differ.")
            same_file = False
    else:
        print("SHA-256 result: UNVERIFIED")
        print("One or both reports do not contain a valid SHA-256.")
        same_file = None

    type_a = get_type(path_a, data_a)
    type_b = get_type(path_b, data_b)

    print("\n--- REPORT COMPATIBILITY ---")
    print("Type comparison:", "MATCH" if type_a == type_b else "DIFFERENT")

    if type_a != type_b:
        print("These reports have different scan types.")
        print("Cross-type trend comparison is not meaningful.")
    elif same_file is False:
        print("Different file contents: do not treat results as one file's history.")
    elif same_file is None:
        print("File identity is unverified; comparisons are report-level only.")

    if is_local_analysis(data_a) and is_local_analysis(data_b):
        compare_local(data_a, data_b)

    elif not is_local_analysis(data_a) and not is_local_analysis(data_b):
        if same_file is False:
            print("\nReputation comparison skipped for file history.")
            print("The SHA-256 hashes identify different contents.")
        else:
            compare_reputation(data_a, data_b)

    else:
        print("\nSource comparison:")
        print("The reports use different analysis sources.")
        print("Local heuristic results and online reputation results")
        print("must not be treated as equivalent measurements.")

    print("\n--- SAFETY NOTICE ---")
    print("A lower detection ratio does not prove a file is safe.")
    print("A local LOW result is not antivirus certification.")
    print("A matching hash identifies matching recorded contents.")
    print("=" * 58)


def main():
    records = [
        (path, data)
        for path, data in load_reports()
        if get_type(path, data) != "OTHER"
    ]

    if len(records) < 2:
        print("\nAt least two scan reports are required.")
        input("\nPress Enter to return...")
        return

    while True:
        print("\n" + "=" * 54)
        print("       NEXORIS SCAN COMPARISON")
        print("                 NEXORIS V1.0")
        print("=" * 54)

        for index, (path, data) in enumerate(records, 1):
            print(
                f"{index}. {get_subject(data, path)} "
                f"[{classify(data)}] - {path.name}"
            )

        print("\nB. Back")
        first_choice = input("\nSelect FIRST report: ").strip()

        if first_choice.lower() == "b":
            return

        if not first_choice.isdigit():
            print("Invalid selection.")
            input("\nPress Enter...")
            continue

        first_index = int(first_choice) - 1

        if not 0 <= first_index < len(records):
            print("Invalid report number.")
            input("\nPress Enter...")
            continue

        second_choice = input(
            "Select SECOND report (B to cancel): "
        ).strip()

        if second_choice.lower() == "b":
            continue

        if not second_choice.isdigit():
            print("Invalid selection.")
            input("\nPress Enter...")
            continue

        second_index = int(second_choice) - 1

        if not 0 <= second_index < len(records):
            print("Invalid report number.")
            input("\nPress Enter...")
            continue

        if first_index == second_index:
            print("Choose two different reports.")
            input("\nPress Enter...")
            continue

        compare_reports(
            records[first_index],
            records[second_index]
        )

        input("\nPress Enter to return to comparison menu...")

if __name__ == "__main__":
    main()

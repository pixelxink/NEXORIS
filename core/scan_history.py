from .detection_intelligence import (
    load_reports,
    get_type,
    classify,
    get_ratio,
    get_findings,
    get_subject,
    get_timestamp,
    is_local_analysis,
    get_source,
    get_explanation,
)

PAGE_SIZE = 10


def get_search_text(path, data):
    values = [
        path.name,
        get_subject(data, path),
        str(data.get("scanner", "")),
        str(data.get("tool", "")),
        str(data.get("url", "")),
        str(data.get("domain", "")),
    ]
    return " ".join(values).lower()


def get_verdict_filter():
    print("\n--- VERDICT FILTER ---")
    print("1. All reports")
    print("2. Malicious")
    print("3. Suspicious")
    print("4. Heuristic warnings")
    print("5. No detections")
    print("6. Unknown")
    print("7. Scan errors")
    print("8. Local LOW")
    print("9. Local MEDIUM")
    print("10. Local HIGH")
    print("B. Back")

    choices = {
        "1": None,
        "2": "MALICIOUS",
        "3": "SUSPICIOUS",
        "4": "HEURISTIC WARNING",
        "5": "NO DETECTIONS",
        "6": "UNKNOWN",
        "7": "SCAN ERROR",
        "8": "LOCAL LOW",
        "9": "LOCAL MEDIUM",
        "10": "LOCAL HIGH",
    }

    choice = input("\nFilter: ").strip()
    if choice.lower() == "b":
        return "BACK"
    return choices.get(choice, "INVALID")


def show_details(path, data):
    print("\n" + "=" * 54)
    print("             NEXORIS REPORT DETAILS")
    print("=" * 54)

    local = is_local_analysis(data)

    print("Report       :", path.name)
    print("Item         :", get_subject(data, path))
    print("Type         :", get_type(path, data))
    print("Result       :", classify(data))
    print("Source       :", get_source(data))
    print("Timestamp    :", get_timestamp(data))

    try:
        print("\nExplanation:")
        print(get_explanation(data))
    except Exception:
        print("\nExplanation unavailable.")

    if not local:
        ratio = get_ratio(data)
        print("\nVirusTotal Detection Ratio:", ratio if ratio else "Unavailable")

    findings = get_findings(data)

    print("\n--- FINDINGS ---")

    if findings:
        for finding in findings:
            print("-", finding)
    else:
        print("No findings recorded.")

    if local:
        print("\nAssessment: Local heuristic analysis only.")
    else:
        print("\nAssessment: Online reputation report.")

    print("\nIMPORTANT:")
    print("UNKNOWN does not mean CLEAN.")
    print("No detections does not guarantee safety.")
    print("Local analysis is not full antivirus protection.")
    print("=" * 54)

    input("\nPress Enter to return to history...")


def main():
    page = 0
    active_filter = None
    search_query = ""

    while True:
        records = load_reports()

        scans = [
            (path, data)
            for path, data in records
            if get_type(path, data) != "OTHER"
        ]

        if active_filter:
            scans = [
                item for item in scans
                if classify(item[1]) == active_filter
            ]

        if search_query:
            scans = [
                item for item in scans
                if search_query in get_search_text(*item)
            ]

        total = len(scans)
        pages = max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE)
        page = min(page, pages - 1)

        start = page * PAGE_SIZE
        visible = scans[start:start + PAGE_SIZE]

        print("\n" + "=" * 54)
        print("          NEXORIS SCAN HISTORY")
        print("                 NEXORIS V1.0")
        print("=" * 54)

        print("Total matching reports :", total)
        print("Active verdict filter  :", active_filter or "ALL")
        print("Search                 :", search_query or "NONE")
        print("Page                   :", f"{page + 1}/{pages}")

        if not visible:
            print("\nNo matching reports found.")
        else:
            print("\n--- REPORT LIST ---")

            for index, (path, data) in enumerate(visible, 1):
                print(f"\n{index}. {path.name}")
                print("   Item   :", get_subject(data, path))
                print("   Type   :", get_type(path, data))
                print("   Result :", classify(data))
                print("   Source :", get_source(data))
                print("   Time   :", get_timestamp(data))

        print("\n--- OPTIONS ---")
        print("1. View report details")
        print("2. Search reports")
        print("3. Filter by verdict")
        print("4. Clear search and filter")
        print("5. Previous page")
        print("6. Next page")
        print("B. Back")

        choice = input("\nNEXORIS HISTORY >> ").strip()

        if choice.lower() == "b":
            return

        elif choice == "1":
            if not visible:
                print("No reports available to view.")
                input("\nPress Enter...")
                continue

            selection = input("Report number: ").strip()

            if not selection.isdigit():
                print("Invalid report number.")
                input("\nPress Enter...")
                continue

            number = int(selection)

            if number < 1 or number > len(visible):
                print("Invalid report number.")
                input("\nPress Enter...")
                continue

            path, data = visible[number - 1]
            show_details(path, data)

        elif choice == "2":
            search_query = input(
                "Search filename, URL or domain (blank = clear): "
            ).strip().lower()
            page = 0

        elif choice == "3":
            selected = get_verdict_filter()

            if selected == "BACK":
                continue
            elif selected == "INVALID":
                print("Invalid filter.")
                input("\nPress Enter...")
            else:
                active_filter = selected
                page = 0

        elif choice == "4":
            search_query = ""
            active_filter = None
            page = 0

        elif choice == "5":
            if page > 0:
                page -= 1
            else:
                print("Already on the first page.")
                input("\nPress Enter...")

        elif choice == "6":
            if page + 1 < pages:
                page += 1
            else:
                print("Already on the last page.")
                input("\nPress Enter...")

        else:
            print("Invalid selection.")
            input("\nPress Enter...")


if __name__ == "__main__":
    main()

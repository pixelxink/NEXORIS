import hashlib
import json
import shutil
import uuid
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
QUARANTINE = ROOT / "quarantine"
ITEMS = QUARANTINE / "items"
RECORDS = QUARANTINE / "records"


def timestamp():
    return datetime.now().astimezone().isoformat(timespec="seconds")


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def save_record(record):
    RECORDS.mkdir(parents=True, exist_ok=True)
    target = RECORDS / (record["id"] + ".json")
    temporary = target.with_suffix(".tmp")

    temporary.write_text(
        json.dumps(record, indent=4),
        encoding="utf-8"
    )
    temporary.replace(target)


def load_records():
    if not RECORDS.exists():
        return []

    records = []
    for path in RECORDS.glob("*.json"):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("id"):
                records.append(data)
        except (OSError, ValueError):
            continue

    return sorted(
        records,
        key=lambda item: item.get("quarantined_at", ""),
        reverse=True
    )


def inside_quarantine(path):
    try:
        path.relative_to(QUARANTINE.resolve())
        return True
    except ValueError:
        return False


def quarantine_file():
    print("\n--- MANUAL FILE QUARANTINE ---")
    print("This moves a file; it does not delete or scan it.")

    raw = input("\nEnter the exact file path: ").strip()
    if not raw:
        print("No path provided.")
        return

    source = Path(raw).expanduser()

    try:
        if source.is_symlink():
            print("Blocked: symbolic links are not supported.")
            return

        source = source.resolve(strict=True)

        if not source.is_file():
            print("Please select a regular file.")
            return

        if inside_quarantine(source):
            print("This file is already inside quarantine.")
            return

        size = source.stat().st_size
        digest = sha256_file(source)

    except (OSError, ValueError) as error:
        print("Cannot inspect file:", error)
        return

    print("\nFile:", source.name)
    print("Size:", size, "bytes")
    print("SHA-256:", digest)
    print("\nThis action only isolates the selected file.")
    print("It does not establish whether the file is malicious.")

    confirm = input('\nType QUARANTINE to continue: ').strip()
    if confirm != "QUARANTINE":
        print("Cancelled. No file moved.")
        return

    identifier = uuid.uuid4().hex
    ITEMS.mkdir(parents=True, exist_ok=True)

    destination = ITEMS / (identifier + "_" + source.name)

    record = {
        "id": identifier,
        "file_name": source.name,
        "original_path": str(source),
        "stored_path": str(destination.relative_to(ROOT)),
        "sha256": digest,
        "size": size,
        "status": "QUARANTINED",
        "quarantined_at": timestamp(),
        "restored_at": None
    }

    try:
        shutil.move(str(source), str(destination))
        try:
            save_record(record)
        except Exception:
            # Attempt to return the file if record creation fails.
            shutil.move(str(destination), str(source))
            raise

        print("\nFile moved into NEXORIS quarantine.")
        print("Record ID:", identifier)
        print("Original path:", source)

    except Exception as error:
        print("Quarantine operation failed:", error)
        print("Check both locations before retrying.")


def quarantine_history():
    print("\n--- QUARANTINE HISTORY ---")
    records = load_records()

    if not records:
        print("No quarantine records found.")
        return

    for index, record in enumerate(records, 1):
        print(f"\n{index}. {record.get('file_name', 'Unknown')}")
        print("   Status:", record.get("status", "UNKNOWN"))
        print("   Date:", record.get("quarantined_at", "Unknown"))
        print("   SHA-256:", record.get("sha256", "Unknown"))

    print("\nHistory is stored locally on this device.")


def restore_file():
    print("\n--- RESTORE QUARANTINED FILE ---")

    records = [
        record for record in load_records()
        if record.get("status") == "QUARANTINED"
    ]

    if not records:
        print("No files are currently quarantined.")
        return

    for index, record in enumerate(records, 1):
        print(
            f"{index}. {record.get('file_name', 'Unknown')} "
            f"({record.get('quarantined_at', 'Unknown')})"
        )

    choice = input("\nSelect a file number (B to cancel): ").strip()

    if choice.lower() == "b":
        return
    if not choice.isdigit():
        print("Invalid selection.")
        return

    number = int(choice)
    if number < 1 or number > len(records):
        print("Invalid selection.")
        return

    record = records[number - 1]
    source = ROOT / record.get("stored_path", "")
    destination = Path(record.get("original_path", ""))

    try:
        source = source.resolve(strict=True)

        if not source.is_file() or not inside_quarantine(source):
            print("Blocked: quarantine file path is invalid.")
            return

        if sha256_file(source) != record.get("sha256"):
            print("Blocked: file hash does not match its record.")
            return

        if not destination.is_absolute():
            print("Blocked: original destination is invalid.")
            return

        if destination.exists() or destination.is_symlink():
            print("Restore blocked: original path is already occupied.")
            print("NEXORIS will not overwrite an existing file.")
            return

        if not destination.parent.is_dir():
            print("Restore blocked: original folder no longer exists.")
            return

    except (OSError, ValueError) as error:
        print("Cannot verify restore operation:", error)
        return

    print("\nFile:", record.get("file_name"))
    print("Restore location:", destination)
    confirm = input('\nType RESTORE to continue: ').strip()

    if confirm != "RESTORE":
        print("Restore cancelled.")
        return

    try:
        shutil.move(str(source), str(destination))
        record["status"] = "RESTORED"
        record["restored_at"] = timestamp()

        try:
            save_record(record)
        except Exception:
            # Return the file to quarantine if history cannot be updated.
            shutil.move(str(destination), str(source))
            raise

        print("\nFile restored successfully.")
        print("Location:", destination)

    except Exception as error:
        print("Restore operation failed:", error)
        print("Check both locations before retrying.")


def main():
    while True:
        print("\n" + "=" * 44)
        print("       NEXORIS QUARANTINE MANAGER")
        print("=" * 44)
        print("1. Quarantine a File")
        print("2. Restore a File")
        print("3. Quarantine History")
        print("4. Return to Main Menu")
        print("=" * 44)

        choice = input("QUARANTINE >> ").strip()

        if choice == "1":
            quarantine_file()
            input("\nPress Enter to continue...")
        elif choice == "2":
            restore_file()
            input("\nPress Enter to continue...")
        elif choice == "3":
            quarantine_history()
            input("\nPress Enter to continue...")
        elif choice == "4":
            break
        else:
            print("Invalid selection.")


if __name__ == "__main__":
    main()

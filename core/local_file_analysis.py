import os
import json
import hashlib
import zipfile

from pathlib import Path, PurePosixPath
from datetime import datetime

ROOT = Path(__file__).resolve().parent.parent
REPORTS = ROOT / "reports"
MAX_FILE_SIZE = 250 * 1024 * 1024
MAX_ARCHIVE_ENTRIES = 10000

SIGNATURES = [
    ("PE executable", b"MZ", (".exe", ".dll", ".sys")),
    ("ELF executable", b"\x7fELF", (".elf", ".so")),
    ("PDF document", b"%PDF-", (".pdf",)),
    ("PNG image", b"\x89PNG\r\n\x1a\n", (".png",)),
    ("JPEG image", b"\xff\xd8\xff", (".jpg", ".jpeg")),
    ("GIF image", b"GIF87a", (".gif",)),
    ("GIF image", b"GIF89a", (".gif",)),
    ("GZIP archive", b"\x1f\x8b", (".gz",)),
    ("SQLite database", b"SQLite format 3\x00", (".db", ".sqlite")),
    ("OLE compound document", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
     (".doc", ".xls", ".ppt")),
    ("RAR archive", b"Rar!\x1a\x07", (".rar",)),
    ("7-Zip archive", b"7z\xbc\xaf\x27\x1c", (".7z",)),
    ("BMP image", b"BM", (".bmp",)),
    ("TIFF image", b"II*\x00", (".tif", ".tiff")),
    ("TIFF image", b"MM\x00*", (".tif", ".tiff")),
    ("ICO image", b"\x00\x00\x01\x00", (".ico",)),
    ("RTF document", b"{\\rtf", (".rtf",)),
]

TEXT_EXTENSIONS = {
    ".txt", ".md", ".csv", ".json", ".xml", ".html",
    ".htm", ".py", ".js", ".css", ".yaml", ".yml",
    ".toml", ".ini", ".log", ".sh"
}

EXECUTABLE_EXTENSIONS = {
    ".exe", ".dll", ".sys", ".bat", ".cmd",
    ".com", ".scr", ".msi", ".sh"
}

DOCUMENT_EXTENSIONS = {
    ".pdf", ".jpg", ".jpeg", ".png", ".gif",
    ".doc", ".docx", ".xls", ".xlsx",
    ".ppt", ".pptx", ".txt", ".zip"
}

ZIP_FORMATS = {
    ".apk": ("APK package", "AndroidManifest.xml"),
    ".docx": ("Word document", "word/document.xml"),
    ".xlsx": ("Excel workbook", "xl/workbook.xml"),
    ".pptx": ("PowerPoint presentation", "ppt/presentation.xml"),
    ".jar": ("Java archive", "META-INF/MANIFEST.MF"),
}


def sha256_file(path):
    digest = hashlib.sha256()

    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)

    return digest.hexdigest()


def inspect_zip(path, extension):
    if not zipfile.is_zipfile(path):
        return None, "ZIP-like header found, but archive structure is invalid."

    try:
        with zipfile.ZipFile(path, "r") as archive:
            entries = archive.infolist()

            if len(entries) > MAX_ARCHIVE_ENTRIES:
                return None, "Archive exceeds the 10,000-entry inspection limit."

            names = set()
            duplicates = set()

            for entry in entries:
                raw_name = entry.filename

                # Check both Unix-style and Windows-style path separators.
                normalized = raw_name.replace("\\", "/")
                parts = PurePosixPath(normalized).parts

                if (
                    normalized.startswith("/")
                    or ".." in parts
                    or (parts and ":" in parts[0])
                ):
                    return None, "Archive contains suspicious path entries."

                if normalized in names:
                    duplicates.add(normalized)

                names.add(normalized)

            if duplicates:
                return None, "Archive contains duplicate entry names."

            expected = ZIP_FORMATS.get(extension)

            if expected:
                label, required_entry = expected

                if required_entry in names:
                    return label, "Expected package structure entry found."

                return None, (
                    "ZIP archive does not contain the expected "
                    "entry for its filename extension."
                )

            if "[Content_Types].xml" in names:
                return "Office Open XML document", (
                    "Office Open XML package structure found."
                )

            return "ZIP archive", "Valid ZIP container recognised."

    except (OSError, zipfile.BadZipFile, RuntimeError, ValueError):
        return None, "Archive could not be inspected."


def identify_file(path, header, extension):

    # ZIP-based formats require structural inspection.
    if header.startswith(b"PK"):
        label, note = inspect_zip(path, extension)

        if label:
            expected = (extension,) if extension else (".zip",)
            return label, expected, note

        if "invalid" in note.lower():
            return "Malformed ZIP-like file", (
                ".zip", ".apk", ".jar", ".docx", ".xlsx", ".pptx"
            ), note

        return "ZIP archive (unverified structure)", (
            ".zip", ".apk", ".jar", ".docx", ".xlsx", ".pptx"
        ), note

    # Additional RIFF-based formats.
    if header.startswith(b"RIFF") and len(header) >= 12:
        subtype = header[8:12]

        if subtype == b"WEBP":
            return "WebP image", (".webp",), "RIFF/WEBP signature recognised."

        if subtype == b"WAVE":
            return "WAV audio", (".wav",), "RIFF/WAVE signature recognised."

        if subtype == b"AVI ":
            return "AVI video", (".avi",), "RIFF/AVI signature recognised."

    # MP4 and related ISO media containers.
    if len(header) >= 12 and header[4:8] == b"ftyp":
        return "ISO media container", (
            ".mp4", ".m4v", ".mov"
        ), "ISO base media container signature recognised."

    # MP3 files can begin with an ID3 tag.
    if header.startswith(b"ID3"):
        return "MP3 audio", (".mp3",), "ID3 audio header recognised."

    # MP3 frame sync, without an ID3 tag.
    if (
        len(header) >= 2
        and header[0] == 0xFF
        and (header[1] & 0xE0) == 0xE0
    ):
        return "Possible MP3 audio", (".mp3",), (
            "Possible MPEG audio frame sync; further validation needed."
        )

    for label, signature, extensions in SIGNATURES:
        if header.startswith(signature):
            return label, extensions, "Recognised file signature."

    if header.startswith(b"#!"):
        return "Script (shebang)", (), "Script header recognised."

    # Only identify configured text formats as UTF-8 text.
    if extension in TEXT_EXTENSIONS:
        if b"\x00" not in header:
            try:
                header.decode("utf-8")

                return (
                    "Text document (UTF-8)",
                    (extension,),
                    "Valid UTF-8 text header."
                )
            except UnicodeDecodeError:
                pass

    return (
        "Unknown / unrecognised",
        (),
        "No configured format signature recognised."
    )


def explain_risk(risk):
    explanations = {
        "LOW": (
            "No configured local warning indicators were detected. "
            "This does not prove the file is safe."
        ),
        "MEDIUM": (
            "A format mismatch, malformed archive, suspicious archive "
            "structure or unverified package was detected."
        ),
        "HIGH": (
            "An executable signature or potentially misleading "
            "filename pattern was detected. Investigate the file."
        )
    }

    return explanations.get(risk, "Risk could not be determined.")


def analyse(path):
    size = path.stat().st_size

    if size == 0:
        raise ValueError("Empty files cannot be analysed.")

    if size > MAX_FILE_SIZE:
        raise ValueError("File exceeds the 250 MB analysis limit.")

    extension = path.suffix.lower()

    with path.open("rb") as file:
        header = file.read(8192)

    detected, expected_extensions, format_note = identify_file(
        path, header, extension
    )

    findings = []
    risk = "LOW"

    if expected_extensions and extension not in expected_extensions:
        findings.append(
            "File signature and filename extension do not match."
        )
        risk = "MEDIUM"

    if (
        "does not contain the expected entry" in format_note
        or "suspicious path entries" in format_note
        or "duplicate entry names" in format_note
        or "exceeds the 10,000-entry" in format_note
        or "structure is invalid" in format_note
    ):
        findings.append(format_note)
        risk = "MEDIUM"

    parts = [part.lower() for part in path.name.split(".")]

    if len(parts) >= 3:
        previous_extension = "." + parts[-2]

        if (
            extension in EXECUTABLE_EXTENSIONS
            and previous_extension in DOCUMENT_EXTENSIONS
        ):
            findings.append(
                "Executable extension follows a document or media extension."
            )
            risk = "HIGH"

    if detected in ("PE executable", "ELF executable"):
        if extension not in EXECUTABLE_EXTENSIONS:
            findings.append(
                "Executable signature found under a non-executable extension."
            )
            risk = "HIGH"

    if not findings:
        findings.append(
            "No configured local warning indicators were detected."
        )

    return {
        "file_size": size,
        "extension": extension or "No extension",
        "detected_type": detected,
        "format_note": format_note,
        "sha256": sha256_file(path),
        "risk": risk,
        "findings": findings,
        "risk_explanation": explain_risk(risk),
        "analysis_scope": "Local static inspection only",
        "engine_version": "BUILD 021"
    }


def save_report(report):
    REPORTS.mkdir(parents=True, exist_ok=True)

    filename = (
        "local_file_analysis_" +
        datetime.now().strftime("%Y%m%d_%H%M%S_%f") +
        ".json"
    )

    destination = REPORTS / filename

    destination.write_text(
        json.dumps(report, indent=4),
        encoding="utf-8"
    )

    return destination


def scan_file():
    raw = input("\nEnter file path: ").strip().strip('"').strip("'")
    path = Path(os.path.expandvars(raw)).expanduser()

    if not path.is_file():
        print("File not found.")
        return

    try:
        print("\nAnalysing file locally...")
        result = analyse(path)

        report = {
            "scanner": "NEXORIS BUILD 021 LOCAL FILE ANALYZER",
            "timestamp": datetime.now().astimezone().isoformat(),
            "file_name": path.name,
            "risk": result["risk"],
            "findings": result["findings"],
            "risk_explanation": result["risk_explanation"],
            "local_analysis": result
        }

        print("\n--- FILE FORMAT INTELLIGENCE ---")
        print("Name:", path.name)
        print("Size:", result["file_size"], "bytes")
        print("Detected type:", result["detected_type"])
        print("Extension:", result["extension"])
        print("Format note:", result["format_note"])
        print("SHA-256:", result["sha256"])
        print("Local risk:", result["risk"])

        print("\n--- FINDINGS ---")
        for finding in result["findings"]:
            print("-", finding)

        print("\n--- RISK EXPLANATION ---")
        print(result["risk_explanation"])

        print("\nNOTICE:")
        print("Static inspection only; not antivirus detection.")
        print("No file was extracted, uploaded or executed.")
        print("LOW does not guarantee safety.")

        saved = save_report(report)
        print("\nReport saved:", saved)

    except (OSError, ValueError) as error:
        print("Analysis error:", error)


def main():
    while True:
        print("""
====================================
      NEXORIS LOCAL FILE ANALYZER
              BUILD 021
====================================
1. Analyse a file
2. Return
====================================
""")

        choice = input("Select: ").strip()

        if choice == "1":
            scan_file()
        elif choice == "2":
            break
        else:
            print("Invalid selection.")


if __name__ == "__main__":
    main()

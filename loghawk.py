
# LogHawk
# Author: Jennifer Kinsey
# Version: 0.1.0
# Description: Security Log Analysis and Threat Detection Tool

from pathlib import Path
from datetime import datetime, timezone

VERSION = "0.1.0"
AUTHOR = "Jennifer Kinsey"

SUPPORTED_FORMATS = {
    "1": "Linux Authentication Log",
    "2": "Apache Access Log"
}


def display_banner():
    print("=" * 60)
    print(f"LOGHAWK v{VERSION}".center(60))
    print("Security Log Analysis Tool".center(60))
    print(f"Developed by {AUTHOR}".center(60))
    print("=" * 60)
    print("For authorized defensive security analysis only.")
    print()


def get_log_file():
    while True:
        user_input = input(
            "Enter the path to the log file: "
        ).strip()

        if not user_input:
            print("[ERROR] Please enter a file path.")
            continue

        try:
            filepath = Path(user_input).expanduser().resolve()

            if not filepath.exists():
                print("[ERROR] File does not exist.")
                continue

            if not filepath.is_file():
                print("[ERROR] The specified path is not a file.")
                continue

            if filepath.stat().st_size == 0:
                print("[ERROR] The log file is empty.")
                continue

            with filepath.open("rb") as file:
                file.read(1)

            return filepath

        except (OSError, RuntimeError, ValueError) as error:
            print(f"[ERROR] Unable to access file: {error}")


def select_log_format():
    print()
    print("SUPPORTED LOG FORMATS")
    print("-" * 40)

    for option, name in SUPPORTED_FORMATS.items():
        print(f"{option}. {name}")

    while True:
        choice = input("Select the log format: ").strip()

        if choice in SUPPORTED_FORMATS:
            return SUPPORTED_FORMATS[choice]

        print("[ERROR] Invalid log format selection.")


def collect_file_statistics(filepath):
    metadata = filepath.stat()

    total_lines = 0
    blank_lines = 0

    with filepath.open(
        "r",
        encoding="utf-8",
        errors="strict"
    ) as file:

        for line in file:
            total_lines += 1

            if not line.strip():
                blank_lines += 1

    return {
        "filename": filepath.name,
        "filepath": str(filepath),
        "size_bytes": metadata.st_size,
        "modified_utc": datetime.fromtimestamp(
            metadata.st_mtime,
            tz=timezone.utc
        ).isoformat(),
        "total_lines": total_lines,
        "blank_lines": blank_lines,
        "nonempty_lines": total_lines - blank_lines
    }


def display_file_statistics(statistics, log_format):
    print()
    print("=" * 60)
    print("LOG FILE SUMMARY".center(60))
    print("=" * 60)

    print(f"Filename:       {statistics['filename']}")
    print(f"File path:      {statistics['filepath']}")
    print(f"Log format:     {log_format}")
    print(f"File size:      {statistics['size_bytes']:,} bytes")
    print(f"Last modified:  {statistics['modified_utc']}")
    print(f"Total lines:    {statistics['total_lines']}")
    print(f"Blank lines:    {statistics['blank_lines']}")
    print(f"Nonempty lines: {statistics['nonempty_lines']}")

    print("=" * 60)


def analysis_workflow():
    filepath = get_log_file()

    print(f"[SUCCESS] Valid log file: {filepath}")

    log_format = select_log_format()

    print(f"[SUCCESS] Selected format: {log_format}")
    print("[INFO] Reading log file...")

    try:
        statistics = collect_file_statistics(filepath)

        display_file_statistics(
            statistics,
            log_format
        )

        print()
        print("[SUCCESS] Log file inspection completed.")

    except (OSError, UnicodeError) as error:
        print(f"[ERROR] Unable to read log file: {error}")


def main():
    display_banner()

    while True:
        print()
        print("MAIN MENU")
        print("-" * 40)
        print("1. Analyze a security log file")
        print("2. Exit")
        print()

        choice = input("Select an option: ").strip()

        if choice == "1":
            analysis_workflow()

        elif choice == "2":
            print("[INFO] LogHawk terminated.")
            break

        else:
            print("[ERROR] Invalid menu selection.")


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print("\n[INFO] LogHawk terminated by user.")

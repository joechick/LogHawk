
# LogHawk Application Launcher
# Author: Jennifer Kinsey
# Version: 1.0.0
# Description: Security Log Analysis and Threat Detection

import time

from loghawk import (
    get_log_file,
    select_log_format,
    parse_log_file,
    summarize_events,
    display_file_statistics,
    display_events,
    display_event_summary,
    safe_display
)

from detection import (
    analyze_threats,
    display_findings
)

from reporting import (
    calculate_log_hash,
    create_report,
    select_export_format,
    export_reports,
    display_report_summary
)

VERSION = "1.0.0"
AUTHOR = "Jennifer Kinsey"


def display_banner():
    print("=" * 70)
    print(f"LOGHAWK v{VERSION}".center(70))
    print("Security Log Analysis and Threat Detection".center(70))
    print(f"Developed by {AUTHOR}".center(70))
    print("=" * 70)
    print("For authorized defensive security analysis only.")
    print()


def file_signature(filepath):
    metadata = filepath.stat()

    return (
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
        metadata.st_ino,
        metadata.st_dev
    )


def analysis_workflow():
    filepath = get_log_file()

    print(
        f"[SUCCESS] Valid log file: "
        f"{safe_display(filepath)}"
    )

    log_format = select_log_format()

    print(f"[SUCCESS] Selected format: {log_format}")

    start_time = time.perf_counter()

    try:
        original_signature = file_signature(filepath)

        print("[INFO] Calculating source log fingerprint...")

        original_hash = calculate_log_hash(filepath)

        print("[INFO] Parsing security log entries...")

        events, statistics = parse_log_file(
            filepath,
            log_format
        )

        final_hash = calculate_log_hash(filepath)
        final_signature = file_signature(filepath)

        if (
            original_hash != final_hash
            or original_signature != final_signature
        ):
            print()
            print(
                "[ERROR] The source log changed "
                "during analysis."
            )
            print(
                "[INFO] Analyze a stable copy "
                "of the log file instead."
            )
            return

        event_summary = summarize_events(events)

        display_file_statistics(
            statistics,
            log_format
        )

        display_events(events)
        display_event_summary(event_summary)

        print()
        print("[INFO] Evaluating security detection rules...")

        findings = analyze_threats(events)

        display_findings(findings)

        statistics["analysis_duration_seconds"] = round(
            time.perf_counter() - start_time,
            4
        )

        report = create_report(
            filepath=filepath,
            log_format=log_format,
            statistics=statistics,
            event_summary=event_summary,
            events=events,
            findings=findings,
            version=VERSION,
            source_sha256=original_hash
        )

        display_report_summary(report)

        if event_summary["recognized_events"] == 0:
            print()
            print(
                "[WARNING] No supported events were "
                "recognized. Interpret results cautiously."
            )

        export_choice = select_export_format()

        if export_choice == "4":
            print("[INFO] Report export skipped.")

        else:
            try:
                exported = export_reports(
                    report,
                    export_choice
                )

                for exported_file in exported:
                    print(
                        f"[SUCCESS] Report saved: "
                        f"{safe_display(exported_file)}"
                    )

            except OSError as error:
                print(
                    f"[ERROR] Report export failed: "
                    f"{safe_display(error)}"
                )

                print(
                    "[INFO] Check the reports directory "
                    "for any successfully written files."
                )

        print()
        print("[SUCCESS] Log analysis completed.")

        print(
            "[NOTICE] Security findings require "
            "further investigation."
        )

    except (OSError, UnicodeError, ValueError) as error:
        print(
            f"[ERROR] Unable to analyze log file: "
            f"{safe_display(error)}"
        )


def main():
    display_banner()

    while True:
        print()
        print("MAIN MENU")
        print("-" * 45)
        print("1. Analyze a security log file")
        print("2. Exit")
        print()

        choice = input(
            "Select an option: "
        ).strip()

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
        print(
            "\n[INFO] LogHawk terminated by user."
        )

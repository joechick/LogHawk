
# LogHawk Reporting Module
# Author: Jennifer Kinsey
# Description: Security analysis report generation

import csv
import json
import hashlib

from pathlib import Path
from datetime import datetime, timezone
from uuid import uuid4

from detection import (
    summarize_findings,
    FAILURE_THRESHOLD,
    SPRAY_THRESHOLD,
    HTTP_THRESHOLD,
    WINDOW_SECONDS
)

PROJECT_DIR = Path(__file__).resolve().parent
REPORT_DIR = PROJECT_DIR / "reports"

DISCLAIMER = (
    "LogHawk findings are heuristic security indicators "
    "requiring further investigation. Findings do not "
    "establish malicious activity or confirm compromise. "
    "An absence of findings does not establish security."
)

CSV_FIELDS = [
    "report_id",
    "generated_utc",
    "tool_version",
    "source_filename",
    "source_sha256",
    "log_format",
    "rule_id",
    "finding",
    "priority",
    "source_ips",
    "usernames",
    "hostnames",
    "request_paths",
    "event_count",
    "first_timestamp",
    "last_timestamp",
    "line_numbers",
    "description",
    "recommendation",
    "disclaimer"
]


def calculate_log_hash(filepath):
    sha256 = hashlib.sha256()

    with Path(filepath).open("rb") as file:
        for chunk in iter(
            lambda: file.read(65536),
            b""
        ):
            sha256.update(chunk)

    return sha256.hexdigest()


def safe_csv_value(value):
    if value is None:
        return ""

    if isinstance(value, list):
        value = "; ".join(
            str(item) for item in value
        )

    if isinstance(value, str):
        stripped = value.lstrip()

        if (
            stripped.startswith(("=", "+", "-", "@"))
            or value.startswith(("\t", "\r", "\n"))
        ):
            return "'" + value

    return value


def create_report(
    filepath,
    log_format,
    statistics,
    event_summary,
    events,
    findings,
    version,
    source_sha256
):
    generated = datetime.now(timezone.utc)

    report_id = (
        generated.strftime("%Y%m%d_%H%M%S_%f")
        + "_"
        + uuid4().hex[:8]
    )

    return {
        "report_id": report_id,
        "tool": "LogHawk",
        "tool_version": version,
        "author": "Jennifer Kinsey",
        "generated_utc": generated.isoformat(),
        "source": {
            "filename": Path(filepath).name,
            "filepath": str(filepath),
            "sha256": source_sha256,
            "log_format": log_format
        },
        "detection_configuration": {
            "failure_threshold": FAILURE_THRESHOLD,
            "spray_threshold": SPRAY_THRESHOLD,
            "http_threshold": HTTP_THRESHOLD,
            "window_seconds": WINDOW_SECONDS
        },
        "file_statistics": statistics,
        "event_summary": event_summary,
        "threat_summary": summarize_findings(findings),
        "findings": findings,
        "events": events,
        "disclaimer": DISCLAIMER,
        "privacy_notice": (
            "This report may contain sensitive log data, "
            "usernames, IP addresses, file paths, and "
            "security event information. Store securely."
        )
    }


def export_json(report):
    REPORT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    filepath = REPORT_DIR / (
        f"loghawk_{report['report_id']}.json"
    )

    with filepath.open(
        "x",
        encoding="utf-8"
    ) as file:
        json.dump(
            report,
            file,
            indent=4,
            ensure_ascii=True
        )

    return filepath


def export_csv(report):
    REPORT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    filepath = REPORT_DIR / (
        f"loghawk_{report['report_id']}.csv"
    )

    common_fields = {
        "report_id": report["report_id"],
        "generated_utc": report["generated_utc"],
        "tool_version": report["tool_version"],
        "source_filename": report["source"]["filename"],
        "source_sha256": report["source"]["sha256"],
        "log_format": report["source"]["log_format"],
        "disclaimer": report["disclaimer"]
    }

    with filepath.open(
        "x",
        encoding="utf-8",
        newline=""
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=CSV_FIELDS
        )

        writer.writeheader()

        for finding in report["findings"]:
            row = {
                **common_fields,
                **finding
            }

            writer.writerow({
                field: safe_csv_value(
                    row.get(field)
                )
                for field in CSV_FIELDS
            })

        if not report["findings"]:
            row = {
                **common_fields,
                "finding": "No detection rules triggered",
                "priority": "NONE",
                "event_count": 0
            }

            writer.writerow({
                field: safe_csv_value(
                    row.get(field)
                )
                for field in CSV_FIELDS
            })

    return filepath


def select_export_format():
    print()
    print("REPORT EXPORT OPTIONS")
    print("-" * 45)
    print("1. Export CSV report")
    print("2. Export JSON report")
    print("3. Export both CSV and JSON")
    print("4. Skip report export")

    while True:
        choice = input(
            "Select an export option: "
        ).strip()

        if choice in ("1", "2", "3", "4"):
            return choice

        print("[ERROR] Invalid export option.")


def export_reports(report, choice):
    exported = []

    if choice in ("1", "3"):
        exported.append(
            export_csv(report)
        )

    if choice in ("2", "3"):
        exported.append(
            export_json(report)
        )

    return exported


def display_report_summary(report):
    summary = report["threat_summary"]

    print()
    print("=" * 65)
    print("SECURITY REPORT SUMMARY".center(65))
    print("=" * 65)

    print(f"Report ID:      {report['report_id']}")
    print(f"Generated UTC:  {report['generated_utc']}")
    print(f"Tool version:   {report['tool_version']}")

    print(
        f"Source SHA-256: "
        f"{report['source']['sha256']}"
    )

    print(
        f"Total findings: "
        f"{summary['total_findings']}"
    )

    print(
        f"High priority:  "
        f"{summary['high_priority']}"
    )

    print(
        f"Medium priority:"
        f" {summary['medium_priority']}"
    )

    print()
    print("[NOTICE] Reports may contain sensitive information.")
    print("[NOTICE] Review reports before sharing or publishing.")

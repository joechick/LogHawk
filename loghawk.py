
# LogHawk
# Author: Jennifer Kinsey
# Version: 0.3.0
# Description: Security Log Analysis and Threat Detection Tool

import re
import ipaddress
import time

from collections import Counter
from pathlib import Path
from datetime import datetime, timezone
from detection import analyze_threats, display_findings

VERSION = "0.3.0"
AUTHOR = "Jennifer Kinsey"

SUPPORTED_FORMATS = {
    "1": "Linux Authentication Log",
    "2": "Apache Access Log"
}

AUTH_PATTERN = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+"
    r"\d{2}:\d{2}:\d{2})\s+"
    r"(?P<hostname>\S+)\s+"
    r"(?P<process>[\w.-]+)"
    r"(?:\[\d+\])?:\s*"
    r"(?P<message>.*)$"
)

SSH_PATTERN = re.compile(
    r"^(?P<outcome>Accepted|Failed)\s+"
    r"(?P<method>\S+)\s+for\s+"
    r"(?:invalid user\s+)?"
    r"(?P<username>\S+)\s+from\s+"
    r"(?P<ip>\S+)\s+port\s+"
    r"(?P<port>\d+)"
    r"(?:\s|$)"
)

SUDO_PATTERN = re.compile(
    r"^(?P<username>[^:]+?)\s*:\s*"
    r"(?P<details>.*)$"
)

APACHE_PATTERN = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+'
    r'\[(?P<timestamp>[^\]]+)\]\s+'
    r'"(?P<request>[^"]*)"\s+'
    r'(?P<status>\d{3})\s+'
    r'(?P<size>\d+|-)'
    r'(?:\s+"(?P<referrer>[^"]*)"'
    r'\s+"(?P<user_agent>[^"]*)")?\s*$'
)


def display_banner():
    print("=" * 65)
    print(f"LOGHAWK v{VERSION}".center(65))
    print("Security Log Analysis Tool".center(65))
    print(f"Developed by {AUTHOR}".center(65))
    print("=" * 65)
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


def validate_ip(value):
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def safe_display(value):
    return "".join(
        character if character.isprintable()
        else repr(character)[1:-1]
        for character in str(value)
    )


def create_event(line_number, raw_line, log_format):
    return {
        "line_number": line_number,
        "log_format": log_format,
        "timestamp": None,
        "timestamp_utc": None,
        "hostname": None,
        "process": None,
        "event_type": "UNRECOGNIZED",
        "source_ip": None,
        "source_port": None,
        "username": None,
        "authentication_method": None,
        "http_method": None,
        "request_path": None,
        "http_status": None,
        "response_bytes": None,
        "message": raw_line
    }


def parse_auth_log(line, line_number):
    event = create_event(
        line_number,
        line,
        "Linux Authentication Log"
    )

    match = AUTH_PATTERN.fullmatch(line)

    if not match:
        event["event_type"] = "MALFORMED"
        return event

    data = match.groupdict()

    event["timestamp"] = data["timestamp"]
    event["hostname"] = data["hostname"]
    event["process"] = data["process"]
    event["message"] = data["message"]

    # Traditional syslog timestamps do not include
    # a year or timezone. Preserve the original value.
    try:
        datetime.strptime(
            "2000 " + data["timestamp"],
            "%Y %b %d %H:%M:%S"
        )
    except ValueError:
        event["event_type"] = "MALFORMED"
        return event

    message = data["message"]

    if data["process"] == "sshd":
        ssh_match = SSH_PATTERN.match(message)

        if ssh_match:
            ssh_data = ssh_match.groupdict()

            source_ip = validate_ip(ssh_data["ip"])
            source_port = int(ssh_data["port"])

            if source_ip is None or not 1 <= source_port <= 65535:
                event["event_type"] = "MALFORMED"
                return event

            event["source_ip"] = source_ip
            event["source_port"] = source_port
            event["username"] = ssh_data["username"]

            event["authentication_method"] = (
                ssh_data["method"]
            )

            if ssh_data["outcome"] == "Accepted":
                event["event_type"] = "AUTH_SUCCESS"
            else:
                event["event_type"] = "AUTH_FAILURE"

            return event

        connection_match = re.match(
            r"^(?:Connection closed by|Disconnected from)"
            r"\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)",
            message
        )

        if connection_match:
            source_ip = validate_ip(
                connection_match.group("ip")
            )

            source_port = int(
                connection_match.group("port")
            )

            if source_ip is None or not 1 <= source_port <= 65535:
                event["event_type"] = "MALFORMED"
                return event

            event["source_ip"] = source_ip
            event["source_port"] = source_port
            event["event_type"] = "CONNECTION_CLOSED"

            return event

    elif data["process"] == "sudo":
        sudo_match = SUDO_PATTERN.match(message)

        if sudo_match:
            event["username"] = (
                sudo_match.group("username").strip()
            )

            details = sudo_match.group("details").lower()

            denied_indicators = (
                "not in sudoers",
                "not allowed",
                "authentication failure",
                "incorrect password"
            )

            if any(
                indicator in details
                for indicator in denied_indicators
            ):
                event["event_type"] = "PRIVILEGE_DENIED"

            elif "command=" in details:
                event["event_type"] = "PRIVILEGE_COMMAND"

            return event

    return event


def parse_apache_log(line, line_number):
    event = create_event(
        line_number,
        line,
        "Apache Access Log"
    )

    match = APACHE_PATTERN.fullmatch(line)

    if not match:
        event["event_type"] = "MALFORMED"
        return event

    data = match.groupdict()

    source_ip = validate_ip(data["ip"])

    if source_ip is None:
        event["event_type"] = "MALFORMED"
        return event

    try:
        timestamp = datetime.strptime(
            data["timestamp"],
            "%d/%b/%Y:%H:%M:%S %z"
        )
    except ValueError:
        event["event_type"] = "MALFORMED"
        return event

    status = int(data["status"])

    if not 100 <= status <= 599:
        event["event_type"] = "MALFORMED"
        return event

    event["source_ip"] = source_ip
    event["timestamp"] = data["timestamp"]

    event["timestamp_utc"] = timestamp.astimezone(
        timezone.utc
    ).isoformat()

    event["http_status"] = status

    if data["size"] != "-":
        event["response_bytes"] = int(data["size"])

    request = data["request"].split()

    if len(request) == 3:
        event["http_method"] = request[0]
        event["request_path"] = request[1]

    elif data["request"] != "-":
        event["event_type"] = "MALFORMED"
        return event

    if status == 401:
        event["event_type"] = "HTTP_UNAUTHORIZED"

    elif status == 403:
        event["event_type"] = "HTTP_FORBIDDEN"

    elif status == 404:
        event["event_type"] = "HTTP_NOT_FOUND"

    elif 500 <= status <= 599:
        event["event_type"] = "HTTP_SERVER_ERROR"

    elif 400 <= status <= 499:
        event["event_type"] = "HTTP_CLIENT_ERROR"

    elif 300 <= status <= 399:
        event["event_type"] = "HTTP_REDIRECT"

    elif 200 <= status <= 299:
        event["event_type"] = "HTTP_SUCCESS"

    else:
        event["event_type"] = "HTTP_INFORMATIONAL"

    return event


def parse_log_file(filepath, log_format):
    events = []
    total_lines = 0
    blank_lines = 0

    start_time = time.perf_counter()

    if log_format == "Linux Authentication Log":
        parser = parse_auth_log

    elif log_format == "Apache Access Log":
        parser = parse_apache_log

    else:
        raise ValueError("Unsupported log format.")

    with filepath.open(
        "r",
        encoding="utf-8",
        errors="strict"
    ) as file:

        for line_number, line in enumerate(file, start=1):
            total_lines += 1
            line = line.rstrip("\r\n")

            if not line.strip():
                blank_lines += 1
                continue

            event = parser(line, line_number)
            events.append(event)

    duration = round(
        time.perf_counter() - start_time,
        4
    )

    metadata = filepath.stat()

    statistics = {
        "filename": filepath.name,
        "filepath": str(filepath),
        "size_bytes": metadata.st_size,
        "modified_utc": datetime.fromtimestamp(
            metadata.st_mtime,
            tz=timezone.utc
        ).isoformat(),
        "total_lines": total_lines,
        "blank_lines": blank_lines,
        "nonempty_lines": total_lines - blank_lines,
        "duration_seconds": duration
    }

    return events, statistics


def summarize_events(events):
    event_counts = Counter(
        event["event_type"]
        for event in events
    )

    ip_counts = Counter(
        event["source_ip"]
        for event in events
        if event["source_ip"]
    )

    username_counts = Counter(
        event["username"]
        for event in events
        if event["username"]
    )

    malformed = event_counts.get("MALFORMED", 0)

    unrecognized = event_counts.get(
        "UNRECOGNIZED", 0
    )

    return {
        "total_events": len(events),
        "recognized_events": (
            len(events) - malformed - unrecognized
        ),
        "malformed_entries": malformed,
        "unrecognized_entries": unrecognized,
        "unique_source_ips": len(ip_counts),
        "unique_usernames": len(username_counts),
        "event_counts": dict(event_counts),
        "ip_counts": dict(ip_counts),
        "username_counts": dict(username_counts)
    }


def display_file_statistics(statistics, log_format):
    print()
    print("=" * 65)
    print("LOG FILE SUMMARY".center(65))
    print("=" * 65)

    print(f"Filename:       {statistics['filename']}")
    print(f"Log format:     {log_format}")
    print(f"File size:      {statistics['size_bytes']:,} bytes")
    print(f"Total lines:    {statistics['total_lines']}")
    print(f"Blank lines:    {statistics['blank_lines']}")
    print(f"Nonempty lines: {statistics['nonempty_lines']}")
    print(
        f"Scan duration:  "
        f"{statistics['duration_seconds']:.4f} seconds"
    )

    print("=" * 65)


def display_events(events):
    print()
    print("=" * 80)
    print("CLASSIFIED SECURITY EVENTS".center(80))
    print("=" * 80)

    print(
        f"{'LINE':<7}"
        f"{'EVENT TYPE':<25}"
        f"{'SOURCE IP':<22}"
        f"USER / STATUS"
    )

    print("-" * 80)

    for event in events:
        source_ip = event["source_ip"] or "-"

        detail = event["username"]

        if detail is None:
            detail = event["http_status"]

        if detail is None:
            detail = "-"

        print(
            f"{event['line_number']:<7}"
            f"{event['event_type']:<25}"
            f"{source_ip:<22}"
            f"{safe_display(detail)}"
        )


def display_event_summary(summary):
    print()
    print("=" * 65)
    print("EVENT ANALYSIS SUMMARY".center(65))
    print("=" * 65)

    print(f"Total events:         {summary['total_events']}")
    print(f"Recognized events:    {summary['recognized_events']}")
    print(f"Malformed entries:    {summary['malformed_entries']}")
    print(f"Unrecognized entries: {summary['unrecognized_entries']}")
    print(f"Unique source IPs:    {summary['unique_source_ips']}")
    print(f"Unique usernames:     {summary['unique_usernames']}")

    print()
    print("EVENT FREQUENCY")
    print("-" * 45)

    for event_type, count in sorted(
        summary["event_counts"].items()
    ):
        print(f"{event_type:<30}: {count}")

    print()
    print("SOURCE IP FREQUENCY")
    print("-" * 45)

    for address, count in sorted(
        summary["ip_counts"].items(),
        key=lambda item: (-item[1], item[0])
    ):
        print(f"{address:<30}: {count}")

    if summary["username_counts"]:
        print()
        print("USERNAME FREQUENCY")
        print("-" * 45)

        for username, count in sorted(
            summary["username_counts"].items(),
            key=lambda item: (-item[1], item[0])
        ):
            print(f"{safe_display(username):<30}: {count}")

    if summary["recognized_events"] == 0:
        print()
        print("[WARNING] No supported events were recognized.")
        print("[INFO] Verify the selected log format.")


def analysis_workflow():
    filepath = get_log_file()

    print(f"[SUCCESS] Valid log file: {filepath}")

    log_format = select_log_format()

    print(f"[SUCCESS] Selected format: {log_format}")
    print("[INFO] Parsing security log entries...")

    try:
        events, statistics = parse_log_file(
            filepath,
            log_format
        )

        summary = summarize_events(events)

        display_file_statistics(
            statistics,
            log_format
        )

        display_events(events)
        display_event_summary(summary)

        print()
        print("[INFO] Evaluating security detection rules...")

        findings = analyze_threats(events)
        display_findings(findings)

        print()
        print("[SUCCESS] Log analysis completed.")
        print(
            "[INFO] Event classifications do not "
            "establish malicious activity."
        )

    except (OSError, UnicodeError, ValueError) as error:
        print(f"[ERROR] Unable to analyze log file: {error}")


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

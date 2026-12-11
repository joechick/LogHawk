
# LogHawk Detection Engine
# Author: Jennifer Kinsey
# Description: Rule-based security event correlation

from collections import defaultdict, Counter
from datetime import datetime, timedelta

FAILURE_THRESHOLD = 5
SPRAY_THRESHOLD = 5
HTTP_THRESHOLD = 5
WINDOW_SECONDS = 300

RULES = {
    "LH001": {
        "name": "Potential Brute Force",
        "priority": "HIGH",
        "description": (
            "Repeated authentication failures targeting "
            "the same account from the same source IP."
        ),
        "recommendation": (
            "Review authentication records, verify account "
            "activity, and evaluate rate limiting and MFA."
        )
    },
    "LH002": {
        "name": "Potential Password Spraying",
        "priority": "HIGH",
        "description": (
            "Authentication failures targeting multiple "
            "distinct accounts from the same source IP."
        ),
        "recommendation": (
            "Review affected accounts, investigate the "
            "source activity, and evaluate MFA coverage."
        )
    },
    "LH003": {
        "name": "Successful Login After Repeated Failures",
        "priority": "HIGH",
        "description": (
            "A successful authentication occurred after "
            "repeated failures for the same account and IP."
        ),
        "recommendation": (
            "Verify the successful session with the account "
            "owner and review subsequent account activity."
        )
    },
    "LH004": {
        "name": "Unauthorized Privilege Escalation Attempt",
        "priority": "MEDIUM",
        "description": (
            "A privilege escalation request was denied."
        ),
        "recommendation": (
            "Review sudo permissions, account activity, "
            "and the context of the denied command."
        )
    },
    "LH005": {
        "name": "Repeated Unauthorized Web Requests",
        "priority": "MEDIUM",
        "description": (
            "Multiple HTTP 401 responses were recorded "
            "for the same source IP."
        ),
        "recommendation": (
            "Review authentication endpoints, access logs, "
            "and applicable rate-limiting controls."
        )
    },
    "LH006": {
        "name": "Repeated Forbidden Web Requests",
        "priority": "MEDIUM",
        "description": (
            "Multiple HTTP 403 responses were recorded "
            "for the same source IP."
        ),
        "recommendation": (
            "Review requested resources, access control "
            "policies, and related security events."
        )
    }
}


def get_event_time(event):
    if event.get("timestamp_utc"):
        try:
            return datetime.fromisoformat(
                event["timestamp_utc"]
            )
        except ValueError:
            return None

    if event.get("timestamp"):
        try:
            # Reference year used only for relative
            # time comparisons within traditional syslog.
            return datetime.strptime(
                "2000 " + event["timestamp"],
                "%Y %b %d %H:%M:%S"
            )
        except ValueError:
            return None

    return None


def create_finding(rule_id, events):
    rule = RULES[rule_id]

    ordered_events = sorted(
        events,
        key=lambda event: event["line_number"]
    )

    source_ips = sorted({
        event["source_ip"]
        for event in events
        if event.get("source_ip")
    })

    usernames = sorted({
        event["username"]
        for event in events
        if event.get("username")
    })

    hostnames = sorted({
        event["hostname"]
        for event in events
        if event.get("hostname")
    })

    request_paths = sorted({
        event["request_path"]
        for event in events
        if event.get("request_path")
    })

    return {
        "rule_id": rule_id,
        "finding": rule["name"],
        "priority": rule["priority"],
        "description": rule["description"],
        "recommendation": rule["recommendation"],
        "source_ips": source_ips,
        "usernames": usernames,
        "hostnames": hostnames,
        "request_paths": request_paths,
        "event_count": len(events),
        "first_timestamp": ordered_events[0]["timestamp"],
        "last_timestamp": ordered_events[-1]["timestamp"],
        "line_numbers": [
            event["line_number"]
            for event in ordered_events
        ]
    }


def find_matching_windows(
    events,
    threshold,
    distinct_field=None
):
    findings = []
    window = []

    ordered_events = sorted(
        [
            (get_event_time(event), event)
            for event in events
            if get_event_time(event) is not None
        ],
        key=lambda item: (
            item[0],
            item[1]["line_number"]
        )
    )

    for timestamp, event in ordered_events:
        cutoff = timestamp - timedelta(
            seconds=WINDOW_SECONDS
        )

        window = [
            (previous_time, previous_event)
            for previous_time, previous_event in window
            if previous_time >= cutoff
        ]

        window.append((timestamp, event))

        if distinct_field:
            count = len({
                item[1].get(distinct_field)
                for item in window
                if item[1].get(distinct_field)
            })
        else:
            count = len(window)

        if count >= threshold:
            findings.append([
                item[1]
                for item in window
            ])

            # Reset the window to reduce duplicate alerts.
            window = []

    return findings


def detect_brute_force(events):
    grouped = defaultdict(list)
    findings = []

    for event in events:
        if (
            event["event_type"] == "AUTH_FAILURE"
            and event.get("source_ip")
            and event.get("username")
        ):
            key = (
                event.get("hostname"),
                event["source_ip"],
                event["username"]
            )

            grouped[key].append(event)

    for group in grouped.values():
        windows = find_matching_windows(
            group,
            FAILURE_THRESHOLD
        )

        for window in windows:
            findings.append(
                create_finding("LH001", window)
            )

    return findings


def detect_password_spraying(events):
    grouped = defaultdict(list)
    findings = []

    for event in events:
        if (
            event["event_type"] == "AUTH_FAILURE"
            and event.get("source_ip")
            and event.get("username")
        ):
            key = (
                event.get("hostname"),
                event["source_ip"]
            )

            grouped[key].append(event)

    for group in grouped.values():
        windows = find_matching_windows(
            group,
            SPRAY_THRESHOLD,
            distinct_field="username"
        )

        for window in windows:
            findings.append(
                create_finding("LH002", window)
            )

    return findings


def detect_success_after_failures(events):
    grouped = defaultdict(list)
    findings = []

    for event in events:
        if (
            event["event_type"] in (
                "AUTH_FAILURE",
                "AUTH_SUCCESS"
            )
            and event.get("source_ip")
            and event.get("username")
            and get_event_time(event) is not None
        ):
            key = (
                event.get("hostname"),
                event["source_ip"],
                event["username"]
            )

            grouped[key].append(event)

    for group in grouped.values():
        failures = []

        ordered_events = sorted(
            group,
            key=lambda event: (
                get_event_time(event),
                event["line_number"]
            )
        )

        for event in ordered_events:
            timestamp = get_event_time(event)

            cutoff = timestamp - timedelta(
                seconds=WINDOW_SECONDS
            )

            failures = [
                failure
                for failure in failures
                if get_event_time(failure) >= cutoff
            ]

            if event["event_type"] == "AUTH_FAILURE":
                failures.append(event)

            elif event["event_type"] == "AUTH_SUCCESS":
                if len(failures) >= FAILURE_THRESHOLD:
                    findings.append(
                        create_finding(
                            "LH003",
                            failures + [event]
                        )
                    )

                failures = []

    return findings


def detect_privilege_escalation(events):
    findings = []

    for event in events:
        if event["event_type"] == "PRIVILEGE_DENIED":
            findings.append(
                create_finding("LH004", [event])
            )

    return findings


def detect_web_access_failures(events):
    grouped = defaultdict(list)
    findings = []

    supported_types = {
        "HTTP_UNAUTHORIZED": "LH005",
        "HTTP_FORBIDDEN": "LH006"
    }

    for event in events:
        if (
            event["event_type"] in supported_types
            and event.get("source_ip")
        ):
            key = (
                event["source_ip"],
                event["event_type"]
            )

            grouped[key].append(event)

    for key, group in grouped.items():
        rule_id = supported_types[key[1]]

        windows = find_matching_windows(
            group,
            HTTP_THRESHOLD
        )

        for window in windows:
            findings.append(
                create_finding(rule_id, window)
            )

    return findings


def analyze_threats(events):
    findings = []

    findings.extend(
        detect_brute_force(events)
    )

    findings.extend(
        detect_password_spraying(events)
    )

    findings.extend(
        detect_success_after_failures(events)
    )

    findings.extend(
        detect_privilege_escalation(events)
    )

    findings.extend(
        detect_web_access_failures(events)
    )

    priority_order = {
        "HIGH": 0,
        "MEDIUM": 1,
        "LOW": 2
    }

    findings.sort(
        key=lambda finding: (
            priority_order.get(
                finding["priority"], 99
            ),
            finding["line_numbers"][0]
        )
    )

    return findings


def summarize_findings(findings):
    priority_counts = Counter(
        finding["priority"]
        for finding in findings
    )

    rule_counts = Counter(
        finding["rule_id"]
        for finding in findings
    )

    suspicious_ips = sorted({
        address
        for finding in findings
        for address in finding["source_ips"]
    })

    affected_accounts = sorted({
        username
        for finding in findings
        for username in finding["usernames"]
    })

    flagged_lines = {
        line
        for finding in findings
        for line in finding["line_numbers"]
    }

    return {
        "total_findings": len(findings),
        "high_priority": priority_counts.get("HIGH", 0),
        "medium_priority": priority_counts.get("MEDIUM", 0),
        "low_priority": priority_counts.get("LOW", 0),
        "suspicious_ips": suspicious_ips,
        "affected_accounts": affected_accounts,
        "unique_flagged_events": len(flagged_lines),
        "rule_counts": dict(rule_counts)
    }


def safe_text(value):
    return "".join(
        character if character.isprintable()
        else repr(character)[1:-1]
        for character in str(value)
    )


def display_findings(findings):
    print()
    print("=" * 70)
    print("SECURITY FINDINGS".center(70))
    print("=" * 70)

    if not findings:
        print("No configured detection rules were triggered.")
        print("This does not establish that the log is safe.")
        return

    for number, finding in enumerate(findings, start=1):
        print()
        print(
            f"FINDING {number}: "
            f"{finding['finding']}"
        )
        print("-" * 70)

        print(f"Rule ID:     {finding['rule_id']}")
        print(f"Priority:    {finding['priority']}")

        addresses = ", ".join(
            finding["source_ips"]
        ) or "Not available"

        accounts = ", ".join(
            finding["usernames"]
        ) or "Not available"

        print(f"Source IP:   {safe_text(addresses)}")
        print(f"Accounts:    {safe_text(accounts)}")
        print(f"Events:      {finding['event_count']}")

        print(
            f"First event: "
            f"{safe_text(finding['first_timestamp'])}"
        )

        print(
            f"Last event:  "
            f"{safe_text(finding['last_timestamp'])}"
        )

        print(
            "Log lines:   "
            + ", ".join(
                str(line)
                for line in finding["line_numbers"]
            )
        )

        print()
        print(
            f"Assessment: {finding['description']}"
        )

        print(
            f"Recommendation: "
            f"{finding['recommendation']}"
        )

    summary = summarize_findings(findings)

    print()
    print("=" * 70)
    print("THREAT ASSESSMENT SUMMARY".center(70))
    print("=" * 70)

    print(
        f"Total findings:        "
        f"{summary['total_findings']}"
    )

    print(
        f"High priority:         "
        f"{summary['high_priority']}"
    )

    print(
        f"Medium priority:       "
        f"{summary['medium_priority']}"
    )

    print(
        f"Low priority:          "
        f"{summary['low_priority']}"
    )

    print(
        f"Unique flagged events: "
        f"{summary['unique_flagged_events']}"
    )

    print(
        f"Flagged source IPs:     "
        f"{len(summary['suspicious_ips'])}"
    )

    print(
        f"Affected accounts:     "
        f"{len(summary['affected_accounts'])}"
    )

    print()
    print(
        "[NOTICE] Findings are heuristic indicators "
        "requiring further investigation."
    )

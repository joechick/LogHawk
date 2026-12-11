
# LogHawk Automated Test Suite
# Author: Jennifer Kinsey
# Description: Unit and integration testing

import csv
import json
import hashlib
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch

from loghawk import (
    validate_ip,
    parse_auth_log,
    parse_apache_log,
    parse_log_file,
    summarize_events
)

from detection import (
    analyze_threats,
    summarize_findings,
    detect_brute_force,
    detect_password_spraying,
    detect_success_after_failures,
    detect_privilege_escalation,
    detect_web_access_failures
)

from reporting import (
    calculate_log_hash,
    safe_csv_value,
    create_report,
    export_csv,
    export_json,
    export_reports
)


def make_auth_event(
    line_number,
    username="root",
    address="192.0.2.10",
    outcome="Failed",
    minute=0,
    second=0,
    hostname="server01"
):
    line = (
        f"Dec 11 08:{minute:02d}:{second:02d} "
        f"{hostname} sshd[1001]: "
        f"{outcome} password for {username} "
        f"from {address} port 51001 ssh2"
    )

    return parse_auth_log(line, line_number)


def make_web_event(
    line_number,
    status=403,
    address="198.51.100.10",
    minute=0,
    second=0
):
    line = (
        f'{address} - - '
        f'[11/Dec/2026:09:{minute:02d}:{second:02d} +0000] '
        f'"GET /admin HTTP/1.1" {status} 512 "-" "TestClient"'
    )

    return parse_apache_log(line, line_number)


class TestIPValidation(unittest.TestCase):

    def test_valid_ipv4(self):
        self.assertEqual(
            validate_ip("192.0.2.10"),
            "192.0.2.10"
        )

    def test_valid_ipv6(self):
        self.assertEqual(
            validate_ip("2001:db8::1"),
            "2001:db8::1"
        )

    def test_invalid_ip(self):
        self.assertIsNone(
            validate_ip("999.999.999.999")
        )


class TestAuthenticationParsing(unittest.TestCase):

    def test_failed_authentication(self):
        event = make_auth_event(1)

        self.assertEqual(
            event["event_type"],
            "AUTH_FAILURE"
        )

        self.assertEqual(
            event["username"],
            "root"
        )

    def test_successful_authentication(self):
        event = make_auth_event(
            1,
            outcome="Accepted"
        )

        self.assertEqual(
            event["event_type"],
            "AUTH_SUCCESS"
        )

    def test_invalid_user(self):
        event = parse_auth_log(
            "Dec 11 08:00:01 server01 sshd[1001]: "
            "Failed password for invalid user guest "
            "from 192.0.2.10 port 51001 ssh2",
            1
        )

        self.assertEqual(
            event["username"],
            "guest"
        )

        self.assertEqual(
            event["event_type"],
            "AUTH_FAILURE"
        )

    def test_invalid_source_ip(self):
        event = make_auth_event(
            1,
            address="999.999.999.999"
        )

        self.assertEqual(
            event["event_type"],
            "MALFORMED"
        )

    def test_malformed_authentication_entry(self):
        event = parse_auth_log(
            "Invalid log entry",
            1
        )

        self.assertEqual(
            event["event_type"],
            "MALFORMED"
        )

    def test_unrecognized_authentication_entry(self):
        event = parse_auth_log(
            "Dec 11 08:00:01 server01 example: "
            "Unsupported event",
            1
        )

        self.assertEqual(
            event["event_type"],
            "UNRECOGNIZED"
        )

    def test_privilege_denied(self):
        event = parse_auth_log(
            "Dec 11 08:00:01 server01 sudo: "
            "guest : user NOT in sudoers ; "
            "USER=root ; COMMAND=/usr/bin/id",
            1
        )

        self.assertEqual(
            event["event_type"],
            "PRIVILEGE_DENIED"
        )

    def test_privilege_command(self):
        event = parse_auth_log(
            "Dec 11 08:00:01 server01 sudo: "
            "admin : USER=root ; "
            "COMMAND=/usr/bin/id",
            1
        )

        self.assertEqual(
            event["event_type"],
            "PRIVILEGE_COMMAND"
        )


class TestApacheParsing(unittest.TestCase):

    def test_http_success(self):
        event = make_web_event(1, status=200)

        self.assertEqual(
            event["event_type"],
            "HTTP_SUCCESS"
        )

    def test_http_unauthorized(self):
        event = make_web_event(1, status=401)

        self.assertEqual(
            event["event_type"],
            "HTTP_UNAUTHORIZED"
        )

    def test_http_forbidden(self):
        event = make_web_event(1, status=403)

        self.assertEqual(
            event["event_type"],
            "HTTP_FORBIDDEN"
        )

    def test_http_not_found(self):
        event = make_web_event(1, status=404)

        self.assertEqual(
            event["event_type"],
            "HTTP_NOT_FOUND"
        )

    def test_http_server_error(self):
        event = make_web_event(1, status=500)

        self.assertEqual(
            event["event_type"],
            "HTTP_SERVER_ERROR"
        )

    def test_malformed_web_entry(self):
        event = parse_apache_log(
            "Invalid Apache log",
            1
        )

        self.assertEqual(
            event["event_type"],
            "MALFORMED"
        )

    def test_invalid_http_status(self):
        event = make_web_event(1, status=999)

        self.assertEqual(
            event["event_type"],
            "MALFORMED"
        )

    def test_timestamp_conversion(self):
        event = parse_apache_log(
            '192.0.2.10 - - '
            '[11/Dec/2026:09:00:01 +0200] '
            '"GET / HTTP/1.1" 200 512',
            1
        )

        self.assertEqual(
            event["timestamp_utc"],
            "2026-12-11T07:00:01+00:00"
        )


class TestThreatDetection(unittest.TestCase):

    def test_brute_force_detection(self):
        events = [
            make_auth_event(i + 1, second=i)
            for i in range(5)
        ]

        findings = detect_brute_force(events)

        self.assertEqual(len(findings), 1)
        self.assertEqual(
            findings[0]["rule_id"],
            "LH001"
        )

    def test_below_failure_threshold(self):
        events = [
            make_auth_event(i + 1, second=i)
            for i in range(4)
        ]

        self.assertEqual(
            detect_brute_force(events),
            []
        )

    def test_failures_outside_time_window(self):
        events = [
            make_auth_event(i + 1, minute=i * 6)
            for i in range(5)
        ]

        self.assertEqual(
            detect_brute_force(events),
            []
        )

    def test_different_source_ips(self):
        events = [
            make_auth_event(
                i + 1,
                address=f"192.0.2.{i + 1}"
            )
            for i in range(5)
        ]

        self.assertEqual(
            detect_brute_force(events),
            []
        )

    def test_different_hostnames(self):
        events = [
            make_auth_event(
                i + 1,
                hostname=f"server{i + 1}"
            )
            for i in range(5)
        ]

        self.assertEqual(
            detect_brute_force(events),
            []
        )

    def test_password_spraying(self):
        events = [
            make_auth_event(
                i + 1,
                username=f"user{i + 1}",
                second=i
            )
            for i in range(5)
        ]

        findings = detect_password_spraying(events)

        self.assertEqual(len(findings), 1)
        self.assertEqual(
            findings[0]["rule_id"],
            "LH002"
        )

    def test_repeated_account_not_spraying(self):
        events = [
            make_auth_event(i + 1, second=i)
            for i in range(5)
        ]

        self.assertEqual(
            detect_password_spraying(events),
            []
        )

    def test_success_after_failures(self):
        events = [
            make_auth_event(i + 1, second=i)
            for i in range(5)
        ]

        events.append(
            make_auth_event(
                6,
                outcome="Accepted",
                second=10
            )
        )

        findings = detect_success_after_failures(events)

        self.assertEqual(len(findings), 1)
        self.assertEqual(
            findings[0]["rule_id"],
            "LH003"
        )

    def test_success_outside_time_window(self):
        events = [
            make_auth_event(i + 1, second=i)
            for i in range(5)
        ]

        events.append(
            make_auth_event(
                6,
                outcome="Accepted",
                minute=10
            )
        )

        self.assertEqual(
            detect_success_after_failures(events),
            []
        )

    def test_privilege_escalation_detection(self):
        event = parse_auth_log(
            "Dec 11 08:00:01 server01 sudo: "
            "guest : user NOT in sudoers",
            1
        )

        findings = detect_privilege_escalation([event])

        self.assertEqual(len(findings), 1)
        self.assertEqual(
            findings[0]["rule_id"],
            "LH004"
        )

    def test_repeated_unauthorized_requests(self):
        events = [
            make_web_event(
                i + 1,
                status=401,
                second=i
            )
            for i in range(5)
        ]

        findings = detect_web_access_failures(events)

        self.assertEqual(len(findings), 1)
        self.assertEqual(
            findings[0]["rule_id"],
            "LH005"
        )

    def test_repeated_forbidden_requests(self):
        events = [
            make_web_event(
                i + 1,
                status=403,
                second=i
            )
            for i in range(5)
        ]

        findings = detect_web_access_failures(events)

        self.assertEqual(len(findings), 1)
        self.assertEqual(
            findings[0]["rule_id"],
            "LH006"
        )

    def test_normal_activity(self):
        events = [
            make_auth_event(
                1,
                outcome="Accepted"
            )
        ]

        self.assertEqual(
            analyze_threats(events),
            []
        )

    def test_unique_flagged_event_count(self):
        events = [
            make_auth_event(i + 1, second=i)
            for i in range(5)
        ]

        events.append(
            make_auth_event(
                6,
                outcome="Accepted",
                second=10
            )
        )

        summary = summarize_findings(
            analyze_threats(events)
        )

        self.assertEqual(
            summary["total_findings"],
            2
        )

        self.assertEqual(
            summary["unique_flagged_events"],
            6
        )


class TestReporting(unittest.TestCase):

    def setUp(self):
        self.temp_directory = tempfile.TemporaryDirectory()

        self.directory = Path(
            self.temp_directory.name
        )

        self.source = self.directory / "test.log"

        self.source.write_text(
            "Synthetic security log",
            encoding="utf-8"
        )

        self.report_directory = (
            self.directory / "reports"
        )

        self.report_patch = patch(
            "reporting.REPORT_DIR",
            self.report_directory
        )

        self.report_patch.start()

        self.events = [
            make_auth_event(i + 1, second=i)
            for i in range(5)
        ]

        self.findings = analyze_threats(
            self.events
        )

        self.report = create_report(
            filepath=self.source,
            log_format="Linux Authentication Log",
            statistics={"total_lines": 5},
            event_summary=summarize_events(
                self.events
            ),
            events=self.events,
            findings=self.findings,
            version="0.4.0",
            source_sha256=calculate_log_hash(
                self.source
            )
        )

    def tearDown(self):
        self.report_patch.stop()
        self.temp_directory.cleanup()

    def test_source_hash(self):
        expected = hashlib.sha256(
            b"Synthetic security log"
        ).hexdigest()

        self.assertEqual(
            calculate_log_hash(self.source),
            expected
        )

    def test_hash_changes_after_modification(self):
        original = calculate_log_hash(
            self.source
        )

        self.source.write_text(
            "Modified synthetic log",
            encoding="utf-8"
        )

        self.assertNotEqual(
            original,
            calculate_log_hash(self.source)
        )

    def test_csv_formula_mitigation(self):
        self.assertEqual(
            safe_csv_value("=1+1"),
            "'=1+1"
        )

    def test_csv_normal_value(self):
        self.assertEqual(
            safe_csv_value("Normal value"),
            "Normal value"
        )

    def test_json_report(self):
        filepath = export_json(self.report)

        with filepath.open(
            encoding="utf-8"
        ) as file:
            data = json.load(file)

        self.assertEqual(
            data["tool"],
            "LogHawk"
        )

        self.assertEqual(
            len(data["findings"]),
            1
        )

        self.assertEqual(
            len(data["events"]),
            5
        )

    def test_csv_report(self):
        filepath = export_csv(self.report)

        with filepath.open(
            encoding="utf-8",
            newline=""
        ) as file:
            rows = list(csv.DictReader(file))

        self.assertEqual(len(rows), 1)
        self.assertEqual(
            rows[0]["rule_id"],
            "LH001"
        )

    def test_empty_findings_report(self):
        self.report["findings"] = []

        filepath = export_csv(self.report)

        with filepath.open(
            encoding="utf-8",
            newline=""
        ) as file:
            rows = list(csv.DictReader(file))

        self.assertEqual(
            rows[0]["priority"],
            "NONE"
        )

    def test_export_both_formats(self):
        files = export_reports(
            self.report,
            "3"
        )

        self.assertEqual(len(files), 2)

        self.assertEqual(
            {file.suffix for file in files},
            {".csv", ".json"}
        )


class TestIntegration(unittest.TestCase):

    def test_complete_analysis_workflow(self):
        with tempfile.TemporaryDirectory() as directory:
            filepath = Path(directory) / "auth.log"

            lines = [
                (
                    f"Dec 11 08:00:{i:02d} "
                    "server01 sshd[1001]: "
                    "Failed password for root "
                    "from 192.0.2.10 port 51001 ssh2"
                )
                for i in range(5)
            ]

            lines.append(
                "Dec 11 08:00:10 server01 sshd[1001]: "
                "Accepted password for root "
                "from 192.0.2.10 port 51001 ssh2"
            )

            filepath.write_text(
                "\n".join(lines) + "\n",
                encoding="utf-8"
            )

            events, statistics = parse_log_file(
                filepath,
                "Linux Authentication Log"
            )

            event_summary = summarize_events(events)
            findings = analyze_threats(events)

            self.assertEqual(
                statistics["total_lines"],
                6
            )

            self.assertEqual(
                event_summary["recognized_events"],
                6
            )

            self.assertEqual(
                len(findings),
                2
            )

            report = create_report(
                filepath=filepath,
                log_format="Linux Authentication Log",
                statistics=statistics,
                event_summary=event_summary,
                events=events,
                findings=findings,
                version="0.4.0",
                source_sha256=calculate_log_hash(
                    filepath
                )
            )

            with patch(
                "reporting.REPORT_DIR",
                Path(directory) / "reports"
            ):
                files = export_reports(report, "3")

            self.assertEqual(len(files), 2)

            for file in files:
                self.assertTrue(file.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)

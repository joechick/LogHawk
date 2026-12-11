
# LogHawk

A Python-based security log analysis and threat detection tool designed for defensive cybersecurity, digital forensics, and security investigations.

**Author:** Jennifer Kinsey  
**Version:** 1.0.0  
**Language:** Python  
**Dependencies:** Python Standard Library  
**License:** MIT

## Project Overview

LogHawk analyzes security log files to identify potentially suspicious activity through structured event classification, rule-based detection, and temporal event correlation.

The application extracts security-relevant information from Linux authentication logs and Apache access logs, identifies suspicious activity patterns, assigns security review priorities, and generates detailed CSV and JSON reports.

The project demonstrates practical applications of cybersecurity investigations, log analysis, digital forensics, threat detection, cryptographic hashing, and automated software testing.

## Features

- Interactive command-line interface
- Log file validation
- Linux authentication log parsing
- Apache access log parsing
- Regular expression-based event extraction
- IPv4 and IPv6 address validation
- Timestamp extraction and UTC conversion where supported
- Authentication event classification
- Privilege escalation event classification
- HTTP status code classification
- Malformed and unrecognized entry detection
- Event frequency analysis
- Source IP frequency analysis
- Username frequency analysis
- Temporal security event correlation
- Six rule-based security detections
- Security review priorities
- Defensive security recommendations
- SHA-256 source log fingerprinting
- Source file modification checks
- CSV and JSON report generation
- CSV formula injection mitigation
- Automated unit and integration testing

## Requirements

- Python 3.10 or later
- Terminal or command-line environment

No third-party Python packages are required.

The application was developed and tested in GitHub Codespaces.

## Usage

Launch LogHawk from the project directory:

    python main.py

The application provides the following menu:

    1. Analyze a security log file
    2. Exit

### Analyzing a Log File

1. Select option 1.
2. Enter the path to the security log file.
3. Select the appropriate log format.
4. Review the classified security events.
5. Review event frequency statistics.
6. Review security findings and recommendations.
7. Select a report export format.

### Supported Log Formats

- Traditional Linux authentication logs containing supported SSH and sudo events
- Apache Common and Combined-style access logs

LogHawk identifies unsupported and malformed entries rather than assuming all log entries are valid.

## Detection Rules

| Rule ID | Detection | Priority |
| --- | --- | --- |
| LH001 | Potential Brute Force | HIGH |
| LH002 | Potential Password Spraying | HIGH |
| LH003 | Successful Login After Repeated Failures | HIGH |
| LH004 | Unauthorized Privilege Escalation Attempt | MEDIUM |
| LH005 | Repeated Unauthorized Web Requests | MEDIUM |
| LH006 | Repeated Forbidden Web Requests | MEDIUM |

### Detection Configuration

Default detection thresholds include:

- Five authentication failures targeting the same account, hostname, and source IP within five minutes
- Authentication failures targeting five distinct accounts on the same hostname from the same source IP within five minutes
- Successful authentication following five failures for the same account, hostname, and source IP within five minutes
- Denied sudo activity
- Five HTTP 401 responses from the same source IP within five minutes
- Five HTTP 403 responses from the same source IP within five minutes

Detection thresholds can be adjusted in detection.py.

Findings are heuristic indicators requiring further investigation and do not establish malicious activity.

## Event Classification

LogHawk classifies supported events into categories including:

- AUTH_SUCCESS
- AUTH_FAILURE
- CONNECTION_CLOSED
- PRIVILEGE_COMMAND
- PRIVILEGE_DENIED
- HTTP_SUCCESS
- HTTP_UNAUTHORIZED
- HTTP_FORBIDDEN
- HTTP_NOT_FOUND
- HTTP_SERVER_ERROR
- HTTP_CLIENT_ERROR
- HTTP_REDIRECT
- HTTP_INFORMATIONAL
- MALFORMED
- UNRECOGNIZED

## Example Authentication Analysis

Controlled testing with synthetic authentication logs produced the following expected results:

| Metric | Result |
| --- | --- |
| Total log entries | 18 |
| Recognized events | 17 |
| Malformed entries | 1 |
| Security findings | 4 |
| High-priority findings | 3 |
| Medium-priority findings | 1 |
| Unique flagged events | 12 |
| Flagged source IPs | 2 |

## Example Apache Access Log Analysis

| Metric | Result |
| --- | --- |
| Total log entries | 16 |
| Recognized events | 15 |
| Malformed entries | 1 |
| Security findings | 2 |
| High-priority findings | 0 |
| Medium-priority findings | 2 |
| Unique flagged events | 10 |
| Flagged source IPs | 2 |

All sample security data is synthetic and uses IP address ranges reserved for documentation.

## Source Log Integrity

LogHawk calculates SHA-256 fingerprints before and after parsing a source log file.

File attributes are also compared to help detect changes during analysis.

If a source file changes during this process, the application aborts the analysis and recommends using a stable copy of the log file.

These checks help support source integrity assessment but do not replace forensic acquisition, cryptographic authentication, or formal chain-of-custody procedures.

## Security Reporting

LogHawk supports CSV and JSON report generation.

### CSV Reports

CSV reports contain security findings, including:

- Report identification
- Source log filename
- SHA-256 source fingerprint
- Detection rule identification
- Security review priority
- Source IP addresses
- Affected accounts
- Hostnames
- Request paths
- Event counts
- Relevant timestamps
- Source log line numbers
- Security assessments
- Defensive recommendations

### JSON Reports

JSON reports additionally contain:

- Classified security events
- File statistics
- Event frequency statistics
- Detection configuration
- Threat assessment summaries
- Security findings
- Privacy and security notices

Reports are generated with unique timestamped filenames and stored in the reports directory.

## Sample Reports

The following reports demonstrate LogHawk using synthetic security logs:

- [Authentication CSV Report](examples/sample_auth_report.csv)
- [Authentication JSON Report](examples/sample_auth_report.json)
- [Apache CSV Report](examples/sample_access_report.csv)
- [Apache JSON Report](examples/sample_access_report.json)
- [Automated Testing Evidence](examples/test_results.txt)

Sample reports were generated during version 0.4.0 development.

## Automated Testing

LogHawk includes 42 automated unit and integration tests.

| Test Category | Number of Tests |
| --- | --- |
| IP address validation | 3 |
| Linux authentication parsing | 8 |
| Apache access log parsing | 8 |
| Threat detection | 14 |
| Security reporting | 8 |
| Integration testing | 1 |
| Total | 42 |

Run the complete automated test suite:

    python -m unittest discover -v

Automated tests use synthetic data and temporary directories.

Tests evaluate normal activity, suspicious activity, malformed entries, detection thresholds, time-based correlation, source fingerprinting, report generation, and integration between application components.

## Project Architecture

LogHawk uses a modular architecture.

| Module | Purpose |
| --- | --- |
| main.py | Current application launcher and analysis workflow |
| loghawk.py | Log validation, parsing, classification, and statistics |
| detection.py | Rule-based detection and event correlation |
| reporting.py | Source fingerprinting and security report generation |
| test_loghawk.py | Automated unit and integration tests |

## Project Structure

    LogHawk/
    |-- main.py
    |-- loghawk.py
    |-- detection.py
    |-- reporting.py
    |-- test_loghawk.py
    |-- README.md
    |-- LICENSE
    |-- .gitignore
    |-- examples/
    |   |-- sample_auth_report.csv
    |   |-- sample_auth_report.json
    |   |-- sample_access_report.csv
    |   |-- sample_access_report.json
    |   |-- test_results.txt

Local security logs and automatically generated reports are excluded from version control.

## Technical Concepts

This project demonstrates:

- Security log analysis
- Cybersecurity investigations
- Digital forensics
- Security event classification
- Threat detection
- Temporal event correlation
- Authentication security
- Access control analysis
- Regular expressions
- Cryptographic hashing
- Structured data extraction
- Automated security reporting
- Defensive security assessments
- Modular software architecture
- Exception handling
- Unit and integration testing
- Version control

## Current Limitations

- LogHawk performs offline, on-demand analysis rather than continuous monitoring.
- Detection rules are heuristic and may generate false positives or false negatives.
- Only supported log formats and event patterns are recognized.
- Traditional Linux timestamps do not contain year or timezone information.
- Linux event correlation across calendar-year boundaries is not supported.
- Detection windows are reset after threshold-based findings to reduce duplicate alerts.
- Parsed events are stored in memory, limiting scalability for very large logs.
- Source integrity checks do not provide an atomic forensic snapshot.
- CSV formula injection mitigation does not guarantee safety in every spreadsheet application.
- The application is not intended to replace enterprise SIEM platforms or forensic acquisition tools.

## Potential Future Enhancements

- Windows Event Log support
- Additional Linux log formats
- Additional web server log formats
- Configurable detection policies
- Distributed authentication attack detection
- Web attack pattern detection
- Continuous log monitoring
- Historical security event correlation
- HTML security dashboards
- Automated security notifications
- Graphical user interface
- Large-scale log processing
- Expanded automated testing

## Ethical Use

LogHawk is intended for authorized defensive cybersecurity, digital forensics, security auditing, and educational purposes.

Users should only analyze security logs they own or have permission to examine.

Security logs and generated reports may contain sensitive information and should be handled and stored securely.

## Author

Jennifer Kinsey

## License

LogHawk is licensed under the MIT License.

See the [LICENSE](LICENSE) file for details.

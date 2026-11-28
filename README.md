# Wazuh Alert Automation and Enrichment

## 1. Project Overview

This project implements an automated security alert analysis and notification system based on Wazuh alerts.

The application processes Wazuh alerts stored in JSON format, extracts relevant security information, groups events by source IP address, performs simulated alert enrichment, and identifies suspicious activity based on configurable detection thresholds.

It also generates structured reports in CSV and JSON formats and sends notifications through the console and an optional webhook endpoint.

## 2. Project Objectives

The main objectives are:

- Automate the processing of Wazuh security alerts.
- Extract relevant information from security events.
- Group alerts by source IP address and time window.
- Identify potentially suspicious IP addresses.
- Enrich alerts with simulated reputation information.
- Generate CSV and JSON reports.
- Send security notifications through the console and webhooks.

## 3. System Architecture

The application follows a modular architecture:

| Module | Description |
|---|---|
| `main.py` | Main application and execution controller |
| `parser.py` | Parses and extracts information from JSON alerts |
| `aggregator.py` | Groups alerts by source IP and time window |
| `enrichment.py` | Performs simulated alert enrichment |
| `reporter.py` | Generates CSV and JSON reports |
| `notifier.py` | Handles console and webhook notifications |

### Processing Workflow

1. Load Wazuh alerts from a JSON file.
2. Parse and extract relevant information.
3. Identify alerts containing source IP addresses.
4. Aggregate events by IP address and time window.
5. Apply simulated enrichment.
6. Evaluate detection thresholds.
7. Generate CSV and JSON reports.
8. Send notifications for suspicious activity.

## 4. Technologies Used

- **Wazuh:** Security monitoring and alert generation.
- **Python 3:** Application development.
- **JSON:** Alert input and structured data exchange.
- **CSV:** Report generation.
- **Webhook:** External notification mechanism.
- **Linux (Kali Linux):** Development and testing environment.

## 5. Project Structure

```text
tp_alertes_wazuh/
│
├── main.py
├── parser.py
├── aggregator.py
├── enrichment.py
├── reporter.py
├── notifier.py
│
├── alerts_sample.json
├── requirements.txt
├── README.md
│
└── reports/
    ├── alert_summary_*.json
    └── alert_summary_*.csv
```

## 6. Installation

### Prerequisites

- Linux environment (Kali Linux recommended).
- Python 3 installed.
- Wazuh alerts exported in JSON format.

### Clone or obtain the project

Navigate to the project directory:

```bash
cd ~/tp_alertes_wazuh
```

### Create a virtual environment

```bash
python3 -m venv venv
```

### Activate the virtual environment

```bash
source venv/bin/activate
```

### Install dependencies

```bash
pip install -r requirements.txt
```

Note: Add the external Python packages required by the application to `requirements.txt` before installation.

## 7. Application Execution

The application accepts several command-line arguments.

### Display available options

```bash
python3 main.py --help
```

### Basic execution

```bash
python3 main.py -i alerts_sample.json
```

### Execution with a custom aggregation window

```bash
python3 main.py -i alerts_sample.json -w 60
```

### Execution with a custom detection threshold

```bash
python3 main.py -i alerts_sample.json -t 5
```

### Execution with webhook notifications

```bash
python3 main.py -i alerts_sample.json \
-t 5 \
--webhook "YOUR_WEBHOOK_URL"
```

### Available Parameters

| Parameter | Description | Default |
|---|---|---|
| `-i`, `--input` | Input JSON alert file | Required |
| `-w`, `--window` | Aggregation time window in minutes | 60 |
| `-t`, `--threshold` | Minimum number of events to trigger an alert | Application-defined |
| `--webhook` | Optional webhook URL | None |
| `-h`, `--help` | Display help information | — |

## 8. Alert Enrichment

The application performs simulated enrichment to provide additional context about detected IP addresses.

The enrichment results include:

- IP reputation classification.
- Enrichment score.
- Enrichment status.
- Associated security events.

**Important:** The enrichment mechanism is simulated for demonstration purposes. It does not represent a real external threat-intelligence verification.

## 9. Report Generation

The application automatically generates two report formats.

### JSON Report

Contains structured information about detected suspicious IP addresses, including:

- Source IP address.
- Detection period.
- Event count.
- Maximum severity.
- Affected hosts.
- Triggered rules.
- Reputation.
- Enrichment score.

### CSV Report

Provides the same detection information in a tabular format suitable for further analysis.

Generated reports are stored in the `reports/` directory.

## 10. Webhook Notifications

The application supports optional webhook notifications.

When suspicious activity meets the configured detection threshold, the application sends a JSON payload to the specified webhook endpoint.

The notification includes:

- Detection source.
- Configured threshold.
- Number of suspicious IP addresses.
- IP address details.
- Event count.
- Maximum severity.
- Affected hosts.
- Triggered rules.
- Detection period.

Webhook delivery was tested successfully using Webhook.site, with an HTTP 200 response and a received POST request containing the expected alert information.

## 11. Test Results

During testing, the application processed a sample dataset with the following results:

| Metric | Result |
|---|---:|
| Loaded alerts | 138 |
| Alerts containing source IPs | 10 |
| IP groups created | 1 |
| Suspicious IP detected | 1 |
| Detected source IP | 192.168.199.129 |
| Event count | 10 |
| Maximum severity | 10 |
| Triggered rules | 5 |
| JSON report | Generated |
| CSV report | Generated |
| Webhook response | HTTP 200 |

The detected IP address exceeded the configured threshold of five events, triggering a security notification.

## 12. Limitations and Future Improvements

### Current Limitations

- Alert enrichment is simulated rather than connected to a real threat-intelligence service.
- Analysis depends on the availability and structure of the input JSON alert file.
- The detection threshold is based on event counts and does not independently establish malicious activity.
- Security alerts require human validation before taking action.

### Future Improvements

- Integrate real threat-intelligence APIs.
- Add automated alert prioritization.
- Develop a graphical dashboard.
- Implement advanced correlation rules.
- Integrate additional notification channels.
- Improve detection accuracy through contextual analysis.

## 13. Conclusion

This project demonstrates how Python can be used to automate important stages of security alert management using Wazuh data.

By combining JSON parsing, event aggregation, simulated enrichment, report generation, and webhook notifications, the application provides a modular approach to security alert analysis.

The project also highlights the importance of automation in security operations while maintaining human validation as an essential part of incident analysis.

---

**Project:** Wazuh Alert Automation and Enrichment  
**Environment:** Kali Linux / Python 3  
**Purpose:** Academic Cybersecurity Practical Work (TP)

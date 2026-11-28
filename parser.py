import json
from pathlib import Path


def load_alerts(filepath: str) -> list:
    """
    Load Wazuh alerts from JSON or NDJSON file.
    """
    path = Path(filepath)

    if not path.exists():
        raise FileNotFoundError(f"File not found: {filepath}")

    content = path.read_text(encoding="utf-8").strip()

    if not content:
        return []

    try:
        data = json.loads(content)
        return data if isinstance(data, list) else [data]

    except json.JSONDecodeError:
        alerts = []

        for line_number, line in enumerate(content.splitlines(), 1):
            line = line.strip()

            if not line:
                continue

            try:
                alerts.append(json.loads(line))
            except json.JSONDecodeError:
                print(f"[WARNING] Invalid JSON at line {line_number}")

        return alerts


def extract_fields(alert: dict) -> dict:
    """
    Extract important fields from a Wazuh alert.
    """

    rule = alert.get("rule") or {}
    agent = alert.get("agent") or {}
    data = alert.get("data") or {}

    return {
        "timestamp": alert.get("timestamp"),
        "rule_id": rule.get("id"),
        "severity": rule.get("level"),
        "description": rule.get("description"),
        "host": agent.get("name"),
        "agent_ip": agent.get("ip"),
        "src_ip": data.get("srcip") or data.get("src_ip"),
        "src_user": data.get("srcuser") or data.get("src_user")
    }

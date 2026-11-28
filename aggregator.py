from collections import defaultdict
from datetime import datetime


def group_by_ip_and_period(
    events: list,
    window_minutes: int = 60
) -> list:
    """
    Group Wazuh events by source IP and time window.

    Calculate:
    - Number of events
    - Maximum severity
    - Affected hosts
    - Triggered rules
    """

    if window_minutes <= 0 or window_minutes > 60:
        raise ValueError("Window must be between 1 and 60 minutes.")

    groups = defaultdict(list)

    for event in events:

        src_ip = event.get("src_ip")
        timestamp = event.get("timestamp")

        # Ignore events without source IP or timestamp
        if not src_ip or not timestamp:
            continue

        try:
            ts = datetime.fromisoformat(
                timestamp.replace("Z", "+00:00")
            )
        except (ValueError, TypeError):
            continue

        # Calculate time bucket
        bucket_minute = (
            ts.minute // window_minutes
        ) * window_minutes

        bucket = ts.replace(
            minute=bucket_minute,
            second=0,
            microsecond=0
        )

        key = (src_ip, bucket.isoformat())

        groups[key].append(event)

    summary = []

    for (ip, period), items in groups.items():

        # Extract valid severity values
        severities = []

        for item in items:
            try:
                if item.get("severity") is not None:
                    severities.append(int(item["severity"]))
            except (ValueError, TypeError):
                continue

        summary.append({
            "src_ip": ip,
            "period": period,
            "count": len(items),
            "max_severity": max(severities, default=0),
            "hosts": sorted({
                item["host"]
                for item in items
                if item.get("host")
            }),
            "rules": sorted({
                str(item["rule_id"])
                for item in items
                if item.get("rule_id") is not None
            })
        })

    return sorted(
        summary,
        key=lambda item: item["count"],
        reverse=True
    )

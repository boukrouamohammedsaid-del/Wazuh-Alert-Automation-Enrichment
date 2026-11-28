import requests


def notify_console(summary: list, threshold: int = 5):
    """
    Display suspicious IP addresses in the console.
    """

    critical = [
        item for item in summary
        if item.get("count", 0) >= threshold
    ]

    if not critical:
        print("\n[INFO] No IP above the detection threshold.")
        return

    print("\n" + "=" * 55)
    print(f" SECURITY ALERT - {len(critical)} suspicious IP(s)")
    print(f" Detection threshold: {threshold} events")
    print("=" * 55)

    for item in critical:
        print(f"\n[!] Source IP      : {item['src_ip']}")
        print(f"    Event count    : {item['count']}")
        print(f"    Max severity   : {item['max_severity']}")
        print(f"    Affected hosts : {item['hosts']}")
        print(f"    Triggered rules: {item['rules']}")
        print(f"    Period         : {item['period']}")

    print("\n" + "=" * 55)


def notify_webhook(
    summary: list,
    webhook_url: str,
    threshold: int = 5
):
    """
    Send suspicious IP information to a webhook.
    """

    critical = [
        item for item in summary
        if item.get("count", 0) >= threshold
    ]

    if not critical:
        print("[INFO] No suspicious IP to send.")
        return

    payload = {
        "source": "tp-wazuh-automatisation",
        "threshold": threshold,
        "count_ips": len(critical),
        "ips": [
            {
                "ip": item["src_ip"],
                "count": item["count"],
                "max_severity": item["max_severity"],
                "hosts": item["hosts"],
                "rules": item["rules"],
                "period": item["period"]
            }
            for item in critical[:20]
        ]
    }

    try:
        response = requests.post(
            webhook_url,
            json=payload,
            timeout=10
        )

        response.raise_for_status()

        print(
            f"[OK] Webhook successfully sent "
            f"(HTTP {response.status_code})"
        )

    except requests.RequestException as error:
        print(f"[ERROR] Webhook delivery failed: {error}")

import argparse

from parser import load_alerts, extract_fields
from aggregator import group_by_ip_and_period
from enrichment import enrich_alerts
from reporter import export_report
from notifier import notify_console, notify_webhook


def main():
    parser = argparse.ArgumentParser(
        description="Wazuh Alert Automation and Enrichment"
    )

    parser.add_argument(
        "-i", "--input",
        required=True,
        help="Path to the Wazuh alerts JSON file"
    )

    parser.add_argument(
        "-w", "--window",
        type=int,
        default=60,
        help="Aggregation time window in minutes (default: 60)"
    )

    parser.add_argument(
        "-t", "--threshold",
        type=int,
        default=5,
        help="Number of events required to trigger an alert"
    )

    parser.add_argument(
        "--webhook",
        help="Optional webhook URL for notifications"
    )

    args = parser.parse_args()

    try:
        print("\n=== WAZUH ALERT AUTOMATION ===")

        raw_alerts = load_alerts(args.input)
        print(f"[+] Loaded alerts: {len(raw_alerts)}")

        events = [extract_fields(alert) for alert in raw_alerts]
        events = [event for event in events if event.get("src_ip")]

        print(f"[+] Alerts containing source IPs: {len(events)}")

        summary = group_by_ip_and_period(
            events,
            window_minutes=args.window
        )

        print(f"[+] IP groups created: {len(summary)}")

        summary = enrich_alerts(summary)
        print("[+] Alert enrichment completed")

        export_report(summary)

        notify_console(summary, threshold=args.threshold)

        if args.webhook:
            notify_webhook(
                summary,
                args.webhook,
                threshold=args.threshold
            )

        print("\n[+] Processing completed successfully.")

    except (FileNotFoundError, ValueError) as error:
        print(f"[ERROR] {error}")


if __name__ == "__main__":
    main()

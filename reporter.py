import csv
import json
from pathlib import Path
from datetime import datetime, timezone

def export_report(summary: list, out_dir: str = "reports"):
    output_dir = Path(out_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

    json_path = output_dir / f"alert_summary_{timestamp}.json"
    csv_path = output_dir / f"alert_summary_{timestamp}.csv"

    with json_path.open("w", encoding="utf-8") as file:
        json.dump(summary, file, indent=4, ensure_ascii=False)

    fields = [
        "src_ip", "period", "count", "max_severity",
        "hosts", "rules", "reputation", "score", "enriched"
    ]

    with csv_path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()

        for item in summary:
            row = item.copy()
            row["hosts"] = ";".join(row.get("hosts", []))
            row["rules"] = ";".join(row.get("rules", []))
            writer.writerow(row)

    print(f"[+] JSON report created: {json_path}")
    print(f"[+] CSV report created: {csv_path}")

    return str(json_path), str(csv_path)

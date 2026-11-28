def enrich_alerts(summary: list) -> list:
    for item in summary:
        count = item.get("count", 0)

        if count >= 20:
            reputation = "high_risk"
            score = 90
        elif count >= 5:
            reputation = "suspicious"
            score = 60
        else:
            reputation = "low_risk"
            score = 20

        item["reputation"] = reputation
        item["score"] = score
        item["enriched"] = True

    return summary

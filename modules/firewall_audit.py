import pandas as pd

HIGH_RISK_PORTS = {"22", "23", "3389", "445", "1433", "3306", "5432"}
BROAD_SOURCES = {"0.0.0.0/0", "::/0", "any", "*"}


def audit_firewall_rules(df: pd.DataFrame) -> pd.DataFrame:
    findings = []

    for _, row in df.iterrows():
        action = str(row.get("action", "")).strip().upper()
        if action != "ALLOW":
            continue

        source = str(row.get("source", "")).strip().lower()
        dest = str(row.get("destination", "")).strip().lower()
        port = str(row.get("port", "")).strip().lower()
        logging_on = str(row.get("logging_enabled", "")).strip().lower() == "true"

        issues = []
        severity = "LOW"

        if source in BROAD_SOURCES and dest in BROAD_SOURCES and port in {"any", "*"}:
            issues.append("Overly permissive Any-to-Any ALLOW rule")
            severity = "CRITICAL"
        elif source in BROAD_SOURCES and port in HIGH_RISK_PORTS:
            issues.append(f"Public exposure of sensitive port {port}")
            severity = "CRITICAL"
        elif port in HIGH_RISK_PORTS:
            issues.append(f"Internal exposure of sensitive port {port} (verify least privilege)")
            severity = "MEDIUM"

        if not logging_on:
            issues.append("Rule logging disabled")
            if severity == "LOW":
                severity = "MEDIUM"

        if issues:
            findings.append(
                {
                    "rule_id": row.get("rule_id", "N/A"),
                    "zone": row.get("zone", "N/A"),
                    "source": row.get("source", ""),
                    "destination": row.get("destination", ""),
                    "port": row.get("port", ""),
                    "severity": severity,
                    "owner": row.get("owner", "Unassigned"),
                    "findings": "; ".join(issues),
                }
            )

    result_df = pd.DataFrame(findings)
    if not result_df.empty:
        rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        result_df["_rank"] = result_df["severity"].map(rank).fillna(4)
        result_df = result_df.sort_values("_rank").drop(columns=["_rank"]).reset_index(drop=True)
    return result_df

import pandas as pd
import requests

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
FALLBACK_KEV = {
    "CVE-2024-3400": {
        "dueDate": "2024-04-19",
        "requiredAction": "Apply vendor mitigations/updates immediately.",
    },
    "CVE-2023-46805": {
        "dueDate": "2024-01-31",
        "requiredAction": "Apply Ivanti mitigation and patch per vendor advisory.",
    },
    "CVE-2021-44228": {
        "dueDate": "2021-12-24",
        "requiredAction": "Upgrade Apache Log4j to a fixed release.",
    },
    "CVE-2023-38831": {
        "dueDate": "2023-12-26",
        "requiredAction": "Upgrade WinRAR to version 6.23 or later.",
    },
}


def fetch_cisa_kev(timeout: int = 8) -> tuple[dict, str]:
    try:
        resp = requests.get(CISA_KEV_URL, timeout=timeout)
        resp.raise_for_status()
        data = resp.json()
        catalog = {
            item["cveID"].strip().upper(): {
                "dueDate": item.get("dueDate", "N/A"),
                "requiredAction": item.get("requiredAction", "Apply vendor patches."),
            }
            for item in data.get("vulnerabilities", [])
        }
        return catalog, f"Live CISA KEV ({len(catalog):,} entries)"
    except Exception:
        return FALLBACK_KEV, "Offline Fallback KEV Cache"


def prioritize_vulnerabilities(df: pd.DataFrame, kev_map: dict) -> pd.DataFrame:
    out = df.copy()
    out["cve_id"] = out["cve_id"].astype(str).str.strip().str.upper()
    out["cvss_score"] = pd.to_numeric(out["cvss_score"], errors="coerce").fillna(0.0)

    out["in_cisa_kev"] = out["cve_id"].isin(kev_map)
    out["kev_due_date"] = out["cve_id"].map(
        lambda c: kev_map.get(c, {}).get("dueDate", "-")
    )
    out["recommended_action"] = out["cve_id"].map(
        lambda c: kev_map.get(c, {}).get(
            "requiredAction", "Schedule standard patch cycle."
        )
    )

    def classify(row):
        if row["in_cisa_kev"]:
            return "P1 - Patch Now (CISA KEV)"
        if row["cvss_score"] >= 8.5:
            return "P2 - High CVSS"
        if row["cvss_score"] >= 6.0:
            return "P3 - Standard Cycle"
        return "P4 - Monitor"

    out["priority"] = out.apply(classify, axis=1)
    return out.sort_values(
        by=["in_cisa_kev", "cvss_score"], ascending=[False, False]
    ).reset_index(drop=True)

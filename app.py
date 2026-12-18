from pathlib import Path

import pandas as pd
import streamlit as st

from modules.brief_generator import generate_brief
from modules.firewall_audit import audit_firewall_rules
from modules.kev_prioritizer import fetch_cisa_kev, prioritize_vulnerabilities
from modules.tls_check import inspect_tls

st.set_page_config(page_title="Hybrid Security Posture Hub", layout="wide")
SAMPLE_DIR = Path(__file__).parent / "sample_data"


@st.cache_data(ttl=3600)
def load_kev():
    return fetch_cisa_kev()


def load_csv(uploaded_file, fallback_name: str) -> pd.DataFrame:
    if uploaded_file is not None:
        return pd.read_csv(uploaded_file)
    return pd.read_csv(SAMPLE_DIR / fallback_name)


st.title("Hybrid Security Posture & Vulnerability Triage Hub")
st.caption(
    "Local-first firewall auditing, CISA KEV vulnerability prioritization, "
    "TLS inspection, and operator oversight."
)

# Sidebar Inputs
st.sidebar.header("Data Sources (Optional Upload)")
fw_upload = st.sidebar.file_uploader("Firewall Rules CSV", type=["csv"])
vuln_upload = st.sidebar.file_uploader("Vulnerability Scan CSV", type=["csv"])
op_upload = st.sidebar.file_uploader("Operator Controls CSV", type=["csv"])

fw_raw = load_csv(fw_upload, "firewall_rules.csv")
vuln_raw = load_csv(vuln_upload, "vuln_scan.csv")
op_raw = load_csv(op_upload, "operator_controls.csv")

kev_catalog, kev_source = load_kev()
fw_findings = audit_firewall_rules(fw_raw)
vuln_ranked = prioritize_vulnerabilities(vuln_raw, kev_catalog)

# Operator gap evaluation
op_eval = op_raw.copy()
op_eval["gap_count"] = (
    (op_eval["mfa_enforced"].str.lower() != "yes").astype(int)
    + (op_eval["encryption_at_rest"].str.lower() != "yes").astype(int)
    + (op_eval["tls_1_2_plus"].str.lower() != "yes").astype(int)
    + (op_eval["central_logging"].str.lower() != "yes").astype(int)
    + (op_eval["last_audit_verified"].str.lower() != "yes").astype(int)
)
op_eval["status"] = op_eval["gap_count"].apply(
    lambda g: "Compliant" if g == 0 else f"Action Needed ({g} gaps)"
)

# Top KPI Row
fw_crit = (
    int((fw_findings["severity"] == "CRITICAL").sum())
    if not fw_findings.empty
    else 0
)
kev_hits = int(vuln_ranked["in_cisa_kev"].sum())
op_gaps = int((op_eval["gap_count"] > 0).sum())

c1, c2, c3, c4 = st.columns(4)
c1.metric(
    "Critical Firewall Rules",
    fw_crit,
    delta=f"{len(fw_findings)} total flags",
    delta_color="inverse",
)
c2.metric("CISA KEV Matches (P1)", kev_hits, delta=kev_source)
c3.metric(
    "Operators With Gaps",
    op_gaps,
    delta=f"of {len(op_eval)} monitored",
    delta_color="inverse",
)
c4.metric("Total Assets Scanned", len(vuln_ranked))

tab1, tab2, tab3, tab4, tab5 = st.tabs(
    [
        "Firewall Audit",
        "CISA KEV Prioritizer",
        "TLS & Encryption Check",
        "Operator Controls",
        "Executive Brief",
    ]
)

with tab1:
    st.subheader("Firewall & Hybrid Exposure Findings")
    st.dataframe(fw_findings, use_container_width=True)

with tab2:
    st.subheader("Risk-Based Vulnerability Queue")
    st.dataframe(vuln_ranked, use_container_width=True)

with tab3:
    st.subheader("Live TLS & Certificate Hygiene Inspector")
    domains = st.text_input(
        "Enter comma-separated public domains to inspect",
        value="github.com, cisa.gov",
    )
    if st.button("Run TLS Check"):
        rows = [inspect_tls(d) for d in domains.split(",") if d.strip()]
        st.dataframe(pd.DataFrame(rows), use_container_width=True)

with tab4:
    st.subheader("SaaS & Third-Party Operator Control Tracker")
    st.dataframe(op_eval, use_container_width=True)

with tab5:
    st.subheader("Director-Ready Executive Brief")
    use_ollama = st.toggle(
        "Use Local Ollama (qwen2.5:3b) if running on localhost",
        value=False,
    )
    summary_payload = {
        "fw_total": len(fw_findings),
        "fw_critical": fw_crit,
        "vuln_total": len(vuln_ranked),
        "kev_hits": kev_hits,
        "operator_gaps": op_gaps,
        "top_cves": vuln_ranked[vuln_ranked["in_cisa_kev"]]["cve_id"].tolist()[
            :5
        ],
    }
    brief_md, engine_label = generate_brief(
        summary_payload, use_ollama=use_ollama
    )
    st.info(f"Brief Engine: {engine_label}")
    st.markdown(brief_md)
    st.download_button(
        "Download Brief (.md)",
        data=brief_md,
        file_name="executive_security_brief.md",
    )

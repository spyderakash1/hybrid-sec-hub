# Hybrid Security Posture & Vulnerability Triage Hub

A local-first cybersecurity triage dashboard built for lean security teams managing hybrid networks, SaaS/third-party operators, and executive reporting.

**Live Demo:** [Launch on Streamlit Cloud](https://hybrid-sec-app.streamlit.app/)

## Key Capabilities
- **Firewall & Hybrid Exposure Auditor:** Flags public `0.0.0.0/0` exposure on sensitive ports (`22`, `3389`, `445`, `1433`, `5432`), `Any/Any` rules, and disabled logging.
- **CISA KEV Vulnerability Prioritizer:** Cross-references uploaded CVE scans against the live **CISA Known Exploited Vulnerabilities (KEV)** feed to surface P1 actively exploited risks ahead of raw CVSS scores.
- **Live TLS & Certificate Hygiene Checker:** Inspects TLS protocol versions (`1.2`/`1.3`) and certificate expiration windows (`<= 30 days` alert).
- **Third-Party Operator Control Tracker:** Evaluates SaaS and operator compliance across MFA, encryption at rest, TLS, centralized logging, and audit verification.
- **Air-Gapped Executive Brief Generator:** Produces a 1-page Director-ready Markdown brief deterministically (zero cloud data egress), with optional local **Ollama (`qwen2.5:3b`)** integration protected by basic **OWASP LLM01** input sanitization.

## Security & Privacy Design
- **Deterministic First:** All firewall, TLS, and KEV logic runs in plain Python—no LLM is used for security scoring.
- **Zero Cloud Leakage:** Runs entirely offline/locally when self-hosted; synthetic sample data is included for safe public demonstration.

## Screenshots

### KPI Row + Firewall Audit
![Dashboard](assets/dashboard.png)

### CISA KEV Prioritizer
![CISA KEV Prioritizer](assets/kev-prioritizer.png)

### Executive Brief
![Executive Brief](assets/executive-brief.png)

## Run Locally
```bash
git clone https://github.com/spyderakash1/hybrid-sec-hub.git
cd hybrid-sec-hub
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
streamlit run app.py
```

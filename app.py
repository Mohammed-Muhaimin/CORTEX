import json
import os
import sys
from collections import Counter
from datetime import datetime, timezone

import pandas as pd
import streamlit as st

sys.path.append(os.path.dirname(__file__))

from src.log_engine import IoCExtractor, LogIngestor, ThreatClassifier
from src.utils import generate_d3fend_playbook, predict_attack_tactics
from src.vt_scanner import VirusTotalValidator

# --- PAGE CONFIG ---
st.set_page_config(page_title="CORTEX | Threat Intelligence", layout="wide")

# --- MINIMAL DASHBOARD STYLING ---
st.markdown(
    """
    <style>
    .block-container {
        padding-top: 2rem;
        padding-bottom: 2rem;
        max-width: 1200px;
    }
    .cortex-header {
        margin-bottom: 1.5rem;
        padding-bottom: 1rem;
        border-bottom: 1px solid rgba(128, 128, 128, 0.2);
    }
    .cortex-title {
        font-size: 2rem;
        font-weight: 700;
        letter-spacing: -0.02em;
        margin: 0;
    }
    .cortex-subtitle {
        font-size: 0.95rem;
        opacity: 0.7;
        margin-top: 0.25rem;
    }
    div[data-testid="stMetric"] {
        background-color: rgba(128, 128, 128, 0.06);
        border: 1px solid rgba(128, 128, 128, 0.15);
        padding: 0.9rem 1rem;
        border-radius: 8px;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

# --- SIDEBAR ---
with st.sidebar:
    st.markdown("### CORTEX")
    st.caption("Threat Intelligence & D3FEND Mapper")
    st.divider()

    st.markdown("**API Configuration**")
    gemini_api_key = st.text_input("Google Gemini API Key", type="password", help="Required only for D3FEND Playbook generation.")
    vt_api_key = st.text_input("VirusTotal API Key", type="password", help="Optional, for IP and hash reputation checks.")
    selected_model = st.selectbox(
        "Gemini Model",
        ["gemini-3.5-flash-lite", "gemini-3.5-flash", "gemini-3.8-flash"],
        index=0,
    )

    st.divider()
    debug_mode = st.toggle("Debug Mode", value=False, help="Show rule match details for each pattern.")


# --- HELPERS ---
def build_executive_summary(attacks_list: list[str], total_patterns: int) -> str:
    """Build a deterministic incident summary without calling an LLM."""
    unique_attacks = sorted(set(attacks_list))
    attacks_str = ", ".join(unique_attacks)
    return f"Detected {attacks_str} activity across {len(attacks_list)} of {total_patterns} distilled log patterns."


def compute_severity(attacks_list: list[str]) -> str:
    """Assign an incident severity level based on detected attack types."""
    unique = set(attacks_list)
    if "SQL Injection" in unique or "Path Traversal" in unique:
        return "CRITICAL" if len(unique) >= 2 else "HIGH"
    if "XSS" in unique or "Brute Force" in unique:
        return "MEDIUM"
    return "LOW"


def build_markdown_report(summary: str, severity: str, tactics: list[str], evidence: list[dict], iocs: dict) -> str:
    """Format analysis results as a downloadable Markdown report."""
    lines = [
        "# CORTEX Incident Report",
        f"- **Generated (UTC):** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
        f"- **Severity:** {severity}",
        f"- **Summary:** {summary}",
        f"- **Predicted MITRE ATT&CK:** {', '.join(tactics) if tactics else 'N/A'}",
        "",
        "## Technical Evidence",
    ]
    for item in evidence:
        lines.append(f"- **{item['type']}** ({item['reason']}): `{item['log']}`")
    lines.append("")
    lines.append("## Extracted IoCs")
    lines.append("```json")
    lines.append(json.dumps(iocs, indent=2))
    lines.append("```")
    return "\n".join(lines)


# --- HEADER ---
st.markdown(
    """
    <div class="cortex-header">
        <div class="cortex-title">CORTEX</div>
        <div class="cortex-subtitle">Automated MITRE ATT&CK Classification, Log Distillation, and D3FEND Playbook Generation</div>
    </div>
    """,
    unsafe_allow_html=True,
)

tab1, tab2 = st.tabs(["Text Analysis", "Log Hunter"])

# TAB 1: TEXT ANALYSIS
with tab1:
    user_input = st.text_area("Threat Description", placeholder="Paste threat report, alert summary, or observed attacker behavior...", height=180)
    if st.button("Analyze Threat Text", type="primary"):
        if not user_input.strip():
            st.warning("Enter threat text to analyze.")
        else:
            res, raw = predict_attack_tactics(user_input)
            if res:
                st.success(f"Identified Technique: {', '.join(res)}")
                if gemini_api_key:
                    with st.spinner("Generating D3FEND Playbook..."):
                        st.markdown(generate_d3fend_playbook(raw, gemini_api_key, selected_model))
                else:
                    st.info("Add a Google Gemini API Key in the sidebar to generate a D3FEND Playbook.")

# TAB 2: LOG HUNTER
with tab2:
    uploaded_log = st.file_uploader("Upload Server or Security Log", type=["log", "txt"])

    if uploaded_log:
        ingestor = LogIngestor()
        classifier = ThreatClassifier()
        ioc_scanner = IoCExtractor()
        vt_validator = VirusTotalValidator(vt_api_key)

        templates = ingestor.distill_logs(uploaded_log)
        uploaded_log.seek(0)
        raw_content = uploaded_log.read().decode("utf-8", errors="ignore")
        found_iocs = ioc_scanner.extract(raw_content)

        with st.expander(f"Distilled Log Patterns ({len(templates)} unique)", expanded=False):
            st.code("\n".join(templates), language="text")

        if st.button("Run Analysis", type="primary"):
            threats_found = []
            evidence_log = []

            for template in templates:
                category, reason = classifier.classify(template)
                if debug_mode:
                    st.caption(f"`{template[:50]}...` -> **{category}** ({reason})")
                if category != "Benign":
                    threats_found.append(category)
                    evidence_log.append({"type": category, "reason": reason, "log": template})

            if threats_found:
                summary_sentence = build_executive_summary(threats_found, len(templates))
                severity = compute_severity(threats_found)
                pred_results, raw_techniques = predict_attack_tactics(summary_sentence)

                st.session_state["last_analysis"] = {
                    "summary": summary_sentence,
                    "severity": severity,
                    "threats": threats_found,
                    "evidence": evidence_log,
                    "pred_results": pred_results,
                    "raw_techniques": raw_techniques,
                    "iocs": found_iocs,
                }
            else:
                st.session_state.pop("last_analysis", None)
                st.success("No active threats detected.")

        if "last_analysis" in st.session_state:
            analysis = st.session_state["last_analysis"]
            ips = found_iocs.get("IP_Address", [])[:10]
            hashes = (found_iocs.get("MD5_Hash", []) + found_iocs.get("SHA256_Hash", []))[:5]

            m1, m2, m3, m4 = st.columns(4)
            m1.metric("Severity", analysis["severity"])
            m2.metric("Malicious Patterns", len(analysis["threats"]))
            m3.metric("Attack Categories", len(set(analysis["threats"])))
            m4.metric("Extracted IoCs", len(ips) + len(hashes))

            st.markdown("---")
            col_a, col_b = st.columns([2, 1], gap="large")

            with col_a:
                st.subheader("Incident Summary")
                st.error(analysis["summary"])

                if analysis["pred_results"]:
                    st.markdown(f"**Primary MITRE ATT&CK Technique:** {analysis['pred_results'][0]}")

                counts = Counter(analysis["threats"])
                st.bar_chart(pd.DataFrame.from_dict(counts, orient="index", columns=["Patterns"]))

                with st.expander("Technical Evidence", expanded=False):
                    for item in analysis["evidence"]:
                        st.markdown(f"**{item['type']}** — {item['reason']}")
                        st.code(item["log"], language="bash")

                action_col1, action_col2 = st.columns(2)
                with action_col1:
                    if st.button("Generate D3FEND Playbook"):
                        if not gemini_api_key:
                            st.warning("Enter your Google Gemini API Key in the sidebar.")
                        else:
                            st.markdown(
                                generate_d3fend_playbook(analysis["raw_techniques"], gemini_api_key, selected_model)
                            )
                with action_col2:
                    report_md = build_markdown_report(
                        analysis["summary"],
                        analysis["severity"],
                        analysis["pred_results"],
                        analysis["evidence"],
                        analysis["iocs"],
                    )
                    st.download_button(
                        "Download Report (.md)",
                        data=report_md,
                        file_name="cortex_incident_report.md",
                        mime="text/markdown",
                    )

            with col_b:
                st.subheader("IoC Reputation")
                st.caption(f"{len(ips)} IP(s), {len(hashes)} Hash(es) detected")

                if (ips or hashes) and st.button("Check VirusTotal"):
                    if not vt_api_key:
                        st.error("Enter a VirusTotal API Key in the sidebar.")
                    else:
                        for ip in ips:
                            rep = vt_validator.check_ip(ip)
                            if "error" in rep:
                                st.caption(f"{ip}: {rep['error']}")
                            elif rep["risk"] == "CRITICAL":
                                st.error(f"{ip} | CRITICAL ({rep['score']})")
                            elif rep["risk"] == "WARNING":
                                st.warning(f"{ip} | WARNING ({rep['score']})")
                            else:
                                st.success(f"{ip} | SAFE")
                        for h in hashes:
                            rep = vt_validator.check_hash(h)
                            if "error" in rep:
                                st.caption(f"{h[:12]}...: {rep['error']}")
                            elif rep["risk"] == "CRITICAL":
                                st.error(f"{h[:12]}... | CRITICAL ({rep['score']})")
                            elif rep["risk"] == "WARNING":
                                st.warning(f"{h[:12]}... | WARNING ({rep['score']})")
                            else:
                                st.success(f"{h[:12]}... | SAFE")
                elif not ips and not hashes:
                    st.write("No IPs or hashes found.")

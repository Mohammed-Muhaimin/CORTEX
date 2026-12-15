import json
import os
import sys
from collections import Counter
from datetime import datetime, timezone

import pandas as pd
import streamlit as st

# Add current directory to path
sys.path.append(os.path.dirname(__file__))

from src.log_engine import IoCExtractor, LogIngestor, ThreatClassifier
from src.utils import generate_d3fend_playbook, predict_attack_tactics
from src.vt_scanner import VirusTotalValidator

# --- CONFIG ---
st.set_page_config(page_title="CORTEX | Threat Intel", layout="wide")

# --- SIDEBAR ---
with st.sidebar:
    st.image("https://img.icons8.com/fluency/96/brain.png", width=50)
    st.title("CORTEX")
    st.caption("Automated Threat Intelligence & D3FEND Mapper")
    st.markdown("---")

    gemini_api_key = st.text_input("Google Gemini API Key (For Playbooks)", type="password")
    vt_api_key = st.text_input("VirusTotal API Key (Optional)", type="password")
    selected_model = st.selectbox(
        "Gemini Model",
        ["gemini-3.5-flash-lite", "gemini-3.5-flash", "gemini-3.8-flash"],
        index=0,
    )

    st.markdown("### 🛠️ Troubleshooting")
    debug_mode = st.checkbox("Enable Debug Mode", value=False, help="Show rule match details for every pattern.")

    if not gemini_api_key:
        st.info("ℹ️ Gemini API Key is only needed for D3FEND Playbook generation.")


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


# --- MAIN UI ---
st.title("🧠 CORTEX: The AI Threat Translator")
tab1, tab2 = st.tabs(["📝 Text Analysis", "🕵️ Log Hunter"])

# TAB 1: TEXT ANALYSIS
with tab1:
    user_input = st.text_area("Paste Threat Text:", height=200)
    if st.button("Analyze Text", type="primary"):
        res, raw = predict_attack_tactics(user_input)
        if res:
            st.success(f"Identified: {', '.join(res)}")
            if gemini_api_key:
                with st.spinner("Generating Playbook..."):
                    st.markdown(generate_d3fend_playbook(raw, gemini_api_key, selected_model))
            else:
                st.info("Enter a Google Gemini API Key in the sidebar to generate a D3FEND Playbook.")

# TAB 2: LOG HUNTER
with tab2:
    uploaded_log = st.file_uploader("Upload Logs", type=["log", "txt"])

    if uploaded_log:
        ingestor = LogIngestor()
        classifier = ThreatClassifier()
        ioc_scanner = IoCExtractor()
        vt_validator = VirusTotalValidator(vt_api_key)

        templates = ingestor.distill_logs(uploaded_log)
        uploaded_log.seek(0)
        raw_content = uploaded_log.read().decode("utf-8", errors="ignore")
        found_iocs = ioc_scanner.extract(raw_content)

        st.info(f"Compressed log file into **{len(templates)} unique patterns**.")

        with st.expander(f"📉 View Distilled Log Patterns ({len(templates)} unique lines)", expanded=True):
            st.code("\n".join(templates), language="text")
            st.caption("Unique patterns extracted by the log distiller.")

        col_a, col_b = st.columns([2, 1])

        with col_a:
            st.subheader("🧠 Executive Threat Summary")

            if st.button("Start Full Analysis", type="primary"):
                threats_found = []
                evidence_log = []

                for template in templates:
                    category, reason = classifier.classify(template)
                    if debug_mode:
                        st.caption(f"📝 `{template[:45]}...` → **{category}** ({reason})")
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
                    st.success("✅ No active threats detected. System appears secure.")

            if "last_analysis" in st.session_state:
                analysis = st.session_state["last_analysis"]
                m1, m2, m3 = st.columns(3)
                m1.metric("Severity", analysis["severity"])
                m2.metric("Malicious Patterns", len(analysis["threats"]))
                m3.metric("Unique Attack Types", len(set(analysis["threats"])))

                st.error(f"🚨 **INCIDENT REPORT:** {analysis['summary']}")

                if analysis["pred_results"]:
                    st.markdown(f"**🎯 Primary MITRE Tactic:** {analysis['pred_results'][0]}")

                counts = Counter(analysis["threats"])
                st.bar_chart(pd.DataFrame.from_dict(counts, orient="index", columns=["Patterns"]))

                with st.expander("📄 View Technical Evidence"):
                    for item in analysis["evidence"]:
                        st.markdown(f"**Type:** {item['type']} ({item['reason']})")
                        st.code(item["log"], language="bash")
                        st.divider()

                if st.button("Generate D3FEND Playbook (Gemini)"):
                    if not gemini_api_key:
                        st.warning("Enter your Google Gemini API Key in the sidebar.")
                    else:
                        st.markdown(
                            generate_d3fend_playbook(analysis["raw_techniques"], gemini_api_key, selected_model)
                        )

                report_md = build_markdown_report(
                    analysis["summary"],
                    analysis["severity"],
                    analysis["pred_results"],
                    analysis["evidence"],
                    analysis["iocs"],
                )
                st.download_button(
                    "⬇️ Download Incident Report (.md)",
                    data=report_md,
                    file_name="cortex_incident_report.md",
                    mime="text/markdown",
                )

        with col_b:
            st.subheader("🔎 Evidence (IoCs)")
            ips = found_iocs.get("IP_Address", [])[:10]
            hashes = (found_iocs.get("MD5_Hash", []) + found_iocs.get("SHA256_Hash", []))[:5]
            st.write(f"Found {len(found_iocs.get('IP_Address', []))} IPs, {len(hashes)} Hashes")

            if (ips or hashes) and st.button("Check Reputation"):
                if not vt_api_key:
                    st.error("Enter VirusTotal Key in sidebar")
                else:
                    for ip in ips:
                        rep = vt_validator.check_ip(ip)
                        if "error" in rep:
                            st.caption(f"{ip}: {rep['error']}")
                        elif rep["risk"] == "CRITICAL":
                            st.error(f"🛑 {ip} | Score: {rep['score']}")
                        elif rep["risk"] == "WARNING":
                            st.warning(f"⚠️ {ip} | Score: {rep['score']}")
                        else:
                            st.success(f"✅ {ip} | Safe")
                    for h in hashes:
                        rep = vt_validator.check_hash(h)
                        if "error" in rep:
                            st.caption(f"{h[:12]}...: {rep['error']}")
                        elif rep["risk"] == "CRITICAL":
                            st.error(f"🛑 {h[:12]}... | Score: {rep['score']}")
                        elif rep["risk"] == "WARNING":
                            st.warning(f"⚠️ {h[:12]}... | Score: {rep['score']}")
                        else:
                            st.success(f"✅ {h[:12]}... | Safe")
            elif not ips and not hashes:
                st.write("No IPs or hashes found.")

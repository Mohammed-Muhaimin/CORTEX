import streamlit as st
import sys
import os
import google.generativeai as genai

# Add current directory to path
sys.path.append(os.path.dirname(__file__))

# Import modules
from src.utils import predict_attack_tactics, generate_d3fend_playbook
from src.log_engine import LogIngestor, IoCExtractor
from src.vt_scanner import VirusTotalValidator

# --- CONFIG ---
st.set_page_config(page_title="CORTEX | Threat Intel", layout="wide")

# --- SIDEBAR ---
with st.sidebar:
    st.image("https://img.icons8.com/fluency/96/brain.png", width=50)
    st.title("CORTEX")
    st.caption("Automated Threat Intelligence & D3FEND Mapper")
    st.markdown("---")
    
    # API Inputs
    gemini_api_key = st.text_input("Google Gemini API Key", type="password")
    vt_api_key = st.text_input("VirusTotal API Key (Optional)", type="password")
    
    st.markdown("### 🛠️ Troubleshooting")
    debug_mode = st.checkbox("Enable Debug Mode", value=False, help="Show raw AI decisions for every line.")
    
    if not gemini_api_key:
        st.warning("⚠️ Gemini API Key required")

# --- HELPER: ROW-LEVEL ANALYSIS ---
def analyze_single_line(log_template, api_key):
    """
    Categorizes a single log line into a threat type.
    """
    if not api_key: return "Error: No API Key"
    try:
        genai.configure(api_key=api_key)
        model = genai.GenerativeModel('gemini-2.5-flash')
        prompt = f"""
        You are a security log analyzer.
        Classify this log pattern into ONE category.
        
        Log: "{log_template}"
        
        Categories:
        - SQL Injection (if contains UNION, SELECT, OR 1=1)
        - XSS (if contains <script>)
        - Path Traversal (if contains ../)
        - Brute Force (if status 401/403)
        - Benign (if normal traffic 200 OK)
        
        Output ONLY the Category Name.
        """
        response = model.generate_content(prompt)
        return response.text.strip()
    except Exception as e:
        return f"API Error: {str(e)}"

# --- HELPER: EXECUTIVE SUMMARY ---
def generate_executive_summary(attacks_list, api_key):
    if not api_key or not attacks_list: return "No significant threats detected."
    try:
        genai.configure(api_key=api_key)
        model = genai.GenerativeModel('gemini-2.5-flash')
        unique_attacks = list(set(attacks_list))
        attacks_str = ", ".join(unique_attacks)
        
        prompt = f"""
        You are a CISO. 
        Attacks found: [{attacks_str}].
        Write ONE professional summary sentence (max 20 words).
        """
        response = model.generate_content(prompt)
        return response.text.strip()
    except:
        return "Multiple security incidents detected."

# --- MAIN UI ---
st.title("🧠 CORTEX: The AI Threat Translator")
tab1, tab2 = st.tabs(["📝 Text Analysis", "🕵️ Log Hunter"])

# TAB 1: TEXT ANALYSIS (Unchanged)
with tab1:
    user_input = st.text_area("Paste Threat Text:", height=200)
    if st.button("Analyze Text", type="primary"):
        res, raw = predict_attack_tactics(user_input)
        if res:
            st.success(f"Identified: {res}")
            if gemini_api_key:
                with st.spinner("Generating Playbook..."):
                    st.markdown(generate_d3fend_playbook(raw, gemini_api_key))

# TAB 2: LOG HUNTER
with tab2:
    uploaded_log = st.file_uploader("Upload Logs", type=["log", "txt"])
    
    if uploaded_log:
        ingestor = LogIngestor()
        ioc_scanner = IoCExtractor()
        vt_validator = VirusTotalValidator(vt_api_key)
        
        # 1. PROCESS (Drain Algorithm)
        templates = ingestor.distill_logs(uploaded_log)
        
        # Read raw content for IoC extraction
        uploaded_log.seek(0)
        raw_content = uploaded_log.read().decode("utf-8", errors="ignore")
        found_iocs = ioc_scanner.extract(raw_content)
        
        st.info(f"Compressed log file into **{len(templates)} unique patterns**.")
        
        # --- THE FIX: SHOW REDUCED LOGS IMMEDIATELY ---
        # This ensures you see the Drain Algorithm results even if the AI fails later.
        with st.expander(f"📉 View Distilled Log Patterns ({len(templates)} unique lines)", expanded=True):
            st.code("\n".join(templates), language="text")
            st.caption("These are the unique patterns extracted by the Drain algorithm.")
        
        col_a, col_b = st.columns([2, 1])
        
        with col_a:
            st.subheader("🧠 Executive Threat Summary")
            
            if st.button("Start Full Analysis", type="primary"):
                if not gemini_api_key:
                    st.error("Please enter Gemini API Key in sidebar.")
                else:
                    threats_found = []
                    evidence_log = []
                    api_error_occurred = False
                    
                    progress_bar = st.progress(0)
                    status_text = st.empty()
                    
                    for i, template in enumerate(templates):
                        status_text.text(f"Analyzing pattern {i+1}/{len(templates)}...")
                        
                        # 1. Classify this line
                        category = analyze_single_line(template, gemini_api_key)
                        
                        # Check for API Errors explicitly
                        if "API Error" in category:
                            api_error_occurred = True
                            if debug_mode:
                                st.error(f"⚠️ API Failure on line {i+1}: {category}")
                            continue # Skip this line

                        # DEBUGGER: Show raw decision if enabled
                        if debug_mode:
                            st.caption(f"📝 Pattern: `{template[:40]}...` -> **AI Said:** `{category}`")

                        # 2. Logic: Only add if NOT benign
                        if category and "Benign" not in category and "Error" not in category:
                            threats_found.append(category)
                            evidence_log.append({"type": category, "log": template})
                        
                        progress_bar.progress((i + 1) / len(templates))
                    
                    status_text.empty()
                    
                    # --- STEP B: RESULT ---
                    if api_error_occurred and not threats_found:
                         st.warning("⚠️ Analysis incomplete due to API errors (Rate Limit or Key Issue). Check Debug Mode for details.")
                    
                    elif threats_found:
                        summary_sentence = generate_executive_summary(threats_found, gemini_api_key)
                        
                        st.error(f"🚨 **INCIDENT REPORT:** {summary_sentence}")
                        
                        # Predict MITRE
                        pred_results, _ = predict_attack_tactics(summary_sentence)
                        if pred_results:
                            st.markdown(f"**🎯 Primary MITRE Tactic:** `{pred_results[0]}`")
                        
                        with st.expander("📄 View Technical Evidence"):
                            for item in evidence_log:
                                st.markdown(f"**Type:** {item['type']}")
                                st.code(item['log'], language="bash")
                                st.divider()
                    else:
                        st.success("✅ No active threats detected. System appears secure.")
                        if debug_mode:
                            st.warning("Debug Note: The AI classified all lines as 'Benign'.")

        with col_b:
            st.subheader("🔎 Evidence (IoCs)")
            if "IP_Address" in found_iocs:
                ips = found_iocs["IP_Address"][:10]
                st.write(f"Found {len(found_iocs['IP_Address'])} IPs")
                
                if st.button("Check Reputation"):
                    if not vt_api_key:
                        st.error("Enter VirusTotal Key")
                    else:
                        for ip in ips:
                            rep = vt_validator.check_ip(ip)
                            if "error" in rep:
                                st.caption(f"{ip}: {rep['error']}")
                            elif rep['risk'] == "CRITICAL":
                                st.error(f"🛑 {ip} | Score: {rep['score']}")
                            elif rep['risk'] == "WARNING":
                                st.warning(f"⚠️ {ip} | Score: {rep['score']}")
                            else:
                                st.success(f"✅ {ip} | Safe")
            else:
                st.write("No IPs found.")
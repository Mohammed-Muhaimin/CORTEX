import streamlit as st
import torch
import pickle
import os
from google import genai
from transformers import AutoTokenizer, AutoModelForSequenceClassification, AutoConfig
from huggingface_hub import hf_hub_download

# --- 1. CONFIGURATION ---
ATTACK_MODEL_ID = "muhaimin25/CORTEX-ATTACK-Classifier-v1"
MAX_CANDIDATES = 3 
SCORE_GAP_THRESHOLD = 0.10 

# Load optional API key from environment (sidebar input in app.py takes precedence)
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")

# --- 2. CLOUD LOADING ENGINE (BERT) ---
@st.cache_resource
def load_attack_model():
    st.info(f"☁️ Connecting to Hugging Face Hub: {ATTACK_MODEL_ID}...")
    try:
        metadata_path = hf_hub_download(repo_id=ATTACK_MODEL_ID, filename="cortex_metadata.pkl")
        with open(metadata_path, 'rb') as f:
            metadata = pickle.load(f)
            
        id2label = metadata['id2label']
        ttp_names = metadata['ttp_names']

        tokenizer = AutoTokenizer.from_pretrained(ATTACK_MODEL_ID)
        model = AutoModelForSequenceClassification.from_pretrained(
            ATTACK_MODEL_ID,
            torch_dtype=torch.float32
        )
        model.eval()
        return tokenizer, model, id2label, ttp_names
    except Exception as e:
        st.error(f"❌ Failed to load model: {e}")
        st.stop()
        return None, None, None, None

ATTACK_TOKENIZER, ATTACK_MODEL, ID2LABEL_MAP, TTP_NAMES = load_attack_model()

# --- 3. GEMINI D3FEND ENGINE ---
def generate_d3fend_playbook(identified_techniques, api_key, model_name="gemini-3.5-flash-lite"):
    """
    Uses Google Gemini to map ATT&CK Techniques -> D3FEND Countermeasures.
    """
    if not api_key:
        return "⚠️ Please enter your Google Gemini API Key in the sidebar to generate the playbook."
    
    # Configure Gemini client
    client = genai.Client(api_key=api_key)

    # Construct the Prompt
    tech_list_str = "\n".join([f"- {t}" for t in identified_techniques])
    
    prompt = f"""
    You are a Tier 3 SOC Analyst and Detection Engineer.
    
    I have identified the following MITRE ATT&CK Techniques in a threat report:
    {tech_list_str}
    
    YOUR TASK:
    Generate a concise "D3FEND Defense Playbook" for these specific threats.
    
    FORMATTING RULES:
    1. Start with a 1-sentence "Executive Summary" of what the attacker is trying to do.
    2. For EACH technique identified, provide:
       - **The Technique Name**
       - **D3FEND Countermeasure:** (Give specific D3FEND ID and Name if possible, e.g., D3-DA: Dynamic Analysis)
       - **Actionable Step:** (A specific command, rule, or config change to stop it).
    
    Keep it technical but readable. Do not be chatty. Go straight to the playbook.
    """

    try:
        with st.spinner("🧠 Gemini is consulting the D3FEND Matrix..."):
            response = client.models.generate_content(model=model_name, contents=prompt)
            return response.text
    except Exception as e:
        return f"❌ Error generating playbook: {e}"

# --- 4. PREDICTION LOGIC ---
def predict_attack_tactics(text):
    if ATTACK_MODEL is None: return []

    input_ids = ATTACK_TOKENIZER(text, return_tensors="pt", truncation=True, padding=True)
    with torch.no_grad():
        outputs = ATTACK_MODEL(**input_ids)
    
    probs = torch.nn.Softmax(dim=0)(outputs.logits.squeeze().cpu())
    top_probs, top_indices = torch.topk(probs, MAX_CANDIDATES)
    
    results = []
    raw_techniques = [] # We need clean names for Gemini
    
    winner_score = top_probs[0].item()
    winner_idx = top_indices[0].item()
    
    def format_result(idx, score):
        t_code = ID2LABEL_MAP.get(idx, f"Unknown_{idx}")
        name = TTP_NAMES.get(t_code, "")
        full_str = f"{t_code}: {name}" if name else t_code
        return f"**{full_str}** ({score:.1%} Confidence)", full_str

    # Winner
    res_str, raw_str = format_result(winner_idx, winner_score)
    results.append(res_str)
    raw_techniques.append(raw_str)
    
    # Runners Up
    for i in range(1, len(top_probs)):
        gap = winner_score - top_probs[i].item()
        if gap < SCORE_GAP_THRESHOLD:
            res_str, raw_str = format_result(top_indices[i].item(), top_probs[i].item())
            results.append(res_str)
            raw_techniques.append(raw_str)
            
    return results, raw_techniques
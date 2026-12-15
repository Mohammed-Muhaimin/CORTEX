# 🧠 CORTEX: Automated Threat Intelligence & D3FEND Mapper

**CORTEX** is an AI-powered Security Operations Center (SOC) assistant that translates raw threat descriptions and server logs into actionable **MITRE ATT&CK** tactics, **MITRE D3FEND** countermeasures, and **VirusTotal** IoC reputation intelligence.

---

## ✨ Key Features

- **📝 Threat Text Analysis (BERT + Gemini)**
  - Classifies unstructured threat intelligence reports into MITRE ATT&CK techniques using a custom fine-tuned BERT model (`muhaimin25/CORTEX-ATTACK-Classifier-v1`).
  - Generates tailored **MITRE D3FEND Defense Playbooks** with specific countermeasure IDs and actionable mitigation steps via Google Gemini (`gemini-2.5-flash`).
- **🕵️ Log Hunter (Log Distillation & IoC Enrichment)**
  - **Log Distillation (`LogIngestor`)**: Compresses raw `.log` / `.txt` files into unique structural templates by masking dynamic tokens (IPs, timestamps, hex addresses, UUIDs, standalone numbers) while preserving security-critical ports and HTTP status codes (`200`, `401`, `403`, `404`, `500`, etc.).
  - **AI Pattern Classification**: Evaluates distilled log patterns for SQL Injection, XSS, Path Traversal, Brute Force, or Benign traffic, and produces a CISO-level executive summary mapped to a primary MITRE ATT&CK tactic.
  - **IoC Extraction & Reputation (`IoCExtractor` + `VirusTotalValidator`)**: Extracts IPv4 addresses, emails, MD5/SHA256 hashes, URLs, domains, and ports, and validates extracted IPs against the VirusTotal v3 API.

---

## 🤗 Hugging Face Model: `muhaimin25/CORTEX-ATTACK-Classifier-v1`

CORTEX uses a custom sequence classification model hosted on Hugging Face Hub:
- **Model Repository**: [`muhaimin25/CORTEX-ATTACK-Classifier-v1`](https://huggingface.co/muhaimin25/CORTEX-ATTACK-Classifier-v1)
- **Architecture**: Transformer-based sequence classifier (`AutoModelForSequenceClassification` + `AutoTokenizer`)
- **Metadata**: Uses `cortex_metadata.pkl` (`id2label` and `ttp_names`) to map predicted class indices to MITRE ATT&CK technique IDs and human-readable names.
- **Inference Logic**: Computes softmax probabilities across all classes, returning the top prediction plus any runner-up candidates within a `0.10` confidence gap (up to 3 candidates).

---

## 🏗️ Project Structure

```text
CORTEX/
├── app.py                      # Main Streamlit application (Text Analysis & Log Hunter tabs)
├── requirements.txt            # Python dependencies
├── .env.example                # Example environment variables template
├── .gitignore                  # Git ignore rules for venv, cache, and secrets
├── src/
│   ├── utils.py                # Hugging Face BERT loader, ATT&CK predictor & Gemini D3FEND generator
│   ├── log_engine.py           # LogIngestor (pattern distillation) & IoCExtractor (regex IoC parser)
│   ├── vt_scanner.py           # VirusTotal v3 API IP reputation validator
│   └── cortex_metadata.pkl     # Label mapping metadata
├── TTPHunter_dataset.csv       # Training/reference dataset
├── test_log.txt                # Sample web server log
├── bruteforce_test_log.txt     # Sample brute-force log
└── Mal_test_log.txt            # Sample malicious traffic log
```

---

## 🚀 Getting Started

### 1. Clone the Repository
```bash
git clone https://github.com/Mohammed-Muhaimin/CORTEX.git
cd CORTEX
```

### 2. Create a Virtual Environment & Install Dependencies
```bash
python -m venv .venv
# Windows
.venv\Scripts\activate
# macOS / Linux
source .venv/bin/activate

pip install -r requirements.txt
```

### 3. Configure API Keys
You can enter your API keys directly in the **Streamlit sidebar** when running the app, or copy `.env.example` to `.env` for local reference:
- **Google Gemini API Key** *(Required for D3FEND Playbooks & Log Hunter)*
- **VirusTotal API Key** *(Optional, for IP reputation lookups)*

### 4. Run the Application
```bash
streamlit run app.py
```

---

## 🛠️ Tech Stack

- **Frontend / UI**: [Streamlit](https://streamlit.io/)
- **NLP / Classification**: [Hugging Face Transformers](https://huggingface.co/transformers/), [PyTorch](https://pytorch.org/)
- **Generative AI**: [Google Gemini (`gemini-2.5-flash`)](https://ai.google.dev/)
- **Threat Intel Enrichment**: [VirusTotal API v3](https://developers.virustotal.com/)

<div align="center">

<!-- Add a banner image here once created, e.g.: -->
<!-- <img src="docs/assets/cortex-banner.png" alt="CORTEX Banner" width="100%" /> -->

# CORTEX

**Automated Threat Intelligence, MITRE ATT&CK Classification, and D3FEND Playbook Generator**

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Streamlit](https://img.shields.io/badge/Streamlit-App-FF4B4B?style=for-the-badge&logo=streamlit&logoColor=white)](https://streamlit.io/)
[![Hugging Face](https://img.shields.io/badge/Hugging%20Face-CORTEX--ATTACK--Classifier--v1-FFD21E?style=for-the-badge&logo=huggingface&logoColor=black)](https://huggingface.co/muhaimin25/CORTEX-ATTACK-Classifier-v1)
[![Google Gemini](https://img.shields.io/badge/Google%20Gemini-3.8%20Flash-4285F4?style=for-the-badge&logo=googlegemini&logoColor=white)](https://ai.google.dev/)
[![VirusTotal](https://img.shields.io/badge/VirusTotal-API%20v3-394EFF?style=for-the-badge&logo=virustotal&logoColor=white)](https://developers.virustotal.com/)

[About](#about) • [Key Features](#key-features) • [Hugging Face Model](#hugging-face-model) • [Project Structure](#project-structure) • [Quickstart](#quickstart) • [Tech Stack](#tech-stack)

</div>

---

## About

**CORTEX** is an AI-powered Security Operations Center (SOC) assistant designed to bridge the gap between raw threat data and actionable defense. It combines a custom fine-tuned BERT sequence classifier with Google Gemini and VirusTotal v3 to translate unstructured threat reports and server logs into **MITRE ATT&CK** tactics, **MITRE D3FEND** countermeasures, and **Indicator of Compromise (IoC)** reputation intelligence.

---

## Key Features

### 1. Threat Text Analysis (BERT + Gemini)
- **ATT&CK Technique Classification**: Uses a fine-tuned transformer model (`muhaimin25/CORTEX-ATTACK-Classifier-v1`) to map unstructured threat descriptions to MITRE ATT&CK technique IDs and names.
- **Automated D3FEND Playbooks**: Sends identified techniques to `gemini-3.8-flash` to generate structured Tier-3 SOC defense playbooks with specific D3FEND countermeasure IDs and actionable mitigation steps.

### 2. Log Hunter (Log Distillation & IoC Enrichment)
- **Log Distillation (`LogIngestor`)**: Compresses raw `.log` and `.txt` files into unique structural templates by masking dynamic tokens (IPv4 addresses, timestamps, hex addresses, UUIDs, standalone numbers) while preserving security-critical ports and HTTP status codes (`200`, `401`, `403`, `404`, `500`, etc.).
- **AI Pattern Classification**: Evaluates distilled log patterns for SQL Injection, XSS, Path Traversal, Brute Force, or Benign traffic, and generates a concise executive summary mapped to a primary MITRE ATT&CK tactic.
- **IoC Extraction & Reputation (`IoCExtractor` + `VirusTotalValidator`)**: Extracts IPv4 addresses, emails, MD5/SHA256 hashes, URLs, domains, and ports, and validates extracted IPs against the VirusTotal v3 API (`SAFE`, `WARNING`, `CRITICAL`).

---

## Hugging Face Model

CORTEX relies on a custom sequence classification model hosted on Hugging Face Hub:

| Property | Details |
| :--- | :--- |
| **Model Repository** | [`muhaimin25/CORTEX-ATTACK-Classifier-v1`](https://huggingface.co/muhaimin25/CORTEX-ATTACK-Classifier-v1) |
| **Architecture** | Transformer Sequence Classifier (`AutoModelForSequenceClassification` + `AutoTokenizer`) |
| **Metadata** | `cortex_metadata.pkl` (`id2label` and `ttp_names` mappings) |
| **Inference Strategy** | Computes softmax probabilities across all classes, returning the top prediction plus any runner-up candidates within a `0.10` confidence gap (up to 3 candidates) |

---

## Project Structure

```text
CORTEX/
├── app.py                      # Main Streamlit application (Text Analysis & Log Hunter)
├── requirements.txt            # Python dependencies
├── .env.example                # Environment variables template
├── .gitignore                  # Git ignore rules for venv, cache, and secrets
├── src/
│   ├── utils.py                # Hugging Face BERT loader, ATT&CK predictor, Gemini D3FEND engine
│   ├── log_engine.py           # LogIngestor (pattern distillation) & IoCExtractor (regex parser)
│   ├── vt_scanner.py           # VirusTotal v3 API IP reputation validator
│   └── cortex_metadata.pkl     # Label mapping metadata
├── TTPHunter_dataset.csv       # Training and reference dataset
├── test_log.txt                # Sample web server log
├── bruteforce_test_log.txt     # Sample brute-force log
└── Mal_test_log.txt            # Sample malicious traffic log
```

---

## Quickstart

### 1. Clone the Repository
```bash
git clone https://github.com/Mohammed-Muhaimin/CORTEX.git
cd CORTEX
```

### 2. Set Up Virtual Environment & Install Dependencies
```bash
python -m venv .venv

# Windows
.venv\Scripts\activate

# macOS / Linux
source .venv/bin/activate

pip install -r requirements.txt
```

### 3. Configure API Keys
Enter your API keys directly in the **Streamlit sidebar** when running the application, or copy `.env.example` to `.env` for local reference:
- **Google Gemini API Key** *(Required for D3FEND Playbooks and Log Hunter)*
- **VirusTotal API Key** *(Optional, for IP reputation lookups)*

### 4. Run the Application
```bash
streamlit run app.py
```

---

## Tech Stack

- **Frontend / UI**: [Streamlit](https://streamlit.io/)
- **NLP / Classification**: [Hugging Face Transformers](https://huggingface.co/transformers/), [PyTorch](https://pytorch.org/)
- **Generative AI**: [Google Gemini (`gemini-3.8-flash`)](https://ai.google.dev/)
- **Threat Intel Enrichment**: [VirusTotal API v3](https://developers.virustotal.com/)

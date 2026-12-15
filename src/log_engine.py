import re
import pandas as pd
import io

# --- 1. LOG DISTILLER (Compression) ---
class LogIngestor:
    def __init__(self):
        # Improved Regex to keep HTTP Status Codes & Critical Keywords visible
        self.patterns = [
            # 1. Mask IPs but keep structure
            (r'(\d{1,3}\.){3}\d{1,3}', '<IP>'),
            
            # 2. Mask Date/Time (Standard brackets)
            (r'\[\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2} [+\-]\d{4}\]', '[TIME]'),
            
            # 3. Mask Hex memory addresses (0x...)
            (r'0x[0-9a-fA-F]+', '<HEX>'),
            
            # 4. Mask UUIDs/GUIDs (long alphanumeric strings)
            (r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}', '<UUID>'),

            # 5. PROTECTED MASKING: Only mask standalone numbers that look like IDs/counts
            # We use a negative lookbehind (?<!:) to ignore numbers preceded by a colon (ports)
            # We ignore specific HTTP status codes
            (r'(?<!:)(?<!\d)(?!(?:200|404|401|403|500|301|302|443|80|8080|22)\b)\d+(?!\d)', '<NUM>'),
        ]

    def distill_logs(self, uploaded_file):
        """
        Reads a log file and compresses it into unique templates 
        while preserving security-critical keywords and ports.
        """
        unique_templates = set()
        
        try:
            # Handle string vs byte content
            if isinstance(uploaded_file, str):
                content = uploaded_file
            else:
                content = uploaded_file.getvalue().decode("utf-8", errors="ignore")
            
            lines = content.splitlines()

            for line in lines:
                if not line.strip(): continue
                
                template = line
                for pattern, replacement in self.patterns:
                    template = re.sub(pattern, replacement, template)
                
                # Simple heuristic to reduce User-Agent noise
                if '" "' in template:
                    template = template.split('" "')[0] + '"'

                unique_templates.add(template.strip())

            # Sort by length to keep interesting (usually longer) logs at top
            return sorted(list(unique_templates), key=len, reverse=True)

        except Exception as e:
            return [f"Error processing logs: {str(e)}"]

# --- 2. IOC EXTRACTOR (Pattern Matching) ---
class IoCExtractor:
    def __init__(self):
        # Expanded Regex for better detection
        self.patterns = {
            "IP_Address": r'\b(?:\d{1,3}\.){3}\d{1,3}\b',
            "Email": r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
            "MD5_Hash": r'\b[a-fA-F0-9]{32}\b',
            "SHA256_Hash": r'\b[a-fA-F0-9]{64}\b',
            "URL": r'https?://(?:[-\w.]|(?:%[\da-fA-F]{2}))+', # Basic URL detection
            "Domain": r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b',
            # NEW: Explicit Port Extraction (Optional, for your reference)
            "Port": r':(\d{2,5})' 
        }

    def extract(self, log_text):
        """
        Scans text for Indicators of Compromise (IoCs).
        """
        # Ensure input is string
        if not isinstance(log_text, str):
            # If it's a list (from LogIngestor), join it back
            if isinstance(log_text, list):
                log_text = " ".join(log_text)
            else:
                return {}

        found_iocs = {}
        for ioc_type, pattern in self.patterns.items():
            # Use set() to remove duplicates
            matches = list(set(re.findall(pattern, log_text)))
            
            # Additional Filter: Remove "False Positive" IPs like 127.0.0.1 or 0.0.0.0
            if ioc_type == "IP_Address":
                matches = [ip for ip in matches if not ip.startswith("127.") and ip != "0.0.0.0"]
            
            # Additional Filter: Ports
            if ioc_type == "Port":
                # Only keep ports that look valid (not just random numbers)
                matches = [p for p in matches if 0 < int(p) < 65535 and len(p) > 1]

            if matches:
                found_iocs[ioc_type] = matches
                
        return found_iocs


# --- 3. DETERMINISTIC THREAT CLASSIFIER (No LLM Required) ---
class ThreatClassifier:
    """Rule-based classifier for distilled log patterns."""

    RULES = [
        ("SQL Injection", re.compile(r"(?:UNION\s+SELECT|OR\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|SLEEP\(|xp_cmdshell|--\s)", re.IGNORECASE)),
        ("XSS", re.compile(r"(?:<script|onerror\s*=|onload\s*=|javascript:)", re.IGNORECASE)),
        ("Path Traversal", re.compile(r"(?:\.\./|/etc/passwd|/proc/self/environ|win\.ini)", re.IGNORECASE)),
        ("Brute Force", re.compile(r"(?:POST\s+/.*login.*\b(?:401|403)\b|\b(?:401|403)\b.*POST\s+/.*login|wp-login\.php.*\b(?:401|403)\b)", re.IGNORECASE)),
    ]

    def classify(self, log_template: str) -> tuple[str, str]:
        """Return (category, reason) for a single distilled log pattern."""
        for category, pattern in self.RULES:
            match = pattern.search(log_template)
            if match:
                return category, f"Matched rule: `{match.group(0)}`"
        return "Benign", "No attack signature matched"
        
import requests
import time

class VirusTotalValidator:
    def __init__(self, api_key):
        # Ensure key is stripped of whitespace
        self.api_key = api_key.strip() if api_key else None
        self.base_url = "https://www.virustotal.com/api/v3"

    def check_ip(self, ip_address):
        """
        Checks an IP against VirusTotal v3 API.
        Returns a detailed dictionary of findings.
        """
        if not self.api_key:
            return {"error": "No API Key provided"}

        # CRITICAL FIX: Strip whitespace to prevent 'No connection adapters' error
        ip_clean = ip_address.strip()
        headers = {"x-apikey": self.api_key}
        url = f"{self.base_url}/ip_addresses/{ip_clean}"
        
        try:
            response = requests.get(url, headers=headers)
            
            if response.status_code == 200:
                data = response.json().get('data', {}).get('attributes', {})
                stats = data.get('last_analysis_stats', {})
                
                # 1. Calculate Scores
                malicious = stats.get('malicious', 0)
                suspicious = stats.get('suspicious', 0)
                harmless = stats.get('harmless', 0)
                total_scans = malicious + suspicious + harmless + stats.get('undetected', 0)
                
                # 2. Determine Risk Level
                risk_level = "SAFE"
                if malicious >= 2: 
                    risk_level = "CRITICAL"
                elif malicious == 1 or suspicious > 0: 
                    risk_level = "WARNING"
                
                # 3. Extract Richer Data
                return {
                    "ip": ip_clean,
                    "risk": risk_level,
                    "score": f"{malicious}/{total_scans}",
                    "country": data.get('country', 'Unknown'),
                    "owner": data.get('as_owner', 'Unknown ASN'),
                    "tags": data.get('tags', []),  # e.g., ["botnet", "c2"]
                    "link": f"https://www.virustotal.com/gui/ip-address/{ip_clean}"
                }
            
            elif response.status_code == 204: # Rate limit exceeded
                return {"error": "API Rate Limit Exceeded (Wait 1 min)"}
                
            elif response.status_code == 401:
                return {"error": "Invalid API Key"}
            elif response.status_code == 404:
                return {"error": "IP not found in VirusTotal database"}
            else:
                return {"error": f"API Error: {response.status_code}"}
                
        except Exception as e:
            return {"error": str(e)}

    def check_hash(self, file_hash: str) -> dict:
        """Check an MD5 or SHA256 file hash against VirusTotal v3."""
        if not self.api_key:
            return {"error": "No API Key provided"}
        hash_clean = file_hash.strip()
        return self._query_endpoint(f"{self.base_url}/files/{hash_clean}", hash_clean)

    def _query_endpoint(self, url: str, indicator: str) -> dict:
        """Shared helper for VirusTotal v3 indicator lookups."""
        headers = {"x-apikey": self.api_key}
        try:
            response = requests.get(url, headers=headers, timeout=15)
            if response.status_code == 200:
                data = response.json().get("data", {}).get("attributes", {})
                stats = data.get("last_analysis_stats", {})
                malicious = stats.get("malicious", 0)
                suspicious = stats.get("suspicious", 0)
                total = sum(stats.values())
                risk = "CRITICAL" if malicious >= 2 else ("WARNING" if malicious == 1 or suspicious > 0 else "SAFE")
                return {"indicator": indicator, "risk": risk, "score": f"{malicious}/{total}"}
            if response.status_code == 204:
                return {"error": "API Rate Limit Exceeded (Wait 1 min)"}
            if response.status_code == 401:
                return {"error": "Invalid API Key"}
            if response.status_code == 404:
                return {"error": "Not found in VirusTotal database"}
            return {"error": f"API Error: {response.status_code}"}
        except Exception as e:
            return {"error": str(e)}
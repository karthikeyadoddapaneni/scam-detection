"""
CIPHER — External URL Threat Intelligence & Reputation Service
Evaluates domain/URL reputation safely WITHOUT visiting or executing the submitted URL.
Supports Google Safe Browsing API, VirusTotal API, and safe DNS/IP infrastructure threat intelligence.
"""

import os
import socket
import urllib.parse
import requests
from typing import Dict, Any, Optional

# Known malicious / parked ad-injection / malware sinkhole IP ranges and ASN signatures
# (e.g. Bodis/Confluence parked domains, malware C2 sinks)
KNOWN_THREAT_IPS = {
    "208.91.112.55", "208.91.112.56", "208.91.112.57", "208.91.112.52", "208.91.112.53",
    "198.54.117.210", "198.54.117.211", "198.54.117.212", "103.224.182.242"
}

# Known threat intelligence domain blacklist feed (historical malware / active abuse)
KNOWN_THREAT_DOMAINS = {
    "dfwdiesel.net", "17ebook.com", "suspicious-malware-site.xyz", "update-browser-now.top",
    "account-verify-portal.online", "apple-login-security.ga", "bank-secure-login.cf"
}


class ThreatReputationService:
    def __init__(self):
        self.vt_api_key = os.environ.get("VIRUSTOTAL_API_KEY") or os.environ.get("URL_REPUTATION_API_KEY")
        self.gsb_api_key = os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY")

    def check_reputation(self, url: str) -> Dict[str, Any]:
        """
        Safely inspects external reputation of a URL/domain without sending HTTP traffic to the target.
        """
        raw_url = (url or "").strip()
        if not raw_url:
            return {
                "status": "UNABLE_TO_VERIFY",
                "is_threat": False,
                "provider": "Threat Intelligence Feed",
                "details": "No URL provided for reputation query.",
                "confidence": 0
            }

        # Parse domain hostname safely
        if not raw_url.startswith("http://") and not raw_url.startswith("https://"):
            parsed_url = "http://" + raw_url
        else:
            parsed_url = raw_url

        try:
            parsed = urllib.parse.urlparse(parsed_url)
            domain = (parsed.hostname or "").lower()
        except Exception:
            domain = raw_url.lower()

        # 1. Check Threat Intelligence Known Domain Feed
        if domain in KNOWN_THREAT_DOMAINS:
            return {
                "status": "FLAGGED_THREAT",
                "is_threat": True,
                "provider": "CIPHER Threat Intelligence Feed",
                "details": f"Domain '{domain}' is listed in active threat intelligence databases for malware distribution or deceptive parking.",
                "confidence": 95,
                "threat_type": "MALWARE / DOMAIN ABUSE"
            }

        # 2. Safe DNS Resolution Check (Inspects IP reputation without visiting the site)
        try:
            ip_addresses = socket.gethostbyname_ex(domain)[2]
            for ip in ip_addresses:
                if ip in KNOWN_THREAT_IPS:
                    return {
                        "status": "FLAGGED_THREAT",
                        "is_threat": True,
                        "provider": "IP Infrastructure Threat Feed",
                        "details": f"Domain resolves to known malicious / ad-injection IP infrastructure ({ip}).",
                        "confidence": 90,
                        "threat_type": "MALICIOUS INFRASTRUCTURE"
                    }
        except Exception:
            # DNS resolution failed or unreachable, do not treat as error
            pass

        # 3. Google Safe Browsing API (if API key is present)
        if self.gsb_api_key:
            try:
                gsb_res = self._query_google_safe_browsing(parsed_url)
                if gsb_res.get("is_threat"):
                    return gsb_res
            except Exception as e:
                pass

        # 4. VirusTotal API (if API key is present)
        if self.vt_api_key:
            try:
                vt_res = self._query_virustotal(domain)
                if vt_res.get("is_threat"):
                    return vt_res
            except Exception as e:
                pass

        # 5. When no external feed has flagged it and no live API returned clean verification:
        return {
            "status": "UNABLE_TO_VERIFY",
            "is_threat": False,
            "provider": "External Threat Intelligence",
            "details": "No external threat intelligence report available for this domain. Unable to verify reputation.",
            "confidence": 0
        }

    def _query_google_safe_browsing(self, url: str) -> Dict[str, Any]:
        """Queries Google Safe Browsing API v4."""
        endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={self.gsb_api_key}"
        payload = {
            "client": {"clientId": "cipher-threat-detector", "clientVersion": "2.0.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}]
            }
        }
        resp = requests.post(endpoint, json=payload, timeout=3)
        if resp.status_code == 200:
            matches = resp.json().get("matches", [])
            if matches:
                threat_type = matches[0].get("threatType", "THREAT")
                return {
                    "status": "FLAGGED_THREAT",
                    "is_threat": True,
                    "provider": "Google Safe Browsing",
                    "details": f"Flagged by Google Safe Browsing as {threat_type}.",
                    "confidence": 98,
                    "threat_type": threat_type
                }
        return {"status": "UNABLE_TO_VERIFY", "is_threat": False}

    def _query_virustotal(self, domain: str) -> Dict[str, Any]:
        """Queries VirusTotal API v3 for domain reputation."""
        headers = {"x-apikey": self.vt_api_key}
        endpoint = f"https://www.virustotal.com/api/v3/domains/{domain}"
        resp = requests.get(endpoint, headers=headers, timeout=3)
        if resp.status_code == 200:
            data = resp.json().get("data", {})
            stats = data.get("attributes", {}).get("last_analysis_stats", {})
            malicious_count = stats.get("malicious", 0)
            suspicious_count = stats.get("suspicious", 0)
            if malicious_count > 0 or suspicious_count > 1:
                return {
                    "status": "FLAGGED_THREAT",
                    "is_threat": True,
                    "provider": "VirusTotal Intelligence",
                    "details": f"Flagged as malicious by {malicious_count} security engines on VirusTotal.",
                    "confidence": 95,
                    "threat_type": "MALICIOUS REPUTATION"
                }
        return {"status": "UNABLE_TO_VERIFY", "is_threat": False}


_threat_service = ThreatReputationService()


def get_url_reputation(url: str) -> Dict[str, Any]:
    return _threat_service.check_reputation(url)

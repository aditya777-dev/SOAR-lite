import requests
from typing import Dict, Any
from .base import BaseProvider


class AbuseIPDBProvider(BaseProvider):
    """AbuseIPDB enrichment provider - IP reputation only."""

    name = "abuseipdb"
    supported_ioc_types = ("ip",)
    _BASE = "https://api.abuseipdb.com/api/v2"

    def _headers(self) -> Dict[str, str]:
        return {"Key": self.api_key, "Accept": "application/json"}

    def enrich_ip(self, ip: str) -> Dict[str, Any]:
        self._throttle()
        try:
            resp = requests.get(
                f"{self._BASE}/check",
                headers=self._headers(),
                params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": True},
                timeout=self.timeout,
            )
            resp.raise_for_status()
            data = resp.json().get("data", {})
        except requests.exceptions.HTTPError as e:
            return self._error_response(ip, f"HTTP {e.response.status_code}")
        except requests.exceptions.RequestException as e:
            return self._error_response(ip, str(e))

        score = data.get("abuseConfidenceScore", 0)
        return {
            "provider": self.name,
            "ioc": ip,
            "ioc_type": "ip",
            "malicious": score >= 25,
            "score": round(score / 100, 3),
            "abuse_confidence_score": score,
            "country": data.get("countryCode", ""),
            "usage_type": data.get("usageType", ""),
            "isp": data.get("isp", ""),
            "domain": data.get("domain", ""),
            "total_reports": data.get("totalReports", 0),
            "last_reported": data.get("lastReportedAt", ""),
            "is_tor": data.get("isTor", False),
            "is_public": data.get("isPublic", True),
        }

    def enrich_domain(self, domain: str) -> Dict[str, Any]:
        return self._error_response(domain, "AbuseIPDB does not support domain lookups")

    def enrich_hash(self, hash_value: str) -> Dict[str, Any]:
        return self._error_response(hash_value, "AbuseIPDB does not support hash lookups")

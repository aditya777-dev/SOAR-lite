import requests
from typing import Dict, Any
from .base import BaseProvider


class AlienVaultProvider(BaseProvider):
    """AlienVault OTX enrichment provider."""

    name = "alienvault"
    supported_ioc_types = ("ip", "domain", "hash", "url")
    _BASE = "https://otx.alienvault.com/api/v1"

    def _headers(self) -> Dict[str, str]:
        return {"X-OTX-API-KEY": self.api_key}

    def _get(self, endpoint: str) -> Dict[str, Any]:
        self._throttle()
        try:
            resp = requests.get(
                f"{self._BASE}/{endpoint}",
                headers=self._headers(),
                timeout=self.timeout,
            )
            resp.raise_for_status()
            return resp.json()
        except requests.exceptions.HTTPError as e:
            return {"error": f"HTTP {e.response.status_code}"}
        except requests.exceptions.RequestException as e:
            return {"error": str(e)}

    def _pulse_count(self, data: Dict[str, Any]) -> int:
        return data.get("pulse_info", {}).get("count", 0)

    def _threat_score(self, pulse_count: int) -> float:
        return min(pulse_count * 0.05, 1.0)

    def enrich_ip(self, ip: str) -> Dict[str, Any]:
        general = self._get(f"indicators/IPv4/{ip}/general")
        reputation = self._get(f"indicators/IPv4/{ip}/reputation")
        if "error" in general:
            return self._error_response(ip, general["error"])
        pulse_count = self._pulse_count(general)
        rep_score = reputation.get("reputation", {}).get("threat_score", 0) if "reputation" in reputation else 0
        return {
            "provider": self.name,
            "ioc": ip,
            "ioc_type": "ip",
            "malicious": pulse_count > 0 or rep_score > 0,
            "score": self._threat_score(pulse_count),
            "pulse_count": pulse_count,
            "country": general.get("country_name", ""),
            "city": general.get("city", ""),
            "asn": general.get("asn", ""),
            "reputation_score": rep_score,
            "tags": general.get("pulse_info", {}).get("tags", []),
            "related_pulses": [
                p.get("name", "") for p in
                general.get("pulse_info", {}).get("pulses", [])[:5]
            ],
        }

    def enrich_domain(self, domain: str) -> Dict[str, Any]:
        general = self._get(f"indicators/domain/{domain}/general")
        if "error" in general:
            return self._error_response(domain, general["error"])
        pulse_count = self._pulse_count(general)
        return {
            "provider": self.name,
            "ioc": domain,
            "ioc_type": "domain",
            "malicious": pulse_count > 0,
            "score": self._threat_score(pulse_count),
            "pulse_count": pulse_count,
            "tags": general.get("pulse_info", {}).get("tags", []),
            "related_pulses": [
                p.get("name", "") for p in
                general.get("pulse_info", {}).get("pulses", [])[:5]
            ],
        }

    def enrich_hash(self, hash_value: str) -> Dict[str, Any]:
        # OTX supports MD5, SHA1, SHA256
        hash_len = len(hash_value)
        if hash_len == 32:
            indicator_type = "file"
        elif hash_len == 40:
            indicator_type = "file"
        elif hash_len == 64:
            indicator_type = "file"
        else:
            return self._error_response(hash_value, "Unsupported hash length")

        general = self._get(f"indicators/{indicator_type}/{hash_value}/general")
        if "error" in general:
            return self._error_response(hash_value, general["error"])
        pulse_count = self._pulse_count(general)
        analysis = self._get(f"indicators/{indicator_type}/{hash_value}/analysis")
        malware_families = []
        if "analysis" in analysis:
            malware_families = analysis.get("analysis", {}).get("info", {}).get("results", {}).get("malware_families", [])
        return {
            "provider": self.name,
            "ioc": hash_value,
            "ioc_type": "hash",
            "malicious": pulse_count > 0,
            "score": self._threat_score(pulse_count),
            "pulse_count": pulse_count,
            "malware_families": malware_families,
            "tags": general.get("pulse_info", {}).get("tags", []),
            "related_pulses": [
                p.get("name", "") for p in
                general.get("pulse_info", {}).get("pulses", [])[:5]
            ],
        }

    def enrich_url(self, url: str) -> Dict[str, Any]:
        general = self._get(f"indicators/url/{url}/general")
        if "error" in general:
            return self._error_response(url, general["error"])
        pulse_count = self._pulse_count(general)
        return {
            "provider": self.name,
            "ioc": url,
            "ioc_type": "url",
            "malicious": pulse_count > 0,
            "score": self._threat_score(pulse_count),
            "pulse_count": pulse_count,
            "tags": general.get("pulse_info", {}).get("tags", []),
        }

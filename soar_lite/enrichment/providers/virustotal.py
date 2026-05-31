import requests
from typing import Dict, Any
from .base import BaseProvider


class VirusTotalProvider(BaseProvider):
    """VirusTotal API v3 enrichment provider."""

    name = "virustotal"
    supported_ioc_types = ("ip", "domain", "hash", "url")
    _BASE = "https://www.virustotal.com/api/v3"

    def _headers(self) -> Dict[str, str]:
        return {"x-apikey": self.api_key}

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
            return {"error": f"HTTP {e.response.status_code}: {e.response.text[:200]}"}
        except requests.exceptions.RequestException as e:
            return {"error": str(e)}

    def _parse_stats(self, data: Dict[str, Any]) -> Dict[str, Any]:
        attrs = data.get("data", {}).get("attributes", {})
        last_stats = attrs.get("last_analysis_stats", {})
        malicious = last_stats.get("malicious", 0)
        total = sum(last_stats.values()) if last_stats else 0
        reputation = attrs.get("reputation", 0)
        return {
            "provider": self.name,
            "malicious": malicious > 0,
            "malicious_votes": malicious,
            "suspicious_votes": last_stats.get("suspicious", 0),
            "harmless_votes": last_stats.get("harmless", 0),
            "total_engines": total,
            "score": round(malicious / total, 3) if total > 0 else 0.0,
            "reputation": reputation,
            "tags": attrs.get("tags", []),
            "country": attrs.get("country", ""),
            "as_owner": attrs.get("as_owner", ""),
            "network": attrs.get("network", ""),
        }

    def enrich_ip(self, ip: str) -> Dict[str, Any]:
        data = self._get(f"ip_addresses/{ip}")
        if "error" in data and "data" not in data:
            return self._error_response(ip, data["error"])
        result = self._parse_stats(data)
        result["ioc"] = ip
        result["ioc_type"] = "ip"
        return result

    def enrich_domain(self, domain: str) -> Dict[str, Any]:
        data = self._get(f"domains/{domain}")
        if "error" in data and "data" not in data:
            return self._error_response(domain, data["error"])
        result = self._parse_stats(data)
        result["ioc"] = domain
        result["ioc_type"] = "domain"
        attrs = data.get("data", {}).get("attributes", {})
        result["categories"] = attrs.get("categories", {})
        result["registrar"] = attrs.get("registrar", "")
        return result

    def enrich_hash(self, hash_value: str) -> Dict[str, Any]:
        data = self._get(f"files/{hash_value}")
        if "error" in data and "data" not in data:
            return self._error_response(hash_value, data["error"])
        result = self._parse_stats(data)
        result["ioc"] = hash_value
        result["ioc_type"] = "hash"
        attrs = data.get("data", {}).get("attributes", {})
        result["file_type"] = attrs.get("type_description", "")
        result["file_name"] = attrs.get("meaningful_name", "")
        result["file_size"] = attrs.get("size", 0)
        return result

    def enrich_url(self, url: str) -> Dict[str, Any]:
        import base64
        url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        data = self._get(f"urls/{url_id}")
        if "error" in data and "data" not in data:
            return self._error_response(url, data["error"])
        result = self._parse_stats(data)
        result["ioc"] = url
        result["ioc_type"] = "url"
        return result
